import argparse
import getpass
import os
import struct
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, hmac, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


CHUNK_SIZE = 1024 * 1024
MAGIC = b"HYB1"
WRAPPED_SIZE = 256
HEADER_SIZE = 6 + WRAPPED_SIZE + 16
TAG_SIZE = 32


class LabError(Exception):
    pass


def oaep():
    return rsa_padding.OAEP(
        mgf=rsa_padding.MGF1(hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None)


def load_key(path, password=None, private=False):
    with open(path, "rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise LabError("Файл ключа слишком велик")
    try:
        if private:
            if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in data:
                raise LabError("Нужен защищённый паролем закрытый ключ PKCS#8")
            key = serialization.load_pem_private_key(data, password)
            expected = rsa.RSAPrivateKey
        else:
            key = serialization.load_pem_public_key(data)
            expected = rsa.RSAPublicKey
    except (ValueError, TypeError, UnsupportedAlgorithm) as error:
        raise LabError("Неверный пароль или некорректный PEM-ключ") from error
    if not isinstance(key, expected) or key.key_size != 2048:
        raise LabError("Для варианта 3 требуется ключ RSA-2048")
    return key


@contextmanager
def output_file(path):
    target = Path(path)
    if os.path.lexists(target):
        raise LabError("Выходной файл уже существует")
    descriptor, temporary = tempfile.mkstemp(prefix=".hybrid-", dir=target.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, target)
    finally:
        os.unlink(temporary)


def keygen(public_path, private_path, password):
    if not password:
        raise LabError("Пароль не должен быть пустым")
    if Path(public_path).resolve() == Path(private_path).resolve():
        raise LabError("Файлы открытого и закрытого ключей должны различаться")
    if os.path.lexists(public_path) or os.path.lexists(private_path):
        raise LabError("Файл ключа уже существует")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_data = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password))
    public_data = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    with output_file(private_path) as stream:
        stream.write(private_data)
    try:
        with output_file(public_path) as stream:
            stream.write(public_data)
    except BaseException:
        Path(private_path).unlink()
        raise


def encrypt(source, destination, public_path):
    key = load_key(public_path)
    material, iv = os.urandom(64), os.urandom(16)
    wrapped = key.encrypt(material, oaep())
    header = MAGIC + struct.pack(">H", len(wrapped)) + wrapped + iv
    authenticator = hmac.HMAC(material[32:], hashes.SHA256())
    authenticator.update(header)
    cipher = Cipher(algorithms.AES(material[:32]), modes.CBC(iv)).encryptor()
    padder = padding.PKCS7(128).padder()
    with open(source, "rb") as incoming, output_file(destination) as outgoing:
        outgoing.write(header)
        while block := incoming.read(CHUNK_SIZE):
            encrypted = cipher.update(padder.update(block))
            authenticator.update(encrypted)
            outgoing.write(encrypted)
        encrypted = cipher.update(padder.finalize()) + cipher.finalize()
        authenticator.update(encrypted)
        outgoing.write(encrypted)
        outgoing.write(authenticator.finalize())


def read_exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise LabError("Зашифрованный файл усечён")
    return data


def decrypt(source, destination, private_path, password):
    key = load_key(private_path, password, private=True)
    with open(source, "rb") as incoming, tempfile.TemporaryFile() as verified:
        prefix = read_exact(incoming, 6)
        if prefix[:4] != MAGIC or struct.unpack(">H", prefix[4:])[0] != WRAPPED_SIZE:
            raise LabError("Некорректный заголовок HYB1 для варианта 3")
        wrapped = read_exact(incoming, WRAPPED_SIZE)
        iv = read_exact(incoming, 16)
        try:
            material = key.decrypt(wrapped, oaep())
        except ValueError as error:
            raise LabError("Неверный закрытый ключ или повреждённый сеансовый ключ") from error
        if len(material) != 64:
            raise LabError("Некорректная длина сеансового материала")
        authenticator = hmac.HMAC(material[32:], hashes.SHA256())
        authenticator.update(prefix + wrapped + iv)
        tail, length = b"", 0
        while block := incoming.read(CHUNK_SIZE):
            combined = tail + block
            if len(combined) <= TAG_SIZE:
                tail = combined
                continue
            encrypted, tail = combined[:-TAG_SIZE], combined[-TAG_SIZE:]
            authenticator.update(encrypted)
            verified.write(encrypted)
            length += len(encrypted)
        if len(tail) != TAG_SIZE or length == 0 or length % 16:
            raise LabError("Неверная длина шифртекста или тега")
        try:
            authenticator.verify(tail)
        except InvalidSignature as error:
            raise LabError("Проверка HMAC не пройдена: файл повреждён или подменён") from error
        verified.seek(0)
        cipher = Cipher(algorithms.AES(material[:32]), modes.CBC(iv)).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        with output_file(destination) as outgoing:
            while block := verified.read(CHUNK_SIZE):
                outgoing.write(unpadder.update(cipher.update(block)))
            try:
                outgoing.write(unpadder.update(cipher.finalize()) + unpadder.finalize())
            except ValueError as error:
                raise LabError("Некорректное дополнение PKCS#7") from error


def get_password(environment, confirm=False):
    if environment:
        value = os.environ.get(environment)
        if value is None:
            raise LabError("Не задана переменная окружения с паролем")
    else:
        value = getpass.getpass("Пароль закрытого ключа: ")
        if confirm and value != getpass.getpass("Повторите пароль: "):
            raise LabError("Пароли не совпадают")
    if not value:
        raise LabError("Пароль не должен быть пустым")
    return value.encode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Вариант 3: RSA-2048 + AES-256-CBC + HMAC-SHA256")
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("keygen", help="Создать пару ключей RSA")
    generate.add_argument("--public", required=True)
    generate.add_argument("--private", required=True)
    generate.add_argument("--password-env")
    for name in ("encrypt", "decrypt"):
        command = commands.add_parser(name)
        command.add_argument("input")
        command.add_argument("output")
        command.add_argument("--key", required=True)
        if name == "decrypt":
            command.add_argument("--password-env")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            keygen(args.public, args.private, get_password(args.password_env, True))
        elif args.command == "encrypt":
            encrypt(args.input, args.output, args.key)
        else:
            decrypt(args.input, args.output, args.key, get_password(args.password_env))
    except (LabError, OSError, ValueError, EOFError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1
    print("Готово")
    return 0


if __name__ == "__main__":
    sys.exit(main())
