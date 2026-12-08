import hashlib
import hmac
import os
from pathlib import Path
import secrets
import struct

from keys import encrypt_number, private_operation
from storage import atomic_output, distinct_paths, read_exact

HEADER = struct.Struct(">8sHQ32s32s")
MAGIC = b"LAB4RSA\n"
HYBRID_MAGIC = b"LAB4AES\n"
HYBRID_HEADER = struct.Struct(">8sHQ32s")
SIGNATURE_MAGIC = b"LAB4SIG\n"


def encrypt_stream(source, output, key, size):
    width = key.width
    block_size = width - 1
    output.write(HEADER.pack(MAGIC, width, size, key.fingerprint, bytes(32)))
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        data = read_exact(source, min(block_size, remaining))
        digest.update(data)
        value = encrypt_number(int.from_bytes(data, "big"), key)
        output.write(value.to_bytes(width, "big"))
        remaining -= len(data)
    if source.read(1):
        raise ValueError("Размер входного файла изменился")
    output.seek(0)
    output.write(HEADER.pack(MAGIC, width, size, key.fingerprint, digest.digest()))


def decrypt_stream(source, output, key, crt=False):
    transform = private_operation(key, crt)
    magic, width, size, fingerprint, expected_hash = HEADER.unpack(
        read_exact(source, HEADER.size)
    )
    if magic != MAGIC or width != key.width:
        raise ValueError("Неверный формат контейнера или длина ключа")
    if not hmac.compare_digest(fingerprint, key.fingerprint):
        raise ValueError("Контейнер зашифрован другим ключом")
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        count = min(width - 1, remaining)
        value = transform(int.from_bytes(read_exact(source, width), "big"))
        if value.bit_length() > count * 8:
            raise ValueError("Повреждённый блок шифротекста")
        data = value.to_bytes(count, "big")
        output.write(data)
        digest.update(data)
        remaining -= count
    if source.read(1):
        raise ValueError("Лишние данные после шифротекста")
    if not hmac.compare_digest(digest.digest(), expected_hash):
        raise ValueError("Контрольная сумма не совпадает: файл повреждён")


def process_file(input_path, output_path, key, decrypt=False, crt=False, hybrid=False):
    distinct_paths(input_path, output_path)
    with Path(input_path).open("rb") as source:
        with atomic_output(output_path) as output:
            if hybrid:
                hybrid_stream(source, output, key, decrypt, crt)
            elif decrypt:
                decrypt_stream(source, output, key, crt)
            else:
                encrypt_stream(source, output, key, os.fstat(source.fileno()).st_size)


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        while data := source.read(65536):
            digest.update(data)
    return digest.digest()


def sign_file(input_path, signature_path, key, crt=False):
    distinct_paths(input_path, signature_path)
    digest = sha256_file(input_path)
    signature = private_operation(key, crt)(int.from_bytes(digest, "big"))
    with atomic_output(signature_path) as output:
        output.write(SIGNATURE_MAGIC + key.fingerprint)
        output.write(signature.to_bytes(key.width, "big"))


def verify_file(input_path, signature_path, key):
    with Path(signature_path).open("rb") as source:
        signature = source.read(8 + 32 + key.width + 1)
    if len(signature) != 40 + key.width or signature[:8] != SIGNATURE_MAGIC:
        raise ValueError("Неверный формат подписи")
    if not hmac.compare_digest(signature[8:40], key.fingerprint):
        raise ValueError("Подпись создана другим ключом")
    value = encrypt_number(int.from_bytes(signature[40:], "big"), key)
    expected = int.from_bytes(sha256_file(input_path), "big")
    if value != expected:
        raise ValueError("Подпись недействительна: файл или подпись изменены")


def hybrid_stream(source, output, key, decrypt=False, crt=False):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.exceptions import InvalidTag
    except ImportError as error:
        raise ValueError("Для гибридного режима установите cryptography (только AES)") from error
    if not decrypt:
        session_key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
        size = os.fstat(source.fileno()).st_size
        wrapped = encrypt_number(int.from_bytes(session_key, "big"), key)
        header = HYBRID_HEADER.pack(
            HYBRID_MAGIC, key.width, size, key.fingerprint
        ) + wrapped.to_bytes(key.width, "big") + nonce
        output.write(header)
        context = Cipher(algorithms.AES(session_key), modes.GCM(nonce)).encryptor()
    else:
        transform = private_operation(key, crt)
        prefix = read_exact(source, HYBRID_HEADER.size)
        magic, width, size, fingerprint = HYBRID_HEADER.unpack(prefix)
        if magic != HYBRID_MAGIC or width != key.width:
            raise ValueError("Неверный формат гибридного контейнера")
        if not hmac.compare_digest(fingerprint, key.fingerprint):
            raise ValueError("Контейнер зашифрован другим ключом")
        wrapped, nonce = read_exact(source, width), read_exact(source, 12)
        value = transform(int.from_bytes(wrapped, "big"))
        if value.bit_length() > 256:
            raise ValueError("Повреждённый ключ AES")
        session_key = value.to_bytes(32, "big")
        header = prefix + wrapped + nonce
        context = Cipher(algorithms.AES(session_key), modes.GCM(nonce)).decryptor()
    context.authenticate_additional_data(header)
    remaining = size
    while remaining:
        data = read_exact(source, min(65536, remaining))
        output.write(context.update(data))
        remaining -= len(data)
    if decrypt:
        tag = read_exact(source, 16)
        try:
            output.write(context.finalize_with_tag(tag))
        except InvalidTag as error:
            raise ValueError("Неверный тег AES-GCM: контейнер повреждён") from error
    else:
        output.write(context.finalize())
        output.write(context.tag)
    if source.read(1):
        raise ValueError("Лишние данные или изменившийся размер входа")