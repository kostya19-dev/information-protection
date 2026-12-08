import hashlib
import hmac
import os
import secrets
import zlib


VARIANT = 3
HASH_NAME = "sha3_256"
TAG_BITS = 128
ITERATIONS = 200_000


def variant(n):
    if not 1 <= n <= 20:
        raise ValueError("Вариант должен быть от 1 до 20")
    index = (n - 1) % 5
    key_len = [8, 12, 16, 20, 24][index]
    return {
        "M": f"user=student{n:02d}&role=user".encode(),
        "K": hashlib.sha256(f"lab6-key-{n}".encode()).digest()[:key_len],
        "t_bits": [96, 112, 128, 160, 192][index],
        "collision_bits": [24, 28, 32, 36, 40][index],
        "hash_name": ["sha256", "sha512", "sha3_256", "blake2b", "sha384"][index],
    }


def hamming(a, b):
    if len(a) != len(b):
        raise ValueError("Длины должны совпадать")
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def avalanche_counts(msg, trials=256):
    if not msg or trials < 1:
        raise ValueError("Нужны непустое сообщение и положительное число испытаний")
    original = hashlib.sha256(msg).digest()
    counts = []
    for trial in range(trials):
        position = trial % (8 * len(msg))
        changed = bytearray(msg)
        changed[position // 8] ^= 1 << (position % 8)
        counts.append(hamming(original, hashlib.sha256(changed).digest()))
    return counts


def avalanche(msg, trials=256):
    counts = avalanche_counts(msg, trials)
    return sum(counts) / len(counts)


def crc_is_linear(trials=100, length=64):
    if trials < 1 or length < 1:
        raise ValueError("Параметры должны быть положительными")
    for _ in range(trials):
        a, b, c = (secrets.token_bytes(length) for _ in range(3))
        combined = bytes(x ^ y ^ z for x, y, z in zip(a, b, c))
        if zlib.crc32(combined) != zlib.crc32(a) ^ zlib.crc32(b) ^ zlib.crc32(c):
            return False
    return True


def truncated(msg, bits):
    if not 1 <= bits <= 256:
        raise ValueError("Длина усечения должна быть от 1 до 256 бит")
    digest = bytearray(hashlib.sha256(msg).digest()[:(bits + 7) // 8])
    if bits % 8:
        digest[-1] &= (255 << (8 - bits % 8)) & 255
    return bytes(digest)


def birthday_collision(bits):
    if not 1 <= bits <= 40:
        raise ValueError("Учебный поиск поддерживает от 1 до 40 бит")
    seen = {}
    attempts = 0
    while True:
        msg = secrets.token_bytes(16)
        attempts += 1
        digest = truncated(msg, bits)
        previous = seen.get(digest)
        if previous is not None and previous != msg:
            return previous, msg, digest, attempts
        seen[digest] = msg


def naive_mac(key, msg):
    return hashlib.new(HASH_NAME, key + msg).hexdigest()


def hmac_mac(key, msg):
    return hmac.new(key, msg, HASH_NAME).digest()[:TAG_BITS // 8].hex()


def hmac_verify(key, msg, tag):
    if not isinstance(tag, str) or len(tag) != TAG_BITS // 4:
        return False
    try:
        actual = bytes.fromhex(tag)
    except ValueError:
        return False
    return hmac.compare_digest(bytes.fromhex(hmac_mac(key, msg)), actual)


def tampered_demo(key, msg):
    if b"role=user" not in msg:
        raise ValueError("Сообщение должно содержать role=user")
    tag = hmac_mac(key, msg)
    return hmac_verify(key, msg.replace(b"role=user", b"role=admin"), tag)


def manual_hmac(key, msg, hash_name=HASH_NAME):
    block_size = hashlib.new(hash_name).block_size
    if len(key) > block_size:
        key = hashlib.new(hash_name, key).digest()
    key = key.ljust(block_size, b"\x00")
    inner = bytes(x ^ 0x36 for x in key)
    outer = bytes(x ^ 0x5C for x in key)
    digest = hashlib.new(hash_name, inner + msg).digest()
    return hashlib.new(hash_name, outer + digest).digest()


def store_password(password):
    if not isinstance(password, str) or not password:
        raise ValueError("Пароль должен быть непустой строкой")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return {"salt": salt.hex(), "hash": digest.hex(), "iterations": ITERATIONS}


def check_password(password, record):
    try:
        iterations = record["iterations"]
        if type(iterations) is not int or not 100_000 <= iterations <= 2_000_000:
            return False
        salt, expected = bytes.fromhex(record["salt"]), bytes.fromhex(record["hash"])
        if not 16 <= len(salt) <= 64 or len(expected) != 32:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
        return hmac.compare_digest(expected, actual)
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def main():
    data = variant(VARIANT)
    key, msg = data["K"], data["M"]
    print("Вариант:", VARIANT, "M:", msg.decode(), "K:", key.hex())
    print("SHA-256:", hashlib.sha256(msg).hexdigest())
    print("Лавинный эффект:", avalanche(msg))
    print("CRC, 100 проверок:", crc_is_linear())
    for run in range(5):
        a, b, digest, attempts = birthday_collision(data["collision_bits"])
        print("Коллизия:", run + 1, a.hex(), b.hex(), digest.hex(), attempts)
    print("HMAC-SHA3-256/128:", hmac_mac(key, msg))
    print("Подмена со старым тегом:", tampered_demo(key, msg))
    changed = msg.replace(b"role=user", b"role=admin")
    print("Подмена с новым тегом:", hmac_verify(key, changed, hmac_mac(key, changed)))
    print("Ручной HMAC совпадает:", manual_hmac(key, msg) == hmac.new(key, msg, HASH_NAME).digest())
    password = "Учебный-пароль-2026"
    first, second = store_password(password), store_password(password)
    print("Записи с одинаковым паролем различаются:", first != second)
    started = os.times()
    for _ in range(10):
        check_password(password, first)
    finished = os.times()
    seconds = (finished.user + finished.system - started.user - started.system) / 10
    print("Проверка пароля, процессорные с:", seconds)
    print("10 млн проверок, процессорные сутки:", seconds * 10_000_000 / 86400)
    print("Верный/неверный пароль:", check_password(password, first), check_password("wrong", first))


if __name__ == "__main__":
    main()
