from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

from arithmetic import extended_gcd, generate_prime, inverse, is_prime, mod_pow


@dataclass(frozen=True)
class Key:
    n: int
    e: int
    d: int = 0
    p: int = 0
    q: int = 0

    @property
    def width(self):
        return (self.n.bit_length() + 7) // 8

    @property
    def fingerprint(self):
        data = f"{self.n:x}:{self.e:x}".encode("ascii")
        return hashlib.sha256(data).digest()

    def public(self):
        return Key(self.n, self.e)


def generate_key(bits=3072):
    if bits not in (1024, 2048, 3072, 4096):
        raise ValueError("Размер ключа: 1024, 2048, 3072 или 4096 бит")
    e = 65537
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits - bits // 2)
        n = p * q
        if p == q or n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if extended_gcd(e, phi)[0] == 1:
            return Key(n, e, inverse(e, phi), p, q)


def encrypt_number(value, key):
    if not 0 <= value < key.n:
        raise ValueError("Число должно удовлетворять 0 <= M < n")
    return mod_pow(value, key.e, key.n)


def private_operation(key, crt=False):
    if not key.d or not key.p or not key.q:
        raise ValueError("Для этой операции нужен закрытый ключ")
    if not crt:
        transform = lambda value: mod_pow(value, key.d, key.n)
    else:
        dp = key.d % (key.p - 1)
        dq = key.d % (key.q - 1)
        q_inverse = inverse(key.q, key.p)

        def transform(value):
            m1 = mod_pow(value, dp, key.p)
            m2 = mod_pow(value, dq, key.q)
            return m2 + key.q * (q_inverse * (m1 - m2) % key.p)

    def checked(value):
        if not 0 <= value < key.n:
            raise ValueError("Блок шифротекста должен быть меньше n")
        return transform(value)

    return checked


def serialize(key):
    fields = {"n": key.n, "e": key.e}
    if key.d:
        fields.update(d=key.d, p=key.p, q=key.q)
    value = {"format": "LAB4-RSA-1", "type": "private" if key.d else "public"}
    value.update({name: format(number, "x") for name, number in fields.items()})
    return (json.dumps(value, indent=2) + "\n").encode("ascii")


def load_key(path, private=False):
    with Path(path).open("rb") as source:
        raw = source.read(16385)
    if len(raw) > 16384:
        raise ValueError("Файл ключа слишком большой")
    try:
        data = json.loads(raw)
        kind = "private" if private else "public"
        fields = {"n", "e", "d", "p", "q"} if private else {"n", "e"}
        if not isinstance(data, dict) or data.get("format") != "LAB4-RSA-1":
            raise ValueError("Неизвестный формат ключа")
        if data.get("type") != kind:
            raise ValueError(f"Требуется ключ типа {kind}")
        if set(data) != fields | {"format", "type"}:
            raise ValueError("Неверные поля ключа")
        values = {}
        for name in fields:
            text = data[name]
            if not isinstance(text, str) or not text or len(text) > 1024:
                raise ValueError("Неверное число в ключе")
            if any(ch not in "0123456789abcdef" for ch in text):
                raise ValueError("Числа ключа должны быть записаны в hex")
            values[name] = int(text, 16)
        key = Key(**values)
        if not 1024 <= key.n.bit_length() <= 4096 or key.n % 2 == 0:
            raise ValueError("Недопустимый модуль RSA")
        if key.e != 65537 or key.e >= key.n:
            raise ValueError("Недопустимая открытая экспонента")
        if private:
            phi = (key.p - 1) * (key.q - 1)
            if key.p == key.q or min(key.p, key.q) < 3:
                raise ValueError("Неверные множители")
            if key.p * key.q != key.n or not 1 < key.d < phi:
                raise ValueError("Несогласованные параметры ключа")
            if key.e * key.d % phi != 1:
                raise ValueError("Закрытая экспонента не соответствует ключу")
            if not is_prime(key.p, 32) or not is_prime(key.q, 32):
                raise ValueError("Множители ключа не прошли проверку простоты")
        return key
    except (TypeError, KeyError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("Повреждённый файл ключа") from error