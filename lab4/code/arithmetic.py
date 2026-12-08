import secrets


def mod_pow(base, exponent, modulus):
    if modulus <= 0 or exponent < 0:
        raise ValueError("Модуль должен быть положительным, степень неотрицательной")
    result = 1 % modulus
    base %= modulus
    while exponent:
        if exponent & 1:
            result = result * base % modulus
        base = base * base % modulus
        exponent >>= 1
    return result


def extended_gcd(a, b):
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_x, x = x, old_x - quotient * x
        old_y, y = y, old_y - quotient * y
    if old_r < 0:
        return -old_r, -old_x, -old_y
    return old_r, old_x, old_y


def inverse(value, modulus):
    if modulus <= 1:
        raise ValueError("Модуль должен быть больше единицы")
    gcd, x, _ = extended_gcd(value, modulus)
    if gcd != 1:
        raise ValueError("Обратный элемент не существует")
    return x % modulus


def is_prime(n, rounds=40):
    if rounds < 1:
        raise ValueError("Число раундов должно быть положительным")
    if n < 2:
        return False
    for prime in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43,
                  47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97):
        if n == prime:
            return True
        if n % prime == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = mod_pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits):
    if bits < 2:
        raise ValueError("Длина простого числа должна быть не меньше 2 бит")
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(candidate):
            return candidate


def power_steps(base, exponent, modulus):
    result = 1
    steps = []
    for bit in bin(exponent)[2:]:
        squared = result * result % modulus
        result = squared * base % modulus if bit == "1" else squared
        steps.append({"bit": int(bit), "square": squared, "result": result})
    return steps


def variant_result():
    p, q, e, message = 73, 71, 23, 1527
    n, phi = p * q, (p - 1) * (q - 1)
    d = inverse(e, phi)
    ciphertext = mod_pow(message, e, n)
    a, b = phi, e
    euclid = []
    while b:
        quotient, remainder = divmod(a, b)
        euclid.append([a, b, quotient, remainder])
        a, b = b, remainder
    gcd, x, y = extended_gcd(e, phi)
    return {
        "variant": 3, "p": p, "q": q, "e": e, "M": message,
        "n": n, "phi": phi, "gcd": gcd, "x": x, "y": y, "d": d,
        "C": ciphertext, "restored": mod_pow(ciphertext, d, n),
        "euclid": euclid, "encrypt_steps": power_steps(message, e, n),
        "decrypt_steps": power_steps(ciphertext, d, n),
        "builtin_matches": ciphertext == pow(message, e, n)
        and mod_pow(ciphertext, d, n) == pow(ciphertext, d, n),
        "deterministic": ciphertext == mod_pow(message, e, n),
        "multiplicative": {
            "m1": 12, "m2": 34,
            "c1": mod_pow(12, e, n), "c2": mod_pow(34, e, n),
            "product": mod_pow(12, e, n) * mod_pow(34, e, n) % n,
            "encrypted_product": mod_pow(12 * 34 % n, e, n),
        },
    }