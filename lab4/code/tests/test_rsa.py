from contextlib import redirect_stdout
import base64
import io
import json
import os
from pathlib import Path
import random
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from arithmetic import extended_gcd, generate_prime, inverse, is_prime, mod_pow, variant_result
from formats import HEADER, decrypt_stream, encrypt_stream, process_file, sign_file, verify_file
from keys import Key, encrypt_number, generate_key, load_key, private_operation, serialize
from rsa import run
from storage import distinct_paths, write_new


class ArithmeticTests(unittest.TestCase):
    def test_mod_pow_matches_builtin(self):
        generator = random.Random(3)
        for _ in range(200):
            base = generator.randrange(-10**12, 10**12)
            exponent = generator.randrange(1000)
            modulus = generator.randrange(1, 10**12)
            self.assertEqual(mod_pow(base, exponent, modulus), pow(base, exponent, modulus))
        self.assertEqual(mod_pow(0, 0, 1), 0)
        for values in ((2, -1, 7), (2, 3, 0)):
            with self.assertRaises(ValueError):
                mod_pow(*values)

    def test_euclid_and_inverse(self):
        for a, b in ((23, 5040), (0, 5), (12, 18), (-23, 5040), (23, -5040)):
            gcd, x, y = extended_gcd(a, b)
            self.assertEqual(a * x + b * y, gcd)
            self.assertEqual(gcd, __import__("math").gcd(a, b))
        self.assertEqual(inverse(23, 5040), 3287)
        with self.assertRaises(ValueError):
            inverse(12, 18)

    def test_miller_rabin(self):
        for n in range(-2, 1000):
            expected = n >= 2 and all(n % d for d in range(2, int(max(n, 0)**0.5) + 1))
            self.assertEqual(is_prime(n), expected, n)
        for n in (2047, 1373653, 3215031751, 3825123056546413051):
            self.assertFalse(is_prime(n))
        for bits in (2, 17, 65):
            p = generate_prime(bits)
            self.assertEqual(p.bit_length(), bits)
            self.assertTrue(is_prime(p))
        with self.assertRaises(ValueError):
            generate_prime(1)

    def test_variant_and_crt(self):
        data = variant_result()
        self.assertEqual((data["n"], data["phi"], data["d"]), (5183, 5040, 3287))
        self.assertEqual(data["restored"], 1527)
        self.assertTrue(data["builtin_matches"])
        self.assertEqual(data["multiplicative"]["product"], data["multiplicative"]["encrypted_product"])
        key = Key(5183, 23, 3287, 73, 71)
        for message in (0, 1, 71, 73, 1527, 5182):
            ciphertext = encrypt_number(message, key)
            self.assertEqual(private_operation(key)(ciphertext), message)
            self.assertEqual(private_operation(key, True)(ciphertext), message)


class SystemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = generate_key(1024)
        cls.other = generate_key(1024)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.public = self.root / "public.key"
        self.private = self.root / "private.key"
        write_new(self.public, serialize(self.key.public()), 0o644)
        write_new(self.private, serialize(self.key), 0o600)

    def encode(self, data):
        output = io.BytesIO()
        encrypt_stream(io.BytesIO(data), output, self.key.public(), len(data))
        return output.getvalue()

    def test_keys(self):
        restored = load_key(self.private, True)
        self.assertEqual(restored, self.key)
        self.assertEqual(load_key(self.public), self.key.public())
        self.assertEqual(self.key.n.bit_length(), 1024)
        self.assertEqual(self.private.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            load_key(self.public, True)
        with self.assertRaises(ValueError):
            load_key(self.private)
        data = json.loads(self.private.read_bytes())
        data["d"] = "1"
        broken = self.root / "broken.key"
        broken.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            load_key(broken, True)
        for raw in (b"[]", b"null", b"{", b"x"*16385):
            broken.write_bytes(raw)
            with self.assertRaises(ValueError):
                load_key(broken, True)
        with self.assertRaises(ValueError):
            generate_key(512)

    def test_boundaries(self):
        block = self.key.width - 1
        for size in (0, 1, block-1, block, block+1, 2*block, 2561):
            with self.subTest(size=size):
                raw = bytes(i % 256 for i in range(size))
                encrypted = self.encode(raw)
                expected = HEADER.size + ((size + block - 1) // block) * self.key.width
                self.assertEqual(len(encrypted), expected)
                for crt in (False, True):
                    restored = io.BytesIO()
                    decrypt_stream(io.BytesIO(encrypted), restored, self.key, crt)
                    self.assertEqual(restored.getvalue(), raw)
        raw = bytes(block * 2)
        encrypted = self.encode(raw)
        self.assertEqual(encrypted, self.encode(raw))
        self.assertEqual(encrypted[HEADER.size:HEADER.size+self.key.width],
                         encrypted[HEADER.size+self.key.width:])

    def test_damage_and_wrong_keys(self):
        encrypted = self.encode(bytes(range(256)) * 2)
        cases = [b"", encrypted[:40], encrypted[:-1], encrypted + b"x"]
        for pos in (0, 8, 17, 20, 50, HEADER.size+5, len(encrypted)-1):
            changed = bytearray(encrypted)
            changed[pos] ^= 1
            cases.append(changed)
        for data in cases:
            with self.subTest(size=len(data)):
                with self.assertRaises(ValueError):
                    decrypt_stream(io.BytesIO(data), io.BytesIO(), self.key)
        for key in (self.key.public(), self.other):
            with self.assertRaises(ValueError):
                decrypt_stream(io.BytesIO(encrypted), io.BytesIO(), key)

    def test_files_signatures_and_atomic_failure(self):
        source, cipher, restored = [self.root / name for name in ("source", "cipher", "restored")]
        source.write_bytes(b"\x00\x00binary\xff" * 50)
        process_file(source, cipher, self.key.public())
        process_file(cipher, restored, self.key, decrypt=True, crt=True)
        self.assertEqual(source.read_bytes(), restored.read_bytes())
        sig = self.root / "signature"
        sign_file(source, sig, self.key, True)
        verify_file(source, sig, self.key.public())
        for wrong in (self.other.public(),):
            with self.assertRaises(ValueError):
                verify_file(source, sig, wrong)
        source.write_bytes(source.read_bytes() + b"x")
        with self.assertRaises(ValueError):
            verify_file(source, sig, self.key.public())
        restored.write_bytes(b"KEEP")
        cipher.write_bytes(cipher.read_bytes()[:-1])
        with self.assertRaises(ValueError):
            process_file(cipher, restored, self.key, decrypt=True)
        self.assertEqual(restored.read_bytes(), b"KEEP")
        absent = self.root / "absent"
        with self.assertRaises(ValueError):
            process_file(cipher, absent, self.key, decrypt=True)
        self.assertFalse(absent.exists())
        self.assertEqual(list(self.root.glob(".rsa4-*")), [])
        with self.assertRaises(ValueError):
            process_file(source, source, self.key.public())
        alias = self.root / "alias"
        os.link(source, alias)
        with self.assertRaises(ValueError):
            distinct_paths(source, alias)

    def test_hybrid(self):
        source, cipher, restored = [self.root / name for name in ("source", "cipher", "restored")]
        for raw in (b"", b"x", bytes(range(256))*257):
            source.write_bytes(raw)
            process_file(source, cipher, self.key.public(), hybrid=True)
            first = cipher.read_bytes()
            process_file(source, cipher, self.key.public(), hybrid=True)
            self.assertNotEqual(first, cipher.read_bytes())
            process_file(cipher, restored, self.key, decrypt=True, crt=True, hybrid=True)
            self.assertEqual(restored.read_bytes(), raw)
        encrypted = cipher.read_bytes()
        for data in (encrypted[:-1], encrypted+b"x", encrypted[:-1]+bytes([encrypted[-1]^1])):
            cipher.write_bytes(data)
            restored.write_bytes(b"KEEP")
            with self.assertRaises(ValueError):
                process_file(cipher, restored, self.key, decrypt=True, hybrid=True)
            self.assertEqual(restored.read_bytes(), b"KEEP")
        cipher.write_bytes(encrypted)
        with self.assertRaises(ValueError):
            process_file(cipher, restored, self.other, decrypt=True, hybrid=True)

    def test_cli_numbers_and_text(self):
        def call(*args):
            output = io.StringIO()
            with redirect_stdout(output):
                run(list(args))
            return output.getvalue().rstrip("\n")

        ciphertext = call("encrypt-number", "--key", str(self.public), "--value", "1527")
        self.assertEqual(call("decrypt-number", "--key", str(self.private),
                              "--value", ciphertext, "--crt"), "1527")
        for text in ("", "Русский текст, ёжик, 123!\nВторая строка", "я"*200):
            encrypted = call("encrypt-text", "--key", str(self.public), "--value", text)
            base64.b64decode(encrypted, validate=True)
            self.assertEqual(call("decrypt-text", "--key", str(self.private),
                                  "--value", encrypted, "--crt"), text)
        for number in (-1, self.key.n):
            with self.assertRaises(ValueError):
                call("encrypt-number", "--key", str(self.public), "--value", str(number))
        with self.assertRaises(ValueError):
            call("decrypt-text", "--key", str(self.private), "--value", "!!!")
        with self.assertRaises(ValueError):
            call("genkeys", "--pub", str(self.public), "--priv", str(self.private))


if __name__ == "__main__":
    unittest.main()