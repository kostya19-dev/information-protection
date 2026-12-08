import hashlib
import hmac
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lab6


class Lab6Tests(unittest.TestCase):
    def test_variant(self):
        v = lab6.variant(3)
        self.assertEqual(v["M"], b"user=student03&role=user")
        self.assertEqual(len(v["K"]), 16)
        self.assertEqual(v["hash_name"], "sha3_256")
        self.assertEqual(v["collision_bits"], 32)
        with self.assertRaises(ValueError):
            lab6.variant(0)

    def test_hamming(self):
        self.assertEqual(lab6.hamming(b"\x00\xff", b"\xff\x00"), 16)
        with self.assertRaises(ValueError):
            lab6.hamming(b"a", b"ab")

    def test_avalanche(self):
        msg = bytes(range(32))
        expected = []
        for i in range(256):
            changed = bytearray(msg)
            changed[i // 8] ^= 1 << (i % 8)
            a, b = hashlib.sha256(msg).digest(), hashlib.sha256(changed).digest()
            expected.append(bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1"))
        self.assertEqual(lab6.avalanche_counts(msg), expected)
        self.assertTrue(120 < lab6.avalanche(msg) < 136)
        with self.assertRaises(ValueError):
            lab6.avalanche(b"")

    def test_crc(self):
        self.assertTrue(lab6.crc_is_linear(100, 47))

    def test_truncation(self):
        for bits in (1, 7, 8, 13, 32, 255, 256):
            result = lab6.truncated(b"abc", bits)
            self.assertEqual(int.from_bytes(result, "big") >> ((-bits) % 8),
                             int.from_bytes(hashlib.sha256(b"abc").digest(), "big") >> (256 - bits))

    def test_collision(self):
        a, b, digest, count = lab6.birthday_collision(12)
        self.assertNotEqual(a, b)
        self.assertEqual(lab6.truncated(a, 12), digest)
        self.assertEqual(lab6.truncated(b, 12), digest)
        self.assertGreater(count, 1)

    def test_manual_hmac(self):
        for algorithm in ("sha256", "sha512", "sha3_256", "blake2b", "sha384"):
            block = hashlib.new(algorithm).block_size
            for size in (0, 1, block - 1, block, block + 1, 2 * block):
                key = bytes(i % 256 for i in range(size))
                for msg in (b"", b"abc", bytes(range(256))):
                    self.assertEqual(lab6.manual_hmac(key, msg, algorithm),
                                     hmac.new(key, msg, algorithm).digest())

    def test_verification(self):
        key, msg = b"key", b"user=x&role=user"
        tag = lab6.hmac_mac(key, msg)
        self.assertEqual(len(tag), 32)
        self.assertTrue(lab6.hmac_verify(key, msg, tag))
        self.assertFalse(lab6.hmac_verify(b"other", msg, tag))
        self.assertFalse(lab6.tampered_demo(key, msg))
        for bad in (None, "f", "z" * 32, "я" * 32):
            self.assertFalse(lab6.hmac_verify(key, msg, bad))
        changed = msg.replace(b"user", b"admin")
        self.assertTrue(lab6.hmac_verify(key, changed, lab6.hmac_mac(key, changed)))

    def test_passwords(self):
        first = lab6.store_password("пароль")
        second = lab6.store_password("пароль")
        self.assertNotEqual(first["salt"], second["salt"])
        self.assertNotEqual(first["hash"], second["hash"])
        self.assertTrue(lab6.check_password("пароль", first))
        self.assertFalse(lab6.check_password("неверно", first))
        for bad in ({}, {**first, "iterations": -1}, {**first, "salt": "zz"}):
            self.assertFalse(lab6.check_password("пароль", bad))


if __name__ == "__main__":
    unittest.main()
