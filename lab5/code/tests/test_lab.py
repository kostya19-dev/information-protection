import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import hybrid
from aes128 import AES128, SBOX, INV_SBOX, mix_columns, shift_rows


class AESTests(unittest.TestCase):
    def test_fips_vector(self):
        aes = AES128(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        encrypted = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes.encrypt_block(plain), encrypted)
        self.assertEqual(aes.decrypt_block(encrypted), plain)
        self.assertEqual(bytes(aes.round_keys[10]).hex(), "13111d7fe3944a17f307a78b4d2b30c5")

    def test_differential_100_blocks(self):
        generator = random.Random(5)
        for _ in range(100):
            key, plain = generator.randbytes(16), generator.randbytes(16)
            aes = AES128(key)
            reference = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
            expected = reference.update(plain) + reference.finalize()
            self.assertEqual(aes.encrypt_block(plain), expected)
            self.assertEqual(aes.decrypt_block(expected), plain)

    def test_inverse_transforms(self):
        self.assertEqual([INV_SBOX[SBOX[x]] for x in range(256)], list(range(256)))
        state = list(range(16))
        self.assertEqual(shift_rows(shift_rows(state), True), state)
        self.assertEqual(mix_columns(mix_columns(state), True), state)

    def test_invalid_sizes(self):
        with self.assertRaises(ValueError):
            AES128(b"short")
        for method in (AES128(bytes(16)).encrypt_block, AES128(bytes(16)).decrypt_block):
            with self.assertRaises(ValueError):
                method(bytes(15))


class HybridTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory()
        cls.public = Path(cls.keys.name) / "public.pem"
        cls.private = Path(cls.keys.name) / "private.pem"
        cls.password = b"test-password-lab5"
        hybrid.keygen(cls.public, cls.private, cls.password)
        cls.other_public = Path(cls.keys.name) / "other-public.pem"
        cls.other_private = Path(cls.keys.name) / "other-private.pem"
        hybrid.keygen(cls.other_public, cls.other_private, cls.password)

    @classmethod
    def tearDownClass(cls):
        cls.keys.cleanup()

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "source.bin"
        self.encrypted = self.root / "encrypted.enc"
        self.output = self.root / "restored.bin"

    def prepare(self, data=b"A laboratory file\x00\xff" * 100):
        self.source.write_bytes(data)
        hybrid.encrypt(self.source, self.encrypted, self.public)

    def reject(self, password=None, key=None):
        with self.assertRaises(hybrid.LabError):
            hybrid.decrypt(self.encrypted, self.output, key or self.private,
                           self.password if password is None else password)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".hybrid-*")))

    def test_roundtrip_boundaries(self):
        for size in (0, 1, 15, 16, 17, 31, 32, 33, 1048575, 1048576, 1048577, 3145745):
            with self.subTest(size=size):
                data = (bytes(range(256)) * (size // 256 + 1))[:size]
                self.prepare(data)
                hybrid.decrypt(self.encrypted, self.output, self.private, self.password)
                self.assertEqual(self.output.read_bytes(), data)
                self.assertEqual(self.encrypted.stat().st_size,
                                 310 + 16 * (size // 16 + 1))
                self.encrypted.unlink()
                self.output.unlink()

    def test_small_stream_chunks(self):
        for chunk_size in (1, 7, 16, 31, 33):
            with self.subTest(chunk_size=chunk_size), patch.object(hybrid, "CHUNK_SIZE", chunk_size):
                self.prepare()
                hybrid.decrypt(self.encrypted, self.output, self.private, self.password)
                self.assertEqual(self.source.read_bytes(), self.output.read_bytes())
                self.encrypted.unlink()
                self.output.unlink()

    def test_text_and_rar(self):
        samples = Path(__file__).resolve().parents[1] / "samples"
        for name in ("message.txt", "archive.rar"):
            with self.subTest(name=name):
                self.prepare((samples / name).read_bytes())
                hybrid.decrypt(self.encrypted, self.output, self.private, self.password)
                self.assertEqual(self.source.read_bytes(), self.output.read_bytes())
                self.encrypted.unlink()
                self.output.unlink()

    def test_fresh_randomness(self):
        self.prepare()
        second = self.root / "second.enc"
        hybrid.encrypt(self.source, second, self.public)
        first_data, second_data = self.encrypted.read_bytes(), second.read_bytes()
        self.assertNotEqual(first_data[6:262], second_data[6:262])
        self.assertNotEqual(first_data[262:278], second_data[262:278])
        self.assertNotEqual(first_data[278:], second_data[278:])

    def test_wrong_password(self):
        self.prepare()
        self.reject(password=b"wrong")

    def test_wrong_private_key(self):
        self.prepare()
        self.reject(key=self.other_private)

    def test_corrupt_every_field(self):
        self.prepare()
        original = self.encrypted.read_bytes()
        for offset in (0, 4, 5, 6, 100, 261, 262, 277, 278, len(original) - 33, len(original) - 1):
            with self.subTest(offset=offset):
                modified = bytearray(original)
                modified[offset] ^= 1
                self.encrypted.write_bytes(modified)
                self.reject()

    def test_truncated_and_extended(self):
        self.prepare()
        original = self.encrypted.read_bytes()
        for end in (0, 1, 5, 6, 261, 277, 278, 309, len(original) - 1, len(original) - 16):
            with self.subTest(end=end):
                self.encrypted.write_bytes(original[:end])
                self.reject()
        self.encrypted.write_bytes(original + bytes(16))
        self.reject()

    def test_authenticate_before_plaintext(self):
        self.prepare()
        data = self.encrypted.read_bytes()
        self.encrypted.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with patch.object(hybrid, "output_file") as output:
            self.reject()
            output.assert_not_called()

    def test_invalid_authenticated_padding(self):
        self.prepare(bytes(16))
        data = bytearray(self.encrypted.read_bytes())
        private = hybrid.load_key(self.private, self.password, private=True)
        material = private.decrypt(bytes(data[6:262]), hybrid.oaep())
        data[293] ^= 16
        mac = hmac.HMAC(material[32:], hashes.SHA256())
        mac.update(bytes(data[:-32]))
        data[-32:] = mac.finalize()
        self.encrypted.write_bytes(data)
        self.reject()

    def test_existing_output_is_preserved(self):
        self.prepare()
        self.output.write_bytes(b"keep me")
        for operation in (
            lambda: hybrid.encrypt(self.source, self.output, self.public),
            lambda: hybrid.decrypt(self.encrypted, self.output, self.private, self.password)
        ):
            with self.assertRaises(hybrid.LabError):
                operation()
            self.assertEqual(self.output.read_bytes(), b"keep me")

    def test_same_input_output(self):
        self.prepare()
        original = self.source.read_bytes()
        with self.assertRaises(hybrid.LabError):
            hybrid.encrypt(self.source, self.source, self.public)
        self.assertEqual(self.source.read_bytes(), original)

    def test_private_key_is_encrypted(self):
        self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", self.private.read_bytes())
        with self.assertRaises(TypeError):
            serialization.load_pem_private_key(self.private.read_bytes(), None)
        if os.name == "posix":
            self.assertEqual(self.private.stat().st_mode & 0o777, 0o600)

    def test_keygen_rejects_empty_password_and_same_path(self):
        for public, private, password in (
            (self.root / "pub", self.root / "priv", b""),
            (self.root / "same", self.root / "same", self.password)
        ):
            with self.assertRaises(hybrid.LabError):
                hybrid.keygen(public, private, password)
            self.assertFalse(public.exists())
            self.assertFalse(private.exists())

    def test_keygen_does_not_overwrite(self):
        original = self.private.read_bytes()
        with self.assertRaises(hybrid.LabError):
            hybrid.keygen(self.public, self.private, self.password)
        self.assertEqual(self.private.read_bytes(), original)

    def test_keygen_rolls_back_failed_pair(self):
        private = self.root / "private.pem"
        with self.assertRaises(OSError):
            hybrid.keygen(self.root / "missing" / "public.pem", private, self.password)
        self.assertFalse(private.exists())

    def test_cli_failure(self):
        self.prepare()
        command = [sys.executable, str(Path(hybrid.__file__)), "decrypt",
                   str(self.encrypted), str(self.output), "--key", str(self.private),
                   "--password-env", "LAB5_TEST_PASSWORD"]
        result = subprocess.run(command, env={**os.environ, "LAB5_TEST_PASSWORD": "wrong"},
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Ошибка:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
