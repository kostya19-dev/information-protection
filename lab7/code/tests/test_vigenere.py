from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vigenere import ALPHABETS, analyze, coincidence, kasiski, recover_key, transform


class VigenereTests(unittest.TestCase):
    def test_known_vector(self):
        self.assertEqual(transform("ATTACKATDAWN", "LEMON", "en"), "LXFOPVEFRNHR")
        self.assertEqual(transform("LXFOPVEFRNHR", "LEMON", "en", True), "ATTACKATDAWN")

    def test_preservation(self):
        for language, alphabet in ALPHABETS.items():
            text = alphabet + " 123,!?\n" + alphabet.lower() + "🙂"
            key = alphabet[2:7]
            cipher = transform(text, key, language)
            self.assertEqual(transform(cipher, key, language, True), text)
            for i, char in enumerate(text):
                if char.upper() not in alphabet:
                    self.assertEqual(cipher[i], char)

    def test_key_position(self):
        self.assertEqual(transform("A-A A", "BC", "en"), "B-C B")
        self.assertEqual(transform("ıſA", "B", "en"), "ıſB")
        self.assertEqual(transform("ЁА", "Б", "ru"), "ЁБ")
        self.assertEqual(transform("ЁА", "Б", "ru-yo"), "ЖБ")

    def test_invalid_key(self):
        for key in ("", "123", "KEY"):
            with self.assertRaises(ValueError):
                transform("Текст", key, "ru")

    def test_empty(self):
        self.assertEqual(transform("", "КЛЮЧ"), "")
        self.assertEqual(coincidence([]), 0)
        with self.assertRaises(ValueError):
            analyze("мало")

    def test_ic(self):
        self.assertEqual(coincidence([0, 0, 1, 1]), 1 / 3)

    def test_kasiski(self):
        result = kasiski("ABCXYZABCXYZABC", "en", 12)
        self.assertIn(3, result["votes"])
        self.assertIn(6, result["votes"])

    def test_teacher(self):
        path = Path(__file__).resolve().parents[1] / "data" / "teacher_cipher.txt"
        cipher = path.read_text(encoding="utf-8")
        result = analyze(cipher)
        self.assertEqual(result["key"], "СЕКРЕТЫ")
        self.assertTrue(result["plaintext"].startswith("СОВРЕМЕННЫЕИНФОРМАЦИОННЫЕСИСТЕМЫ"))
        self.assertTrue(result["reencryption_matches"])

    def test_recovery_known_corpus(self):
        path = Path(__file__).resolve().parents[1] / "data" / "plain_100k.txt"
        text = path.read_text(encoding="utf-8")
        for key in ("КЛЮЧ", "КРИПТОГРАФИЧЕСКИЙ"):
            cipher = transform(text, key)
            recovered, _ = recover_key(cipher, len(key))
            self.assertEqual(recovered, key)
            result = analyze(cipher, max_key=24)
            self.assertEqual(result["key"], key)
            self.assertEqual(result["plaintext"], text)


if __name__ == "__main__":
    unittest.main()
