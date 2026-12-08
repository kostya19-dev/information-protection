from collections import Counter
import hashlib
import html
import json
from math import log2
from pathlib import Path
import platform
import re
from time import perf_counter

from vigenere import ALPHABETS, analyze, coincidence, letter_indices, transform


def statistics(text, language="ru"):
    values = letter_indices(text, language)
    counts = Counter(values)
    frequencies = [counts[i] / len(values) for i in range(len(ALPHABETS[language]))]
    return {"characters": len(text), "letters": len(values), "ic": coincidence(values),
            "entropy": -sum(p * log2(p) for p in frequencies if p),
            "frequencies": frequencies,
            "sha256": hashlib.sha256(text.encode()).hexdigest()}


def prepare_corpus(root):
    raw = (root / "doc" / "childhood_source.html").read_bytes().decode("cp1251")
    clean = html.unescape(re.sub(r"<[^>]+>", " ", raw))
    clean = re.sub(r"[ \t\r\f\v]+", " ", clean)
    clean = re.sub(r"\n\s*\n", "\n\n", clean)
    start = clean.find("12 августа 18")
    if start < 0:
        raise ValueError("Начало произведения не найдено")
    text = clean[start:start + 100_000]
    if len(text) != 100_000:
        raise ValueError("Недостаточно текста")
    (root / "code" / "data" / "plain_100k.txt").write_text(text, encoding="utf-8")
    return text


def main():
    root = Path(__file__).resolve().parents[1]
    target = root / "report" / "data"
    target.mkdir(parents=True, exist_ok=True)
    plain = prepare_corpus(root)
    result = {"python": platform.python_version(), "platform": platform.platform(),
              "source_url": "http://az.lib.ru/t/tolstoj_lew_nikolaewich/text_0010.shtml",
              "source": "Л. Н. Толстой. Детство (1852). Первые 100 000 символов от начала первой главы.",
              "plain": statistics(plain), "experiments": []}
    for label, key in (("short", "КЛЮЧ"), ("long", "КРИПТОГРАФИЧЕСКИЙ")):
        started = perf_counter()
        cipher = transform(plain, key)
        encrypt_seconds = perf_counter() - started
        (root / "code" / "data" / f"{label}_cipher.txt").write_text(cipher, encoding="utf-8")
        started = perf_counter()
        recovered = analyze(cipher, max_key=24)
        attack_seconds = perf_counter() - started
        restored = recovered.pop("plaintext")
        (target / f"{label}_restored.txt").write_text(restored, encoding="utf-8")
        result["experiments"].append({"label": label, "key": key, "key_length": len(key),
            "encrypt_seconds": encrypt_seconds, "attack_seconds": attack_seconds,
            "statistics": statistics(cipher), "analysis": recovered,
            "key_exact": recovered["key"] == key, "text_exact": restored == plain,
            "text_accuracy": sum(a == b for a, b in zip(plain, restored)) / len(plain)})
    teacher = (root / "code" / "data" / "teacher_cipher.txt").read_text(encoding="utf-8")
    result["teacher"] = analyze(teacher)
    (target / "teacher_plain.txt").write_text(result["teacher"].pop("plaintext"), encoding="utf-8")
    alternative = analyze(teacher, "ru-yo")
    result["teacher_alternative"] = {"alphabet": "ru-yo", "key": alternative["key"],
                                      "score": alternative["ranked"][0]["score"],
                                      "excerpt": alternative["plaintext"][:200]}
    (target / "results.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    summary = {"corpus": result["plain"], "experiments": [
        {k: row[k] for k in ("key", "key_length", "key_exact", "text_exact", "text_accuracy", "encrypt_seconds", "attack_seconds")}
        for row in result["experiments"]], "teacher_key": result["teacher"]["key"],
        "teacher_reencryption": result["teacher"]["reencryption_matches"]}
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
