import argparse
from collections import Counter, defaultdict
import json
from math import gcd, log
from pathlib import Path


ALPHABETS = {
    "en": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "ru": "АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ",
    "ru-yo": "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ",
}
RU_WEIGHTS = {
    "А": 8.01, "Б": 1.59, "В": 4.54, "Г": 1.70, "Д": 2.98, "Е": 8.45,
    "Ё": 0.04, "Ж": 0.94, "З": 1.65, "И": 7.35, "Й": 1.21, "К": 3.49,
    "Л": 4.40, "М": 3.21, "Н": 6.70, "О": 10.97, "П": 2.81, "Р": 4.73,
    "С": 5.47, "Т": 6.26, "У": 2.62, "Ф": 0.26, "Х": 0.97, "Ц": 0.48,
    "Ч": 1.44, "Ш": 0.73, "Щ": 0.36, "Ъ": 0.04, "Ы": 1.90, "Ь": 1.74,
    "Э": 0.32, "Ю": 0.64, "Я": 2.01,
}
EN_WEIGHTS = [8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094,
              6.966, 0.153, 0.772, 4.025, 2.406, 6.749, 7.507, 1.929,
              0.095, 5.987, 6.327, 9.056, 2.758, 0.978, 2.360, 0.150,
              1.974, 0.074]


def frequencies(language):
    alphabet = ALPHABETS[language]
    weights = EN_WEIGHTS if language == "en" else [RU_WEIGHTS[c] for c in alphabet]
    total = sum(weights)
    return [x / total for x in weights]


def letter_indices(text, language):
    alphabet = ALPHABETS[language]
    index = {c: i for i, c in enumerate(alphabet)}
    allowed = set(alphabet + alphabet.lower())
    return [index[c.upper()] for c in text if c in allowed]


def transform(text, key, language="ru", decrypt=False):
    alphabet = ALPHABETS[language]
    index = {c: i for i, c in enumerate(alphabet)}
    allowed = set(alphabet + alphabet.lower())
    if not key or any(c not in allowed for c in key):
        raise ValueError("Ключ должен содержать только буквы выбранного алфавита")
    shifts = [index[c.upper()] for c in key]
    result = []
    position = 0
    sign = -1 if decrypt else 1
    for char in text:
        upper = char.upper()
        if char not in allowed:
            result.append(char)
            continue
        value = alphabet[(index[upper] + sign * shifts[position % len(shifts)]) % len(alphabet)]
        result.append(value.lower() if char.islower() else value)
        position += 1
    return "".join(result)


def coincidence(values):
    length = len(values)
    if length < 2:
        return 0.0
    return sum(n * (n - 1) for n in Counter(values).values()) / (length * (length - 1))


def mean_ic(values, length):
    if length < 1 or length > len(values):
        raise ValueError("Недопустимая длина ключа")
    return sum(coincidence(values[i::length]) for i in range(length)) / length


def kasiski(text, language="ru", max_key=40, sizes=(3, 4, 5)):
    values = letter_indices(text, language)
    distances = []
    examples = []
    for size in sizes:
        if size < 3:
            raise ValueError("Длина n-граммы должна быть не меньше трёх")
        positions = defaultdict(list)
        for i in range(len(values) - size + 1):
            positions[tuple(values[i:i + size])].append(i)
        for ngram, places in positions.items():
            if len(places) < 2:
                continue
            gaps = [b - a for a, b in zip(places, places[1:])]
            distances.extend(gaps)
            if len(examples) < 20:
                examples.append({"ngram": "".join(ALPHABETS[language][v] for v in ngram),
                                 "positions": places, "distances": gaps})
    votes = Counter()
    common = 0
    for distance in distances:
        common = gcd(common, distance)
        for divisor in range(2, min(max_key, distance) + 1):
            if distance % divisor == 0:
                votes[divisor] += 1
    pair_gcds = Counter()
    for a, b in zip(distances, distances[1:]):
        value = gcd(a, b)
        if 2 <= value <= max_key:
            pair_gcds[value] += 1
    return {"votes": dict(votes.most_common()), "gcd": common,
            "pair_gcds": dict(pair_gcds.most_common()), "distance_count": len(distances),
            "examples": examples}


def recover_key(text, length, language="ru"):
    values = letter_indices(text, language)
    if length < 1 or length > len(values):
        raise ValueError("Недопустимая длина ключа")
    alphabet = ALPHABETS[language]
    expected = frequencies(language)
    shifts, scores = [], []
    for position in range(length):
        column = values[position::length]
        counts = Counter(column)
        candidates = []
        for shift in range(len(alphabet)):
            score = sum((counts[(i + shift) % len(alphabet)] - len(column) * p) ** 2
                        / (len(column) * p) for i, p in enumerate(expected))
            candidates.append(score)
        best = min(range(len(alphabet)), key=candidates.__getitem__)
        shifts.append(best)
        scores.append(candidates[best])
    key = "".join(alphabet[i] for i in shifts)
    return key, scores


def primitive_key(key):
    for size in range(1, len(key) + 1):
        if len(key) % size == 0 and key == key[:size] * (len(key) // size):
            return key[:size]
    return key


def analyze(text, language="ru", max_key=40):
    values = letter_indices(text, language)
    if len(values) < 20 or max_key < 1:
        raise ValueError("Для анализа нужно хотя бы 20 букв и положительная граница")
    maximum = min(max_key, len(values) // 2)
    repeats = kasiski(text, language, maximum)
    candidates = []
    for length in range(1, maximum + 1):
        key, scores = recover_key(text, length, language)
        score = sum(scores) / len(values) + length * log(len(values)) / len(values)
        candidates.append({"length": length, "ic": mean_ic(values, length),
                           "votes": repeats["votes"].get(length, 0), "key": key,
                           "chi2": sum(scores), "score": score})
    ranked = sorted(candidates, key=lambda row: row["score"])
    best = ranked[0]
    key = primitive_key(best["key"])
    plain = transform(text, key, language, True)
    return {"language": language, "alphabet": ALPHABETS[language],
            "letters": len(values), "global_ic": coincidence(values),
            "reference_ic": sum(p * p for p in frequencies(language)),
            "key": key, "length": len(key), "candidates": candidates,
            "ranked": ranked[:10], "kasiski": repeats, "plaintext": plain,
            "reencryption_matches": transform(plain, key, language) == text}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("encrypt", "decrypt", "analyze"))
    parser.add_argument("--alphabet", choices=ALPHABETS, default="ru")
    parser.add_argument("--key")
    parser.add_argument("--length", type=int)
    parser.add_argument("--max-key", type=int, default=40)
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        source, target = Path(args.input), Path(args.output)
        if source.resolve() == target.resolve() or target.exists():
            raise ValueError("Результат должен записываться в новый отдельный файл")
        text = source.read_text(encoding="utf-8")
        if args.command == "analyze":
            result = analyze(text, args.alphabet, args.max_key)
            if args.length is not None:
                key, _ = recover_key(text, args.length, args.alphabet)
                result["forced_key"] = key
                result["forced_plaintext"] = transform(text, key, args.alphabet, True)
            output = json.dumps(result, ensure_ascii=False, indent=2)
        else:
            output = transform(text, args.key, args.alphabet, args.command == "decrypt")
        with target.open("x", encoding="utf-8", newline="") as stream:
            stream.write(output)
        print("Сохранено:", target)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Ошибка: {error}\n")


if __name__ == "__main__":
    main()
