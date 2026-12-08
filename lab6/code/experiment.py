from collections import Counter
import hashlib
import hmac
import json
from pathlib import Path
import platform
from time import perf_counter

import lab6


def main():
    target = Path(__file__).resolve().parents[1] / "report" / "data"
    target.mkdir(parents=True, exist_ok=True)
    v = lab6.variant(lab6.VARIANT)
    key, msg = v["K"], v["M"]
    collisions = []
    for run in range(5):
        started = perf_counter()
        a, b, digest, attempts = lab6.birthday_collision(v["collision_bits"])
        collisions.append({"run": run + 1, "a": a.hex(), "b": b.hex(),
                           "hash": digest.hex(), "attempts": attempts,
                           "seconds": perf_counter() - started})
        assert a != b and lab6.truncated(a, 32) == lab6.truncated(b, 32)
    password = "Учебный-пароль-2026"
    first, second = lab6.store_password(password), lab6.store_password(password)
    timings = []
    for _ in range(10):
        started = perf_counter()
        assert lab6.check_password(password, first)
        timings.append(perf_counter() - started)
    counts = lab6.avalanche_counts(msg, 256)
    extended = msg.ljust(32, b".")
    unique_counts = lab6.avalanche_counts(extended, 256)
    changed = msg.replace(b"role=user", b"role=admin")
    result = {
        "python": platform.python_version(), "platform": platform.platform(),
        "variant": 3, "message": msg.decode(), "key": key.hex(),
        "sha256": hashlib.sha256(msg).hexdigest(), "message_bits": 8 * len(msg),
        "avalanche": counts, "avalanche_mean": sum(counts) / len(counts),
        "unique_avalanche": unique_counts,
        "unique_avalanche_mean": sum(unique_counts) / len(unique_counts),
        "extended_message": extended.decode(),
        "histogram": dict(sorted(Counter(counts).items())),
        "crc_100_trials": lab6.crc_is_linear(), "collisions": collisions,
        "mean_attempts": sum(row["attempts"] for row in collisions) / 5,
        "naive_mac": lab6.naive_mac(key, msg), "hmac": lab6.hmac_mac(key, msg),
        "original_verified": lab6.hmac_verify(key, msg, lab6.hmac_mac(key, msg)),
        "tampered_old_tag": lab6.tampered_demo(key, msg),
        "tampered_new_tag": lab6.hmac_verify(key, changed, lab6.hmac_mac(key, changed)),
        "manual_matches": lab6.manual_hmac(key, msg) == hmac.new(key, msg, lab6.HASH_NAME).digest(),
        "password_records": [first, second], "wrong_password": lab6.check_password("wrong", first),
        "password_seconds": timings, "password_mean_seconds": sum(timings) / len(timings),
        "dictionary_days": sum(timings) / len(timings) * 10_000_000 / 86400,
    }
    text = json.dumps(result, ensure_ascii=False, indent=2)
    (target / "results.json").write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
