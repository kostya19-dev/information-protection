import hashlib
import io
import json
import platform
from pathlib import Path
import sys
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from formats import decrypt_stream, encrypt_stream
from keys import generate_key, serialize

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "measure"
OUT.mkdir(parents=True, exist_ok=True)
data = bytes(range(256)) * 400
results = []
for bits in (1024, 2048, 3072):
    start = perf_counter()
    key = generate_key(bits)
    generated = perf_counter() - start
    ciphertext = io.BytesIO()
    start = perf_counter()
    encrypt_stream(io.BytesIO(data), ciphertext, key.public(), len(data))
    encrypted = perf_counter() - start
    timings = {}
    for crt in (False, True):
        restored = io.BytesIO()
        start = perf_counter()
        decrypt_stream(io.BytesIO(ciphertext.getvalue()), restored, key, crt)
        timings["crt" if crt else "ordinary"] = perf_counter() - start
        if restored.getvalue() != data:
            raise RuntimeError("Замер не восстановил файл")
    row = {"bits": bits, "generate_s": generated, "encrypt_s": encrypted,
           "decrypt_s": timings["ordinary"], "crt_s": timings["crt"],
           "speedup": timings["ordinary"] / timings["crt"],
           "cipher_bytes": len(ciphertext.getvalue())}
    results.append(row)
    print(json.dumps(row), flush=True)
    (OUT / "results.json").write_text(
        json.dumps({"python": platform.python_version(), "platform": platform.platform(),
                    "file_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                    "repetitions": 1, "results": results}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    if bits == 3072:
        (OUT / "public.key").write_bytes(serialize(key.public()))
        private = OUT / "private.key"
        with private.open("wb") as target:
            private.chmod(0o600)
            target.write(serialize(key))