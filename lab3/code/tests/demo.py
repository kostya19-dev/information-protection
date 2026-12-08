from pathlib import Path
import hashlib
import json
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "out" / "demo"
BASE.mkdir(parents=True, exist_ok=True)
OUT = Path(tempfile.mkdtemp(prefix="run-", dir=BASE))
PROGRAM = ROOT / "out" / "rsa"
ENV = dict(os.environ, LAB3_PASSWORD="demo-master-password")
PUBLIC = OUT / "public.json"
PRIVATE = OUT / "private.json"


def run(*args, success=True, env=None):
    result = subprocess.run(
        [str(PROGRAM), *map(str, args)],
        env=ENV if env is None else env,
        text=True,
        capture_output=True,
        cwd=ROOT,
    )
    if (result.returncode == 0) != success:
        raise RuntimeError(result.stdout + result.stderr)
    return result


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(65536), b""):
            value.update(block)
    return value.hexdigest()


run("keygen", "-bits", "2048", "-public", PUBLIC, "-private", PRIVATE)
if PRIVATE.stat().st_mode & 0o777 != 0o600:
    raise RuntimeError("Неверные права закрытого ключа")

results = []
for size in (0, 1, 190, 191, 256, 257, 65535, 65536, 65537, 5 * 1024 * 1024 + 17):
    source = OUT / f"source-{size}.bin"
    encrypted = OUT / f"encrypted-{size}.rsa"
    restored = OUT / f"restored-{size}.bin"
    signature = OUT / f"source-{size}.sig"
    source.write_bytes((bytes(range(256)) * ((size + 255) // 256))[:size])
    run("encrypt", "-public", PUBLIC, "-in", source, "-out", encrypted)
    run("decrypt", "-private", PRIVATE, "-in", encrypted, "-out", restored)
    if digest(source) != digest(restored):
        raise RuntimeError(f"Файл {size} байт не восстановлен")
    run("sign", "-private", PRIVATE, "-in", source, "-sig", signature)
    run("verify", "-public", PUBLIC, "-in", source, "-sig", signature)
    results.append({"size": size, "cipher_size": encrypted.stat().st_size, "sha256": digest(source), "result": "OK"})
    print(f"{size} байт: восстановление и подпись OK")

target = OUT / "preserved.bin"
target.write_bytes(b"KEEP")
cipher = OUT / "encrypted-65537.rsa"
wrong = dict(ENV, LAB3_PASSWORD="wrong-password")
run("decrypt", "-private", PRIVATE, "-in", cipher, "-out", target, success=False, env=wrong)
if target.read_bytes() != b"KEEP":
    raise RuntimeError("Неверный пароль изменил выходной файл")

damaged = OUT / "damaged.rsa"
payload = bytearray(cipher.read_bytes())
payload[-1] ^= 1
damaged.write_bytes(payload)
run("decrypt", "-private", PRIVATE, "-in", damaged, "-out", target, success=False)
if target.read_bytes() != b"KEEP":
    raise RuntimeError("Повреждённый контейнер изменил выходной файл")

modified = OUT / "modified.bin"
modified.write_bytes(b"changed")
run("verify", "-public", PUBLIC, "-in", modified, "-sig", OUT / "source-1.sig", success=False)
run("keygen", "-public", PUBLIC, "-private", PRIVATE, success=False)
results.append({"check": "Неверный пароль, повреждение, изменённый файл, перезапись ключей", "result": "отказ"})
(OUT / "results.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print("Отказы при неверном пароле, повреждении и изменении подписанного файла: OK")
print(f"Результаты: {OUT}")