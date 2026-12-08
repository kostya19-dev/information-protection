import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OUT_BASE = ROOT / "out" / "demo"
OUT_BASE.mkdir(parents=True, exist_ok=True)
OUT = Path(tempfile.mkdtemp(prefix="run-", dir=OUT_BASE))
PROGRAM = ROOT / "rsa.py"
PUBLIC, PRIVATE = OUT / "public.key", OUT / "private.key"
transcript = []


def run(*args, success=True):
    result = subprocess.run(
        [sys.executable, str(PROGRAM), *map(str, args)],
        cwd=ROOT, text=True, capture_output=True,
    )
    transcript.append("$ python3 rsa.py " + " ".join(map(str, args)))
    transcript.append((result.stdout + result.stderr).strip())
    if (result.returncode == 0) != success:
        raise RuntimeError(result.stdout + result.stderr)
    return result.stdout.strip()


def sha256(path):
    value = hashlib.sha256()
    with path.open("rb") as source:
        while data := source.read(65536):
            value.update(data)
    return value.hexdigest()


measure = ROOT / "out" / "measure"
if (measure / "private.key").exists():
    shutil.copyfile(measure / "public.key", PUBLIC)
    shutil.copyfile(measure / "private.key", PRIVATE)
    PRIVATE.chmod(0o600)
else:
    run("genkeys", "--bits", 3072, "--pub", PUBLIC, "--priv", PRIVATE)
variant = json.loads(run("variant"))
(OUT / "variant.json").write_text(json.dumps(variant, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
block_size = 383
pdf_source = ROOT / "tests" / "fixtures" / "sample.pdf"
if not pdf_source.is_file():
    raise RuntimeError(f"Не найден PDF для проверки: {pdf_source}")
files = {"sample.pdf": pdf_source.read_bytes(),
         "russian.txt": "Защита информации. Вариант 3. Ёжик и шифрование.\n".encode(),
         "empty.bin": b"", "one.bin": b"\x00",
         "exact-block.bin": bytes(i % 256 for i in range(block_size)),
         "two-blocks.bin": bytes(i % 256 for i in range(2 * block_size))}
results = []
for name, raw in files.items():
    source = OUT / name
    source.write_bytes(raw)
    encrypted, restored = OUT / (name + ".enc"), OUT / ("restored-" + name)
    run("encrypt", "--key", PUBLIC, "--in", source, "--out", encrypted)
    run("decrypt", "--key", PRIVATE, "--in", encrypted, "--out", restored, "--crt")
    original_hash, restored_hash = sha256(source), sha256(restored)
    if source.read_bytes() != restored.read_bytes() or original_hash != restored_hash:
        raise RuntimeError(f"Файлы {name} не совпали")
    results.append({"file": name, "bytes": len(raw), "sha256": original_hash,
                    "restored_sha256": restored_hash, "result": "OK"})
    print(f"{name}: {len(raw)} байт, побайтовое совпадение, SHA-256 {original_hash}", flush=True)

source = OUT / "russian.txt"
signature = OUT / "russian.sig"
run("sign", "--key", PRIVATE, "--in", source, "--sig", signature, "--crt")
run("verify", "--key", PUBLIC, "--in", source, "--sig", signature)
target = OUT / "preserved.bin"
target.write_bytes(b"KEEP")
cipher = OUT / "russian.txt.enc"
run("decrypt", "--key", PUBLIC, "--in", cipher, "--out", target, success=False)
broken = OUT / "broken.enc"
payload = bytearray(cipher.read_bytes())
payload[-1] ^= 1
broken.write_bytes(payload)
run("decrypt", "--key", PRIVATE, "--in", broken, "--out", target, "--crt", success=False)
if target.read_bytes() != b"KEEP":
    raise RuntimeError("Ошибка изменила выходной файл")
other_pub, other_priv = OUT / "other.pub", OUT / "other.priv"
run("genkeys", "--bits", 1024, "--pub", other_pub, "--priv", other_priv)
run("decrypt", "--key", other_priv, "--in", cipher, "--out", target, success=False)
changed = OUT / "changed.txt"
changed.write_bytes(source.read_bytes() + b"x")
run("verify", "--key", PUBLIC, "--in", changed, "--sig", signature, success=False)
hybrid, restored = OUT / "hybrid.enc", OUT / "hybrid-restored.pdf"
run("hybrid-encrypt", "--key", PUBLIC, "--in", OUT / "sample.pdf", "--out", hybrid)
run("hybrid-decrypt", "--key", PRIVATE, "--in", hybrid, "--out", restored, "--crt")
if sha256(OUT / "sample.pdf") != sha256(restored):
    raise RuntimeError("Гибридная схема не восстановила PDF")
text_cipher = run("encrypt-text", "--key", PUBLIC, "--value", "Привет, RSA!")
if run("decrypt-text", "--key", PRIVATE, "--value", text_cipher, "--crt") != "Привет, RSA!":
    raise RuntimeError("Текст не восстановлен")
integer_cipher = run("encrypt-number", "--key", PUBLIC, "--value", "1527")
if run("decrypt-number", "--key", PRIVATE, "--value", integer_cipher, "--crt") != "1527":
    raise RuntimeError("Число не восстановлено")
for check in ("Цифровая подпись", "Гибридное шифрование PDF", "Число и кириллица",
              "Отказ для чужого и открытого ключа", "Отказ при повреждении",
              "Сохранение результата при ошибке"):
    print(check + ": OK", flush=True)
(OUT / "results.json").write_text(
    json.dumps({"bits": 3072, "files": results, "extra_checks": "OK"},
               ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
(OUT / "transcript.txt").write_text("\n".join(transcript) + "\n", encoding="utf-8")
(ROOT / "out" / "demo-latest.txt").write_text(str(OUT.relative_to(ROOT)) + "\n")
print("Результаты:", OUT, flush=True)