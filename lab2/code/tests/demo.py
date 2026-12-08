from pathlib import Path
import hashlib
import io
import json
import subprocess
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out" / "demo"
OUT.mkdir(parents=True, exist_ok=True)
PROGRAM = ROOT / "out" / "enigma"
COMMON = ["-key", "SECRET", "-rotors", "1,2,3,4", "-pos", "0,0,0,0", "-plug", "4b-50"]


def run(*args, success=True):
    result = subprocess.run([str(PROGRAM), *map(str, args)], cwd=ROOT, text=True, capture_output=True)
    if (result.returncode == 0) != success:
        raise RuntimeError(result.stdout + result.stderr)
    return result


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def contents(path, kind):
    if kind == "zip":
        with zipfile.ZipFile(path) as archive:
            return {item.filename: archive.read(item) for item in archive.infolist()}
    with tarfile.open(path) as archive:
        return {item.name: archive.extractfile(item).read() for item in archive if item.isfile()}


files = {
    "folder/empty": b"",
    "folder/one": b"A",
    "folder/data.bin": bytes(range(256)) * 1025,
    "public.txt": "Файл без шифрования\n".encode(),
}
results = []
for kind in ("zip", "tar"):
    source = OUT / ("sample." + kind)
    if kind == "zip":
        with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in files.items():
                item = zipfile.ZipInfo(name, date_time=(2026, 10, 12, 12, 0, 0))
                item.compress_type = zipfile.ZIP_DEFLATED
                item.external_attr = 0o100644 << 16
                archive.writestr(item, data)
    else:
        with tarfile.open(source, "w", format=tarfile.PAX_FORMAT) as archive:
            for name, data in files.items():
                item = tarfile.TarInfo(name)
                item.size, item.mode, item.mtime = len(data), 0o644, 1700000000
                archive.addfile(item, io.BytesIO(data))
    encrypted, restored = OUT / (kind + ".egm"), OUT / ("restored." + kind)
    run("-e", *COMMON, "-in", source, "-out", encrypted)
    run("-d", *COMMON, "-in", encrypted, "-out", restored)
    assert digest(source) == digest(restored)
    results.append({"check": kind.upper() + ": весь архив", "result": "побайтовое совпадение", "size": source.stat().st_size})
    selective = OUT / (kind + "-selected.egm")
    selected_output = OUT / ("selected." + kind)
    selection = []
    for name in ("folder/empty", "folder/one", "folder/data.bin"):
        selection += ["-select", name]
    run("-e", *COMMON, "-in", source, "-out", selective, *selection)
    run("-d", *COMMON, "-in", selective, "-out", selected_output)
    assert contents(source, kind) == contents(selected_output, kind)
    results.append({"check": kind.upper() + ": выборочные файлы", "result": "содержимое восстановлено"})
    restored.write_bytes(b"KEEP")
    result = run("-d", "-key", "WRONG", "-in", encrypted, "-out", restored, success=False)
    assert restored.read_bytes() == b"KEEP" and "HMAC" in result.stderr
    results.append({"check": kind.upper() + ": неверный ключ", "result": "отказ, выход сохранён"})
    damaged = OUT / (kind + "-damaged.egm")
    payload = bytearray(encrypted.read_bytes())
    payload[len(payload) // 2] ^= 1
    damaged.write_bytes(payload)
    result = run("-d", *COMMON, "-in", damaged, "-out", restored, success=False)
    assert restored.read_bytes() == b"KEEP" and "HMAC" in result.stderr
    results.append({"check": kind.upper() + ": повреждение", "result": "отказ, выход сохранён"})

known = OUT / "known-header.bin"
with (OUT / "sample.zip").open("rb") as source:
    known.write_bytes(source.read(30))
attack = run("-attack", "-key", "SECRET", "-in", OUT / "zip.egm", "-known", known).stdout.strip()
assert "4b-50" in attack
results.append({"check": "Атака по 30 байтам ZIP", "result": attack})
(OUT / "results.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
for result in results:
    print(result["check"] + ": " + result["result"])
