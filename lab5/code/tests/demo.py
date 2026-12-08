import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

import cryptography

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aes128 import AES128
from verify_rar import verify


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def main():
    root = Path(__file__).resolve().parents[1]
    output = root.parent / "report" / "data"
    output.mkdir(parents=True, exist_ok=True)
    transcript, records = [], []
    environment = {**os.environ, "LAB5_DEMO_PASSWORD": "temporary-demo-password"}
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)

        def run(arguments, success=True):
            result = subprocess.run([sys.executable, str(root / "hybrid.py"), *arguments],
                                    cwd=work, env=environment, capture_output=True, text=True)
            transcript.append("$ python3 hybrid.py " + " ".join(arguments))
            transcript.append((result.stdout + result.stderr).strip())
            transcript.append(f"exit={result.returncode}")
            if (result.returncode == 0) != success:
                raise RuntimeError(result.stdout + result.stderr)

        run(["keygen", "--public", "public.pem", "--private", "private.pem",
             "--password-env", "LAB5_DEMO_PASSWORD"])
        for name in ("message.txt", "archive.rar"):
            (work / name).write_bytes((root / "samples" / name).read_bytes())
            run(["encrypt", name, name + ".enc", "--key", "public.pem"])
            run(["decrypt", name + ".enc", "restored-" + name, "--key", "private.pem",
                 "--password-env", "LAB5_DEMO_PASSWORD"])
            original, restored = sha256(work / name), sha256(work / ("restored-" + name))
            assert original == restored
            record = {"name": name, "bytes": (work / name).stat().st_size,
                      "encrypted_bytes": (work / (name + ".enc")).stat().st_size,
                      "sha256_original": original, "sha256_restored": restored,
                      "equal": True}
            records.append(record)
            transcript.extend([f"SHA-256 original {name}: {original}",
                               f"SHA-256 restored {name}: {restored}", "MATCH"])
        rar = verify(work / "restored-archive.rar", work / "message.txt")
        transcript.append("libarchive: " + json.dumps(rar, ensure_ascii=False))
        environment["LAB5_DEMO_PASSWORD"] = "wrong-password"
        run(["decrypt", "message.txt.enc", "wrong.txt", "--key", "private.pem",
             "--password-env", "LAB5_DEMO_PASSWORD"], False)
        assert not (work / "wrong.txt").exists()
        environment["LAB5_DEMO_PASSWORD"] = "temporary-demo-password"
        damaged = bytearray((work / "message.txt.enc").read_bytes())
        damaged[278] ^= 1
        (work / "damaged.enc").write_bytes(damaged)
        run(["decrypt", "damaged.enc", "damaged.txt", "--key", "private.pem",
             "--password-env", "LAB5_DEMO_PASSWORD"], False)
        assert not (work / "damaged.txt").exists()
    plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    aes = AES128(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
    encrypted = aes.encrypt_block(plain)
    assert encrypted.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert aes.decrypt_block(encrypted) == plain
    transcript.append("AES-128 FIPS 197: " + encrypted.hex() + " PASS")
    data = {"variant": 3, "group_number": 3, "python": platform.python_version(),
            "platform": platform.platform(), "cryptography": cryptography.__version__,
            "files": records, "rar": rar, "fips_ciphertext": encrypted.hex()}
    (output / "demo.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (output / "transcript.txt").write_text("\n".join(transcript) + "\n", encoding="utf-8")
    print("\n".join(transcript))


if __name__ == "__main__":
    main()
