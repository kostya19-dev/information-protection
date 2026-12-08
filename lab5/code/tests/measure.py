import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hybrid import keygen
from demo import sha256


def main():
    root = Path(__file__).resolve().parents[1]
    results = []
    environment = {**os.environ, "LAB5_MEASURE_PASSWORD": "temporary-measure-password"}
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        keygen(work / "public.pem", work / "private.pem", b"temporary-measure-password")
        for mib in (1, 16, 64):
            source, encrypted, restored = work / "input", work / "input.enc", work / "restored"
            with source.open("wb") as stream:
                for _ in range(mib):
                    stream.write(bytes(range(256)) * 4096)
            encrypt_times, decrypt_times, memory = [], [], []
            for _ in range(3):
                for command, target, key, values in (
                    ("encrypt", encrypted, "public.pem", encrypt_times),
                    ("decrypt", restored, "private.pem", decrypt_times)
                ):
                    incoming = source if command == "encrypt" else encrypted
                    args = ["/usr/bin/time", "-f", "%M", "-o", str(work / "rss.txt"),
                            sys.executable, str(root / "hybrid.py"), command,
                            str(incoming), str(target), "--key", str(work / key)]
                    if command == "decrypt":
                        args += ["--password-env", "LAB5_MEASURE_PASSWORD"]
                    start = time.perf_counter()
                    subprocess.run(args, env=environment, check=True, stdout=subprocess.DEVNULL)
                    values.append(time.perf_counter() - start)
                    memory.append(int((work / "rss.txt").read_text()))
                assert sha256(source) == sha256(restored)
                encrypted.unlink()
                restored.unlink()
            results.append({"mib": mib, "encrypt_seconds": encrypt_times,
                            "decrypt_seconds": decrypt_times,
                            "encrypt_median": statistics.median(encrypt_times),
                            "decrypt_median": statistics.median(decrypt_times),
                            "rss_kib": memory, "max_rss_kib": max(memory)})
    output = root.parent / "report" / "data" / "measurements.json"
    output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(output.read_text())


if __name__ == "__main__":
    main()
