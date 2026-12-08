from pathlib import Path
import hashlib
import json
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = ROOT / "out" / "enigma"
RESULT = ROOT / "out" / "memory.json"


class Zeros:
    def read(self, size):
        return bytes(size)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


results = []
with tempfile.TemporaryDirectory(prefix="enigma-memory-") as directory:
    work = Path(directory)
    for mib in (8, 64):
        source = work / "data.tar"
        with tarfile.open(source, "w", format=tarfile.USTAR_FORMAT) as archive:
            item = tarfile.TarInfo("data.bin")
            item.size = mib * 1024 * 1024
            archive.addfile(item, Zeros())
        for mode in ("full", "selected"):
            enc, dec = work / "data.egm", work / "restored.tar"
            for operation in ("encrypt", "decrypt"):
                flags = ["-key", "SECRET"]
                if operation == "encrypt":
                    flags += ["-e", "-in", str(source), "-out", str(enc)]
                    if mode == "selected":
                        flags += ["-select", "data.bin"]
                else:
                    flags += ["-d", "-in", str(enc), "-out", str(dec)]
                usage = work / "usage.txt"
                subprocess.run(
                    ["/usr/bin/time", "-f", "%M %e", "-o", str(usage), str(PROGRAM), *flags],
                    check=True, stdout=subprocess.DEVNULL,
                )
                rss, seconds = usage.read_text().split()
                results.append({"mib": mib, "mode": mode, "operation": operation, "rss_kib": int(rss), "seconds": float(seconds)})
            if mode == "full":
                assert digest(source) == digest(dec)
            else:
                with tarfile.open(source) as a, tarfile.open(dec) as b:
                    assert a.getnames() == b.getnames()
                    assert hashlib.file_digest(a.extractfile("data.bin"), "sha256").digest() == hashlib.file_digest(b.extractfile("data.bin"), "sha256").digest()
RESULT.write_text(json.dumps(results, indent=2) + "\n")
for item in results:
    print(item)
