from contextlib import contextmanager
import os
from pathlib import Path
import tempfile


def distinct_paths(*paths):
    resolved = []
    for path in paths:
        if path is None:
            continue
        current = Path(path)
        absolute = current.resolve()
        for previous in resolved:
            if absolute == previous.resolve():
                raise ValueError("Входные и выходные пути должны различаться")
            if current.exists() and previous.exists() and current.samefile(previous):
                raise ValueError("Входные и выходные файлы совпадают")
        resolved.append(current)


def read_exact(source, count):
    result = bytearray()
    while len(result) < count:
        data = source.read(count - len(result))
        if not data:
            raise ValueError("Файл обрезан")
        result.extend(data)
    return bytes(result)


@contextmanager
def atomic_output(path):
    path = Path(path)
    descriptor, name = tempfile.mkstemp(prefix=".rsa4-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w+b") as output:
            yield output
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def write_new(path, data, mode):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        Path(path).unlink(missing_ok=True)
        raise