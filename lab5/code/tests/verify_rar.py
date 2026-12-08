import ctypes
import ctypes.util
import hashlib
from pathlib import Path


def verify(path, expected):
    library = ctypes.util.find_library("archive")
    if not library:
        raise RuntimeError("Для независимой проверки RAR нужна libarchive")
    lib = ctypes.CDLL(library)
    pointer = ctypes.c_void_p
    lib.archive_read_new.restype = pointer
    for name in ("archive_read_support_filter_all", "archive_read_support_format_all",
                 "archive_read_free"):
        getattr(lib, name).argtypes = [pointer]
    lib.archive_read_open_filename.argtypes = [pointer, ctypes.c_char_p, ctypes.c_size_t]
    lib.archive_read_next_header.argtypes = [pointer, ctypes.POINTER(pointer)]
    lib.archive_read_data.argtypes = [pointer, pointer, ctypes.c_size_t]
    lib.archive_read_data.restype = ctypes.c_ssize_t
    lib.archive_entry_pathname.argtypes = [pointer]
    lib.archive_entry_pathname.restype = ctypes.c_char_p
    lib.archive_format_name.argtypes = [pointer]
    lib.archive_format_name.restype = ctypes.c_char_p
    archive = lib.archive_read_new()
    try:
        lib.archive_read_support_filter_all(archive)
        lib.archive_read_support_format_all(archive)
        if lib.archive_read_open_filename(archive, str(path).encode(), 10240) != 0:
            raise RuntimeError("libarchive не смогла открыть RAR")
        entry = pointer()
        if lib.archive_read_next_header(archive, ctypes.byref(entry)) != 0:
            raise RuntimeError("Не найден файл в архиве")
        name = lib.archive_entry_pathname(entry).decode()
        format_name = lib.archive_format_name(archive).decode()
        digest = hashlib.sha256()
        buffer = ctypes.create_string_buffer(65536)
        size = 0
        while True:
            count = lib.archive_read_data(archive, buffer, len(buffer))
            if count < 0:
                raise RuntimeError("Ошибка CRC или чтения архива")
            if count == 0:
                break
            digest.update(buffer.raw[:count])
            size += count
        if digest.digest() != hashlib.sha256(Path(expected).read_bytes()).digest():
            raise RuntimeError("Содержимое RAR отличается от исходного текста")
        if lib.archive_read_next_header(archive, ctypes.byref(entry)) != 1:
            raise RuntimeError("Некорректное завершение RAR")
        return {"format": format_name, "entry": name, "bytes": size,
                "sha256": digest.hexdigest(), "verified": True}
    finally:
        lib.archive_read_free(archive)


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1] / "samples"
    print(verify(root / "archive.rar", root / "message.txt"))
