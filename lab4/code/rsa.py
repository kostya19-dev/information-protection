import argparse
import base64
import io
import json
import sys
from pathlib import Path

from arithmetic import variant_result
from formats import decrypt_stream, encrypt_stream, process_file, sign_file, verify_file
from keys import encrypt_number, generate_key, load_key, private_operation, serialize
from storage import distinct_paths, write_new


def parser():
    root = argparse.ArgumentParser(description="Лабораторная работа 4, вариант 3")
    commands = root.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("genkeys", help="генерация ключей RSA")
    generate.add_argument("--bits", type=int, default=3072, choices=(1024, 2048, 3072, 4096))
    generate.add_argument("--pub", required=True)
    generate.add_argument("--priv", required=True)
    for name in ("encrypt", "decrypt", "hybrid-encrypt", "hybrid-decrypt"):
        command = commands.add_parser(name)
        command.add_argument("--key", required=True)
        command.add_argument("--in", dest="input", required=True)
        command.add_argument("--out", dest="output", required=True)
        if name.endswith("decrypt"):
            command.add_argument("--crt", action="store_true")
    for name in ("encrypt-number", "decrypt-number", "encrypt-text", "decrypt-text"):
        command = commands.add_parser(name)
        command.add_argument("--key", required=True)
        command.add_argument("--value", required=True)
        if name.startswith("decrypt"):
            command.add_argument("--crt", action="store_true")
    for name in ("sign", "verify"):
        command = commands.add_parser(name)
        command.add_argument("--key", required=True)
        command.add_argument("--in", dest="input", required=True)
        command.add_argument("--sig", required=True)
        if name == "sign":
            command.add_argument("--crt", action="store_true")
    commands.add_parser("variant", help="расчёт варианта 3 и слабости учебного RSA")
    return root


def run(args=None):
    options = parser().parse_args(args)
    name = options.command
    if name == "variant":
        print(json.dumps(variant_result(), ensure_ascii=False, indent=2))
        return
    if name == "genkeys":
        distinct_paths(options.pub, options.priv)
        for path in (options.pub, options.priv):
            if Path(path).exists() or Path(path).is_symlink():
                raise ValueError(f"Файл ключа уже существует: {path}")
        key = generate_key(options.bits)
        write_new(options.priv, serialize(key), 0o600)
        try:
            write_new(options.pub, serialize(key.public()), 0o644)
        except BaseException:
            Path(options.priv).unlink(missing_ok=True)
            raise
        print(f"Созданы ключи RSA-{options.bits}: {options.pub}, {options.priv}")
        return
    private = name.startswith("decrypt") or name == "hybrid-decrypt" or name == "sign"
    paths = [options.key]
    paths += [getattr(options, field, None) for field in ("input", "output", "sig")]
    distinct_paths(*paths)
    key = load_key(options.key, private)
    crt = getattr(options, "crt", False)
    if name.endswith("-number"):
        value = int(options.value, 10)
        result = private_operation(key, crt)(value) if private else encrypt_number(value, key)
        print(result)
    elif name.endswith("-text"):
        output = io.BytesIO()
        if private:
            try:
                raw = base64.b64decode(options.value, validate=True)
            except ValueError as error:
                raise ValueError("Ожидается шифротекст в Base64") from error
            decrypt_stream(io.BytesIO(raw), output, key, crt)
            print(output.getvalue().decode("utf-8"))
        else:
            raw = options.value.encode("utf-8")
            encrypt_stream(io.BytesIO(raw), output, key, len(raw))
            print(base64.b64encode(output.getvalue()).decode("ascii"))
    elif name == "sign":
        sign_file(options.input, options.sig, key, crt)
        print("Подпись сохранена:", options.sig)
    elif name == "verify":
        verify_file(options.input, options.sig, key)
        print("Подпись действительна.")
    else:
        process_file(options.input, options.output, key, private, crt, name.startswith("hybrid"))
        print("Готово:", options.output)


def main():
    try:
        run()
    except (OSError, ValueError, OverflowError) as error:
        print("Ошибка:", error, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Операция прервана.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())