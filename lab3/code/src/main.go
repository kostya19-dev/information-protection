package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

func readPassword(path, envName string) ([]byte, error) {
	var password []byte
	if path != "" {
		data, err := readSmall(path)
		if err != nil {
			return nil, err
		}
		password = bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
	} else {
		password = []byte(os.Getenv(envName))
	}
	if len(password) == 0 {
		return nil, fmt.Errorf("задайте непустой мастер-пароль через -pass-file или переменную %s", envName)
	}
	return password, nil
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Использование: rsa <keygen|encrypt|decrypt|sign|verify> [параметры]")
		fmt.Fprintln(stdout, "Справка по команде: rsa <команда> -h")
		if len(args) == 0 {
			return fmt.Errorf("укажите команду")
		}
		return nil
	}
	command := args[0]
	allowed := map[string]map[string]bool{
		"keygen":  {"public": true, "private": true, "bits": true, "pass-file": true, "pass-env": true},
		"encrypt": {"public": true, "in": true, "out": true},
		"decrypt": {"private": true, "in": true, "out": true, "pass-file": true, "pass-env": true},
		"sign":    {"private": true, "in": true, "sig": true, "pass-file": true, "pass-env": true},
		"verify":  {"public": true, "in": true, "sig": true},
	}
	options, ok := allowed[command]
	if !ok {
		return fmt.Errorf("неизвестная команда: %s", command)
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var publicPath, privatePath, input, output, signaturePath, passFile string
	passEnv := "LAB3_PASSWORD"
	bits := 2048
	if options["public"] {
		flags.StringVar(&publicPath, "public", "", "открытый ключ JSON")
	}
	if options["private"] {
		flags.StringVar(&privatePath, "private", "", "зашифрованный закрытый ключ JSON")
	}
	if options["in"] {
		flags.StringVar(&input, "in", "", "входной файл")
	}
	if options["out"] {
		flags.StringVar(&output, "out", "", "выходной файл")
	}
	if options["sig"] {
		flags.StringVar(&signaturePath, "sig", "", "отдельный файл подписи")
	}
	if options["bits"] {
		flags.IntVar(&bits, "bits", 2048, "размер RSA: 2048, 3072 или 4096")
	}
	if options["pass-file"] {
		flags.StringVar(&passFile, "pass-file", "", "файл с мастер-паролем")
		flags.StringVar(&passEnv, "pass-env", passEnv, "имя переменной окружения с мастер-паролем")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("лишние позиционные аргументы")
	}
	for name, value := range map[string]string{"public": publicPath, "private": privatePath, "in": input, "out": output, "sig": signaturePath} {
		if options[name] && value == "" {
			return fmt.Errorf("укажите -%s", name)
		}
	}
	explicitEnv := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "pass-env" {
			explicitEnv = true
		}
	})
	if passFile != "" && explicitEnv {
		return fmt.Errorf("используйте только один источник пароля: -pass-file или -pass-env")
	}
	if err := distinctPaths(publicPath, privatePath, input, output, signaturePath, passFile); err != nil {
		return err
	}
	if command == "keygen" {
		for _, path := range []string{publicPath, privatePath} {
			if _, err := os.Lstat(path); err == nil {
				return fmt.Errorf("файл ключа уже существует: %s", path)
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		password, err := readPassword(passFile, passEnv)
		if err != nil {
			return err
		}
		defer clear(password)
		key, err := generateKey(bits)
		if err != nil {
			return err
		}
		privateData, err := encodePrivate(key, password)
		if err != nil {
			return err
		}
		publicData, err := encodePublic(&key.PublicKey)
		if err != nil {
			return err
		}
		if err := writeNew(privatePath, privateData, 0600); err != nil {
			return err
		}
		if err := writeNew(publicPath, publicData, 0644); err != nil {
			os.Remove(privatePath)
			return err
		}
		fmt.Fprintf(stdout, "Созданы ключи RSA-%d: %s, %s\n", bits, publicPath, privatePath)
		return nil
	}
	source, err := os.Open(input)
	if err != nil {
		return err
	}
	defer source.Close()
	if command == "encrypt" || command == "verify" {
		data, err := readSmall(publicPath)
		if err != nil {
			return err
		}
		key, err := decodePublic(data)
		if err != nil {
			return err
		}
		if command == "verify" {
			signature, err := readSmall(signaturePath)
			if err != nil {
				return err
			}
			if err := verify(source, signature, key); err != nil {
				return err
			}
			fmt.Fprintln(stdout, "Подпись действительна.")
			return nil
		}
		if err := atomicWrite(output, func(dst io.Writer) error { return encrypt(dst, source, key) }); err != nil {
			return err
		}
	} else {
		password, err := readPassword(passFile, passEnv)
		if err != nil {
			return err
		}
		defer clear(password)
		data, err := readSmall(privatePath)
		if err != nil {
			return err
		}
		key, err := decodePrivate(data, password)
		if err != nil {
			return err
		}
		if command == "decrypt" {
			err = atomicWrite(output, func(dst io.Writer) error { return decrypt(dst, source, key) })
		} else {
			output = signaturePath
			var signature []byte
			signature, err = sign(source, key)
			if err == nil {
				err = atomicWrite(output, func(dst io.Writer) error {
					_, err := dst.Write(signature)
					return err
				})
			}
		}
		if err != nil {
			return err
		}
	}
	fmt.Fprintln(stdout, "Готово:", output)
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}
