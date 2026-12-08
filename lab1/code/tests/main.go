package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func demo() error {
	for _, dir := range []string{"tests/enc", "tests/dec"} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	for _, name := range []string{"test1.txt", "test2.txt", "test3.txt", "all_bytes.bin"} {
		input := filepath.Join("tests", "src", name)
		enc := filepath.Join("tests", "enc", name+".enc")
		dec := filepath.Join("tests", "dec", name)
		for _, args := range [][]string{
			{"run", "./src", "-mode", "enc", "-key", "SECRET", "-pos", "AAA", "-in", input, "-out", enc},
			{"run", "./src", "-mode", "dec", "-key", "SECRET", "-pos", "AAA", "-in", enc, "-out", dec},
		} {
			cmd := exec.Command("go", args...)
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				return err
			}
		}
		original, err := os.ReadFile(input)
		if err != nil {
			return err
		}
		actual, err := os.ReadFile(dec)
		if err != nil {
			return err
		}
		if !bytes.Equal(original, actual) {
			return fmt.Errorf("%s: содержимое после расшифровки не совпало", name)
		}
		fmt.Printf("OK: %s, восстановлено %d байт\n", name, len(original))
	}
	return nil
}

func main() {
	if err := demo(); err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}
