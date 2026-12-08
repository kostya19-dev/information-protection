package main

import (
	"fmt"
	"io"
	"os"
)

func recoverPair(c config, salt, plain, cipher []byte) ([]pair, int) {
	m := newMachine(c, salt, 0)
	core := make([][256]byte, len(plain))
	for i := range plain {
		m.step()
		for x := 0; x < 256; x++ {
			core[i][x] = m.core(byte(x))
		}
	}
	var matches []pair
	attempts := 0
	for a := 0; a < 256; a++ {
		if m.panel[a] != byte(a) {
			continue
		}
		for b := a + 1; b < 256; b++ {
			if m.panel[b] != byte(b) {
				continue
			}
			attempts++
			panel := m.panel
			panel[a], panel[b] = byte(b), byte(a)
			ok := true
			for i, x := range plain {
				if panel[core[i][panel[x]]] != cipher[i] {
					ok = false
					break
				}
			}
			if ok {
				matches = append(matches, pair{byte(a), byte(b)})
			}
		}
	}
	return matches, attempts
}

func attack(input, known string, c config, out io.Writer) error {
	plainFile, err := os.Open(known)
	if err != nil {
		return err
	}
	defer plainFile.Close()
	plain, err := io.ReadAll(io.LimitReader(plainFile, 4097))
	if err != nil {
		return err
	}
	if len(plain) == 0 || len(plain) > 4096 {
		return fmt.Errorf("известный префикс должен содержать от 1 до 4096 байт")
	}
	src, err := os.Open(input)
	if err != nil {
		return err
	}
	defer src.Close()
	h, prefix, err := readHeader(src)
	if err != nil {
		return err
	}
	if len(h.Selected) != 0 {
		return fmt.Errorf("атака рассчитана на полное шифрование архива")
	}
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if info.Size()-int64(len(prefix))-32 < int64(len(plain)) {
		return fmt.Errorf("известный фрагмент длиннее шифротекста")
	}
	cipher := make([]byte, len(plain))
	if _, err := io.ReadFull(src, cipher); err != nil {
		return err
	}
	matches, attempts := recoverPair(c, h.Salt, plain, cipher)
	fmt.Fprintf(out, "Известный префикс: %d байт; проверено пар: %d; кандидатов: %d\n", len(plain), attempts, len(matches))
	for i, p := range matches {
		if i == 20 {
			fmt.Fprintln(out, "Показаны первые 20; увеличьте известный фрагмент.")
			break
		}
		fmt.Fprintf(out, "%02x-%02x\n", p[0], p[1])
	}
	if len(matches) == 0 {
		return fmt.Errorf("подходящая пара не найдена")
	}
	return nil
}
