package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func readSmall(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 1024*1024+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1024*1024 {
		return nil, fmt.Errorf("слишком большой служебный файл: %s", path)
	}
	return data, nil
}

func distinctPaths(paths ...string) error {
	for i, a := range paths {
		if a == "" {
			continue
		}
		absA, err := filepath.Abs(a)
		if err != nil {
			return err
		}
		statA, _ := os.Stat(a)
		for _, b := range paths[:i] {
			if b == "" {
				continue
			}
			absB, err := filepath.Abs(b)
			if err != nil {
				return err
			}
			statB, _ := os.Stat(b)
			if absA == absB || (statA != nil && statB != nil && os.SameFile(statA, statB)) {
				return fmt.Errorf("пути файлов должны различаться: %s и %s", a, b)
			}
		}
	}
	return nil
}

func atomicWrite(path string, write func(io.Writer) error) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".rsa-tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if err := write(temp); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		file.Close()
		if !ok {
			os.Remove(path)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}
