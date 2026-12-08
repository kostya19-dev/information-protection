package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
)

const magic = "ENIGMA2\n"
const maxHeader = 64 * 1024

var errAuthentication = errors.New("HMAC не совпадает: неверные настройки или повреждённый файл")

type header struct {
	Format   string   `json:"format"`
	Salt     []byte   `json:"salt"`
	Selected []string `json:"selected,omitempty"`
}

func (h header) encode() ([]byte, error) {
	data, err := json.Marshal(h)
	if err != nil || len(data) > maxHeader {
		return nil, fmt.Errorf("слишком большой заголовок")
	}
	prefix := make([]byte, 12, 12+len(data))
	copy(prefix, magic)
	binary.BigEndian.PutUint32(prefix[8:], uint32(len(data)))
	return append(prefix, data...), nil
}

func readHeader(r io.Reader) (header, []byte, error) {
	var h header
	prefix := make([]byte, 12)
	if _, err := io.ReadFull(r, prefix); err != nil {
		return h, nil, err
	}
	if string(prefix[:8]) != magic {
		return h, nil, fmt.Errorf("неизвестный формат контейнера")
	}
	size := binary.BigEndian.Uint32(prefix[8:])
	if size == 0 || size > maxHeader {
		return h, nil, fmt.Errorf("неверная длина заголовка")
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return h, nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&h); err != nil {
		return h, nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return h, nil, fmt.Errorf("лишние данные заголовка")
	}
	if (h.Format != "zip" && h.Format != "tar") || len(h.Salt) != 16 {
		return h, nil, fmt.Errorf("неверный формат или соль")
	}
	seen := map[string]bool{}
	for _, name := range h.Selected {
		if name == "" || seen[name] {
			return h, nil, fmt.Errorf("неверный список файлов")
		}
		seen[name] = true
	}
	return h, append(prefix, data...), nil
}

func encrypt(dst io.Writer, src *os.File, size int64, c config, format string, selected []string) error {
	if format != "zip" && format != "tar" {
		return fmt.Errorf("поддерживаются ZIP и TAR; укажите -format zip или tar")
	}
	if err := validateArchive(src, size, format); err != nil {
		return err
	}
	h := header{Format: format, Salt: make([]byte, 16), Selected: append([]string(nil), selected...)}
	sort.Strings(h.Selected)
	for i, name := range h.Selected {
		if name == "" || (i > 0 && name == h.Selected[i-1]) {
			return fmt.Errorf("повторное или пустое имя в -select")
		}
	}
	if _, err := rand.Read(h.Salt); err != nil {
		return err
	}
	prefix, err := h.encode()
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, c.macKey(h.Salt))
	out := io.MultiWriter(dst, mac)
	if _, err := out.Write(prefix); err != nil {
		return err
	}
	if len(h.Selected) == 0 {
		_, err = copyStream(out, io.NewSectionReader(src, 0, size), newMachine(c, h.Salt, 0))
	} else {
		err = transformArchive(out, src, size, c, h)
	}
	if err != nil {
		return err
	}
	_, err = dst.Write(mac.Sum(nil))
	return err
}

func authenticatedBody(src *os.File, c config, tempDir string) (*os.File, header, int64, error) {
	var h header
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return nil, h, 0, err
	}
	info, err := src.Stat()
	if err != nil {
		return nil, h, 0, err
	}
	h, prefix, err := readHeader(src)
	if err != nil {
		return nil, h, 0, err
	}
	size := info.Size() - int64(len(prefix)) - sha256.Size
	if size < 0 {
		return nil, h, 0, fmt.Errorf("контейнер обрезан")
	}
	snapshot, err := os.CreateTemp(tempDir, ".enigma-cipher-*")
	if err != nil {
		return nil, h, 0, err
	}
	ok := false
	defer func() {
		if !ok {
			snapshot.Close()
			os.Remove(snapshot.Name())
		}
	}()
	mac := hmac.New(sha256.New, c.macKey(h.Salt))
	mac.Write(prefix)
	n, err := copyStream(io.MultiWriter(snapshot, mac), io.LimitReader(src, size), nil)
	if err != nil {
		return nil, h, 0, err
	}
	if n != size {
		return nil, h, 0, io.ErrUnexpectedEOF
	}
	tag := make([]byte, sha256.Size)
	if _, err := io.ReadFull(src, tag); err != nil {
		return nil, h, 0, err
	}
	var extra [1]byte
	nExtra, readErr := src.Read(extra[:])
	if nExtra != 0 || readErr != io.EOF {
		return nil, h, 0, fmt.Errorf("размер контейнера изменился")
	}
	if !hmac.Equal(tag, mac.Sum(nil)) {
		return nil, h, 0, errAuthentication
	}
	ok = true
	return snapshot, h, size, nil
}

func decrypt(dst io.Writer, src *os.File, c config, tempDir string) error {
	body, h, size, err := authenticatedBody(src, c, tempDir)
	if err != nil {
		return err
	}
	defer os.Remove(body.Name())
	defer body.Close()
	if len(h.Selected) == 0 {
		_, err = copyStream(dst, io.NewSectionReader(body, 0, size), newMachine(c, h.Salt, 0))
		return err
	}
	return transformArchive(dst, body, size, c, h)
}

func processFile(inputPath, outputPath string, c config, decode bool, format string, selected []string) error {
	src, err := os.Open(inputPath)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("вход должен быть обычным файлом")
	}
	if outInfo, err := os.Stat(outputPath); err == nil {
		if os.SameFile(info, outInfo) {
			return fmt.Errorf("входной и выходной файлы должны различаться")
		}
		if !outInfo.Mode().IsRegular() {
			return fmt.Errorf("выход должен быть обычным файлом")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dst, err := os.CreateTemp(filepath.Dir(outputPath), ".enigma-result-*")
	if err != nil {
		return err
	}
	defer os.Remove(dst.Name())
	defer dst.Close()
	if decode {
		err = decrypt(dst, src, c, filepath.Dir(outputPath))
	} else {
		err = encrypt(dst, src, info.Size(), c, format, selected)
	}
	if err != nil {
		return err
	}
	if err := dst.Sync(); err != nil {
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	return os.Rename(dst.Name(), outputPath)
}
