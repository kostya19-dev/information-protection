package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const alphabetSize = 256

type Rotor struct {
	wiring  [alphabetSize]byte
	inverse [alphabetSize]byte
	pos     byte
	notch   byte
}

func generator(key, label string) *rand.Rand {
	hash := sha256.Sum256([]byte(key + "::" + label))
	seed := int64(binary.BigEndian.Uint64(hash[:8]))
	return rand.New(rand.NewSource(seed))
}

func newRotor(key string, index int, position byte) Rotor {
	r := Rotor{pos: position}
	r.notch = byte(generator(key, fmt.Sprintf("notch%d", index)).Intn(alphabetSize))
	for input, output := range generator(key, fmt.Sprintf("rotor%d", index)).Perm(alphabetSize) {
		r.wiring[input] = byte(output)
		r.inverse[output] = byte(input)
	}
	return r
}

func (r *Rotor) forward(value byte) byte {
	return r.wiring[value+r.pos] - r.pos
}

func (r *Rotor) backward(value byte) byte {
	return r.inverse[value+r.pos] - r.pos
}

type Enigma struct {
	rotors    [3]Rotor
	reflector [alphabetSize]byte
	plugboard [alphabetSize]byte
}

func NewEnigma(key string, positions [3]byte) *Enigma {
	e := &Enigma{}
	for i := range e.rotors {
		e.rotors[i] = newRotor(key, i, positions[i])
	}
	permutation := generator(key, "reflector").Perm(alphabetSize)
	for i := 0; i < alphabetSize; i += 2 {
		a, b := permutation[i], permutation[i+1]
		e.reflector[a], e.reflector[b] = byte(b), byte(a)
	}
	for i := range e.plugboard {
		e.plugboard[i] = byte(i)
	}
	permutation = generator(key, "plugboard").Perm(alphabetSize)
	for i := 0; i < 40; i += 2 {
		a, b := permutation[i], permutation[i+1]
		e.plugboard[a], e.plugboard[b] = byte(b), byte(a)
	}
	return e
}

func (e *Enigma) stepRotors() {
	middleAtNotch := e.rotors[1].pos == e.rotors[1].notch
	rightAtNotch := e.rotors[2].pos == e.rotors[2].notch
	if middleAtNotch {
		e.rotors[0].pos++
	}
	if middleAtNotch || rightAtNotch {
		e.rotors[1].pos++
	}
	e.rotors[2].pos++
}

func (e *Enigma) processByte(value byte) byte {
	e.stepRotors()
	value = e.plugboard[value]
	for i := len(e.rotors) - 1; i >= 0; i-- {
		value = e.rotors[i].forward(value)
	}
	value = e.reflector[value]
	for i := range e.rotors {
		value = e.rotors[i].backward(value)
	}
	return e.plugboard[value]
}

func (e *Enigma) Process(data []byte) {
	for i, value := range data {
		data[i] = e.processByte(value)
	}
}

func (e *Enigma) Transform(dst io.Writer, src io.Reader) (int64, error) {
	buffer := make([]byte, 64*1024)
	var total int64
	for {
		n, readErr := src.Read(buffer)
		if n > 0 {
			e.Process(buffer[:n])
			written, writeErr := dst.Write(buffer[:n])
			total += int64(written)
			if writeErr != nil {
				return total, fmt.Errorf("запись: %w", writeErr)
			}
			if written != n {
				return total, io.ErrShortWrite
			}
		}
		if errors.Is(readErr, io.EOF) {
			return total, nil
		}
		if readErr != nil {
			return total, fmt.Errorf("чтение: %w", readErr)
		}
	}
}

func parsePositions(value string) ([3]byte, error) {
	var positions [3]byte
	if len(value) == 3 && !strings.Contains(value, ",") {
		for i := range positions {
			if value[i] < 'A' || value[i] > 'Z' {
				return positions, fmt.Errorf("-pos: ожидаются три буквы A–Z или три числа 0..255 через запятую")
			}
			positions[i] = value[i] - 'A'
		}
		return positions, nil
	}
	parts := strings.Split(value, ",")
	if len(parts) != 3 {
		return positions, fmt.Errorf("-pos: ожидаются три буквы A–Z или три числа 0..255 через запятую")
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(strings.TrimSpace(part), 10, 8)
		if err != nil {
			return positions, fmt.Errorf("-pos: неверная позиция %q; допустимы числа 0..255", part)
		}
		positions[i] = byte(n)
	}
	return positions, nil
}

func processFile(inputPath, outputPath, key string, positions [3]byte) (int64, error) {
	input, err := os.Open(inputPath)
	if err != nil {
		return 0, fmt.Errorf("открытие входного файла: %w", err)
	}
	defer input.Close()
	inputInfo, err := input.Stat()
	if err != nil {
		return 0, err
	}
	if !inputInfo.Mode().IsRegular() {
		return 0, fmt.Errorf("вход должен быть обычным файлом")
	}
	outputInfo, err := os.Stat(outputPath)
	if err == nil {
		if os.SameFile(inputInfo, outputInfo) {
			return 0, fmt.Errorf("входной и выходной файлы должны различаться")
		}
		if !outputInfo.Mode().IsRegular() {
			return 0, fmt.Errorf("выход должен быть обычным файлом")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("проверка выходного файла: %w", err)
	}
	output, err := os.CreateTemp(filepath.Dir(outputPath), ".enigma-*")
	if err != nil {
		return 0, fmt.Errorf("создание выходного файла: %w", err)
	}
	defer os.Remove(output.Name())
	defer output.Close()
	total, err := NewEnigma(key, positions).Transform(output, input)
	if err != nil {
		return total, err
	}
	if err := output.Close(); err != nil {
		return total, err
	}
	if err := os.Rename(output.Name(), outputPath); err != nil {
		return total, fmt.Errorf("сохранение результата: %w", err)
	}
	return total, nil
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("enigma", flag.ContinueOnError)
	flags.SetOutput(stderr)
	mode := flags.String("mode", "enc", "enc — шифрование, dec — расшифровка")
	key := flags.String("key", "", "ключ машины (обязателен)")
	positionText := flags.String("pos", "AAA", "позиции слева направо: AAA или 0,0,0")
	input := flags.String("in", "", "входной файл")
	output := flags.String("out", "", "выходной файл")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("лишние аргументы: %s", strings.Join(flags.Args(), " "))
	}
	if *mode != "enc" && *mode != "dec" {
		return fmt.Errorf("-mode должен быть enc или dec")
	}
	if *key == "" || *input == "" || *output == "" {
		return fmt.Errorf("обязательно укажите -key, -in и -out; справка: -h")
	}
	positions, err := parsePositions(*positionText)
	if err != nil {
		return err
	}
	total, err := processFile(*input, *output, *key, positions)
	if err != nil {
		return err
	}
	action := "Зашифровано"
	if *mode == "dec" {
		action = "Расшифровано"
	}
	fmt.Fprintf(stdout, "%s: %s -> %s (%d байт)\n", action, *input, *output, total)
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}
