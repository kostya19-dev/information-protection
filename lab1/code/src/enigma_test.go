package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	allBytes := make([]byte, 256)
	for i := range allBytes {
		allBytes[i] = byte(i)
	}
	cases := map[string][]byte{
		"empty":            {},
		"one_zero_byte":    {0},
		"one_ff_byte":      {255},
		"russian_text":     []byte("Привет, Энигма!\nСтрока № 2\r\n"),
		"all_byte_values":  allBytes,
		"multiple_buffers": bytes.Repeat(allBytes, 1025),
	}
	for name, original := range cases {
		t.Run(name, func(t *testing.T) {
			for _, positions := range [][3]byte{{0, 0, 0}, {255, 255, 255}, {10, 127, 200}} {
				var encrypted, decrypted bytes.Buffer
				count, err := NewEnigma("Секрет", positions).Transform(&encrypted, bytes.NewReader(original))
				if err != nil || count != int64(len(original)) {
					t.Fatalf("encrypt: count=%d, err=%v", count, err)
				}
				if len(original) > 0 && bytes.Equal(original, encrypted.Bytes()) {
					t.Fatal("ciphertext equals original")
				}
				count, err = NewEnigma("Секрет", positions).Transform(&decrypted, &encrypted)
				if err != nil || count != int64(len(original)) || !bytes.Equal(original, decrypted.Bytes()) {
					t.Fatalf("round trip failed: count=%d, err=%v", count, err)
				}
			}
		})
	}
}

func TestWiringProperties(t *testing.T) {
	e := NewEnigma("SECRET", [3]byte{})
	for i := 0; i < alphabetSize; i++ {
		x := byte(i)
		if e.reflector[e.reflector[x]] != x || e.reflector[x] == x {
			t.Fatalf("invalid reflector at %d", i)
		}
		if e.plugboard[e.plugboard[x]] != x {
			t.Fatalf("invalid plugboard at %d", i)
		}
	}
	for i := range e.rotors {
		r := &e.rotors[i]
		for p := 0; p < alphabetSize; p++ {
			r.pos = byte(p)
			for x := 0; x < alphabetSize; x++ {
				if r.backward(r.forward(byte(x))) != byte(x) {
					t.Fatalf("rotor %d, position %d, byte %d", i, p, x)
				}
			}
		}
	}
}

func TestDoubleStepAndWrap(t *testing.T) {
	e := NewEnigma("SECRET", [3]byte{0, 9, 20})
	e.rotors[1].notch, e.rotors[2].notch = 10, 20
	for _, want := range [][3]byte{{0, 10, 21}, {1, 11, 22}, {1, 11, 23}} {
		e.stepRotors()
		got := [3]byte{e.rotors[0].pos, e.rotors[1].pos, e.rotors[2].pos}
		if got != want {
			t.Fatalf("positions=%v, want=%v", got, want)
		}
	}
	e.rotors[2].pos = 255
	e.stepRotors()
	if e.rotors[2].pos != 0 {
		t.Fatal("right rotor did not wrap")
	}
}

func TestChunkIndependenceAndSettings(t *testing.T) {
	plain := bytes.Repeat([]byte("0123456789abcdef"), 10000)
	whole := bytes.Clone(plain)
	NewEnigma("SECRET", [3]byte{}).Process(whole)
	chunked := bytes.Clone(plain)
	machine := NewEnigma("SECRET", [3]byte{})
	for start := 0; start < len(chunked); start += 13 {
		end := min(start+13, len(chunked))
		machine.Process(chunked[start:end])
	}
	if !bytes.Equal(whole, chunked) {
		t.Fatal("ciphertext depends on chunk size")
	}
	for _, machine := range []*Enigma{NewEnigma("OTHER", [3]byte{}), NewEnigma("SECRET", [3]byte{1, 0, 0})} {
		decoded := bytes.Clone(whole)
		machine.Process(decoded)
		if bytes.Equal(decoded, plain) {
			t.Fatal("different settings restored original")
		}
	}
}

func TestParsePositions(t *testing.T) {
	for input, want := range map[string][3]byte{"AAA": {}, "QWE": {16, 22, 4}, "0,127,255": {0, 127, 255}} {
		got, err := parsePositions(input)
		if err != nil || got != want {
			t.Fatalf("%q: got %v, err=%v", input, got, err)
		}
	}
	for _, input := range []string{"", "AA", "AAAA", "abc", "АБВ", "256,0,0", "-1,0,0", "0,0", "0,,0"} {
		if _, err := parsePositions(input); err == nil {
			t.Errorf("accepted invalid positions %q", input)
		}
	}
}

func TestFileCLI(t *testing.T) {
	dir := t.TempDir()
	input, encrypted, decrypted := filepath.Join(dir, "input.bin"), filepath.Join(dir, "enc.bin"), filepath.Join(dir, "dec.bin")
	for _, original := range [][]byte{{}, {0}, {255}, []byte("Файл\x00\xff\n")} {
		if err := os.WriteFile(input, original, 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"-mode", "enc", "-key", "SECRET", "-in", input, "-out", encrypted},
			{"-mode", "dec", "-key", "SECRET", "-in", encrypted, "-out", decrypted},
		} {
			if err := run(args, io.Discard, io.Discard); err != nil {
				t.Fatal(err)
			}
		}
		actual, err := os.ReadFile(decrypted)
		if err != nil || !bytes.Equal(actual, original) {
			t.Fatalf("file round trip: %x, err=%v", actual, err)
		}
		if _, err := processFile(input, input, "SECRET", [3]byte{}); err == nil {
			t.Fatal("accepted same input/output")
		}
		actual, err = os.ReadFile(input)
		if err != nil || !bytes.Equal(actual, original) {
			t.Fatal("input was damaged")
		}
	}
	if err := os.Link(input, filepath.Join(dir, "alias.bin")); err == nil {
		if _, err := processFile(input, filepath.Join(dir, "alias.bin"), "SECRET", [3]byte{}); err == nil {
			t.Fatal("accepted hard link to input")
		}
	}
	for _, args := range [][]string{
		{},
		{"-mode", "wrong", "-key", "SECRET", "-in", input, "-out", encrypted},
		{"-key", "SECRET", "-pos", "BAD!", "-in", input, "-out", encrypted},
		{"-key", "SECRET", "-in", input, "-out", encrypted, "extra"},
		{"-key", "SECRET", "-in", filepath.Join(dir, "missing"), "-out", encrypted},
	} {
		if err := run(args, io.Discard, io.Discard); err == nil {
			t.Errorf("accepted invalid args %v", args)
		}
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

var errTestIO = errors.New("test I/O error")

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errTestIO }

type failedReader struct{}

func (failedReader) Read(p []byte) (int, error) { p[0] = 42; return 1, errTestIO }

func TestIOErrors(t *testing.T) {
	for _, test := range []struct {
		reader io.Reader
		writer io.Writer
		want   error
	}{
		{bytes.NewReader([]byte{1}), shortWriter{}, io.ErrShortWrite},
		{bytes.NewReader([]byte{1}), failedWriter{}, errTestIO},
		{failedReader{}, io.Discard, errTestIO},
	} {
		if _, err := NewEnigma("SECRET", [3]byte{}).Transform(test.writer, test.reader); !errors.Is(err, test.want) {
			t.Fatalf("got %v, want %v", err, test.want)
		}
	}
}
