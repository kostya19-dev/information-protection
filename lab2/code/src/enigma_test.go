package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func settings(t *testing.T) config {
	t.Helper()
	c, err := parseConfig("SECRET", "8,3,5,1", "255,17,128,0", "00-ff,4b-50", 2)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMachineAndChunks(t *testing.T) {
	c := settings(t)
	salt := []byte("0123456789abcdef")
	for _, size := range []int{0, 1, 255, 256, blockSize - 1, blockSize, blockSize + 1, 262400} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte(i)
		}
		whole := bytes.Clone(plain)
		newMachine(c, salt, 0).process(whole)
		chunks := bytes.Clone(plain)
		m := newMachine(c, salt, 0)
		for start := 0; start < len(chunks); start += 13 {
			m.process(chunks[start:min(start+13, len(chunks))])
		}
		if !bytes.Equal(whole, chunks) {
			t.Fatalf("chunk boundary changed ciphertext: size %d", size)
		}
		newMachine(c, salt, 0).process(chunks)
		if !bytes.Equal(plain, chunks) {
			t.Fatalf("round trip: size %d", size)
		}
	}
	m := newMachine(c, salt, 0)
	for x := 0; x < 256; x++ {
		if m.reflector[m.reflector[x]] != byte(x) || m.reflector[x] == byte(x) {
			t.Fatal("reflector")
		}
		if m.panel[m.panel[x]] != byte(x) {
			t.Fatal("panel")
		}
		for i := range m.rotors {
			r := &m.rotors[i]
			for p := 0; p < 256; p++ {
				r.position = byte(p)
				y := r.wiring[byte(x)+r.position] - r.position
				if r.inverse[y+r.position]-r.position != byte(x) {
					t.Fatal("rotor inverse")
				}
			}
		}
	}
}

func TestFourRotorStepping(t *testing.T) {
	m := newMachine(settings(t), make([]byte, 16), 0)
	for i := range m.rotors {
		m.rotors[i].notch = 10
		m.rotors[i].position = 0
	}
	m.rotors[1].position, m.rotors[2].position, m.rotors[3].position = 9, 9, 10
	for _, want := range [][4]byte{{0, 9, 10, 11}, {0, 10, 11, 12}, {1, 11, 11, 13}} {
		m.step()
		var got [4]byte
		for i := range got {
			got[i] = m.rotors[i].position
		}
		if got != want {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	m.rotors[3].position = 255
	m.step()
	if m.rotors[3].position != 0 {
		t.Fatal("wrap")
	}
}

type entry struct {
	Name    string
	Data    []byte
	Mode    int64
	Time    int64
	Link    string
	Comment string
}

func fixture(t *testing.T, path, format string, empty bool) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data := []entry{
		{Name: "folder/", Mode: 0755},
		{Name: "folder/empty", Mode: 0640},
		{Name: "folder/one", Data: []byte{255}, Mode: 0600},
		{Name: "folder/данные.bin", Data: bytes.Repeat([]byte{0, 1, 2, 255, 80, 75}, 50000), Mode: 0644},
		{Name: "public.txt", Data: []byte("Открытый файл\n"), Mode: 0644},
		{Name: "link", Data: []byte("public.txt"), Mode: 0777, Link: "public.txt"},
	}
	if empty {
		data = nil
	}
	stamp := time.Unix(1700000000, 0).UTC()
	if format == "zip" {
		w := zip.NewWriter(f)
		if err := w.SetComment("Комментарий архива"); err != nil {
			t.Fatal(err)
		}
		for _, item := range data {
			h := &zip.FileHeader{Name: item.Name, Method: zip.Deflate, Comment: "entry comment"}
			mode := os.FileMode(item.Mode)
			if strings.HasSuffix(item.Name, "/") {
				mode |= os.ModeDir
			}
			if item.Link != "" {
				mode |= os.ModeSymlink
			}
			h.SetMode(mode)
			h.SetModTime(stamp)
			out, err := w.CreateHeader(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := out.Write(item.Data); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		w := tar.NewWriter(f)
		for _, item := range data {
			h := &tar.Header{Name: item.Name, Mode: item.Mode, ModTime: stamp, Size: int64(len(item.Data)), Typeflag: tar.TypeReg}
			if strings.HasSuffix(item.Name, "/") {
				h.Typeflag = tar.TypeDir
			}
			if item.Link != "" {
				h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, item.Link, 0
			}
			if err := w.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			if item.Link == "" {
				if _, err := w.Write(item.Data); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func entries(t *testing.T, src io.ReaderAt, size int64, format string) []entry {
	t.Helper()
	var result []entry
	if format == "zip" {
		r, err := zip.NewReader(src, size)
		if err != nil {
			t.Fatal(err)
		}
		if r.Comment != "Комментарий архива" {
			t.Fatal("archive comment lost")
		}
		for _, file := range r.File {
			in, err := file.Open()
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(in)
			in.Close()
			if err != nil {
				t.Fatal(err)
			}
			result = append(result, entry{Name: file.Name, Data: data, Mode: int64(file.Mode()), Time: file.Modified.Unix(), Comment: file.Comment})
		}
	} else {
		r := tar.NewReader(io.NewSectionReader(src, 0, size))
		for {
			h, err := r.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			result = append(result, entry{Name: h.Name, Data: data, Mode: h.Mode, Time: h.ModTime.Unix(), Link: h.Linkname})
		}
	}
	return result
}

func fileEntries(t *testing.T, path, format string) []entry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return entries(t, f, info.Size(), format)
}

func TestArchiveRoundTrips(t *testing.T) {
	for _, format := range []string{"zip", "tar"} {
		for _, selected := range [][]string{nil, {"folder/empty", "folder/one", "folder/данные.bin"}} {
			t.Run(format+strings.Join(selected, "-"), func(t *testing.T) {
				dir := t.TempDir()
				input, encrypted, output := filepath.Join(dir, "in."+format), filepath.Join(dir, "encrypted.egm"), filepath.Join(dir, "out."+format)
				fixture(t, input, format, false)
				c := settings(t)
				if err := processFile(input, encrypted, c, false, format, selected); err != nil {
					t.Fatal(err)
				}
				if err := processFile(encrypted, output, c, true, "", nil); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(fileEntries(t, input, format), fileEntries(t, output, format)) {
					t.Fatal("contents or metadata changed")
				}
				if selected == nil {
					a, _ := os.ReadFile(input)
					b, _ := os.ReadFile(output)
					if !bytes.Equal(a, b) {
						t.Fatal("full archive bytes changed")
					}
				} else {
					f, err := os.Open(encrypted)
					if err != nil {
						t.Fatal(err)
					}
					defer f.Close()
					body, _, size, err := authenticatedBody(f, c, dir)
					if err != nil {
						t.Fatal(err)
					}
					defer os.Remove(body.Name())
					defer body.Close()
					plain, cipher := fileEntries(t, input, format), entries(t, body, size, format)
					for i := range plain {
						changed := strings.HasPrefix(plain[i].Name, "folder/") && len(plain[i].Data) > 0
						if bytes.Equal(plain[i].Data, cipher[i].Data) == changed {
							t.Fatalf("wrong selection: %s", plain[i].Name)
						}
					}
				}
			})
		}
	}
}

func TestEmptyArchives(t *testing.T) {
	for _, format := range []string{"zip", "tar"} {
		dir := t.TempDir()
		input, encrypted, output := filepath.Join(dir, "in"), filepath.Join(dir, "enc"), filepath.Join(dir, "out")
		fixture(t, input, format, true)
		if err := processFile(input, encrypted, settings(t), false, format, nil); err != nil {
			t.Fatal(err)
		}
		if err := processFile(encrypted, output, settings(t), true, "", nil); err != nil {
			t.Fatal(err)
		}
		a, _ := os.ReadFile(input)
		b, _ := os.ReadFile(output)
		if !bytes.Equal(a, b) {
			t.Fatal("empty archive changed")
		}
	}
}

func TestAuthenticationAndAtomicOutput(t *testing.T) {
	dir := t.TempDir()
	input, encrypted, output := filepath.Join(dir, "in.zip"), filepath.Join(dir, "enc"), filepath.Join(dir, "out")
	fixture(t, input, "zip", false)
	c := settings(t)
	if err := processFile(input, encrypted, c, false, "zip", nil); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"key", "positions", "rotors", "reflector", "panel"} {
		wrong := c
		switch field {
		case "key":
			wrong.Key = "WRONG"
		case "positions":
			wrong.Positions[0]++
		case "rotors":
			wrong.Rotors[0], wrong.Rotors[1] = wrong.Rotors[1], wrong.Rotors[0]
		case "reflector":
			wrong.Reflector = 3
		case "panel":
			wrong.Plugboard = nil
		}
		if err := os.WriteFile(output, []byte("keep me"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := processFile(encrypted, output, wrong, true, "", nil); !errors.Is(err, errAuthentication) {
			t.Fatalf("%s: %v", field, err)
		}
		actual, _ := os.ReadFile(output)
		if string(actual) != "keep me" {
			t.Fatal("output damaged")
		}
	}
	original, _ := os.ReadFile(encrypted)
	for _, kind := range []string{"header", "payload", "tag", "truncate", "append", "oversize"} {
		data := bytes.Clone(original)
		switch kind {
		case "header":
			data[0] ^= 1
		case "payload":
			data[len(data)/2] ^= 1
		case "tag":
			data[len(data)-1] ^= 1
		case "truncate":
			data = data[:len(data)-17]
		case "append":
			data = append(data, 0)
		case "oversize":
			for i := 8; i < 12; i++ {
				data[i] = 255
			}
		}
		bad := filepath.Join(dir, "bad")
		os.WriteFile(bad, data, 0600)
		if err := processFile(bad, output, c, true, "", nil); err == nil {
			t.Fatalf("accepted %s", kind)
		}
		actual, _ := os.ReadFile(output)
		if string(actual) != "keep me" {
			t.Fatal("output damaged")
		}
	}
	leftovers, _ := filepath.Glob(filepath.Join(dir, ".enigma-*"))
	if len(leftovers) > 0 {
		t.Fatalf("temporary files left: %v", leftovers)
	}
}

func TestSelectionAndInputErrors(t *testing.T) {
	for _, format := range []string{"zip", "tar"} {
		dir := t.TempDir()
		input, output := filepath.Join(dir, "input"), filepath.Join(dir, "out")
		fixture(t, input, format, false)
		before, _ := os.ReadFile(input)
		if err := processFile(input, input, settings(t), false, format, nil); err == nil {
			t.Fatal("same path accepted")
		}
		alias := filepath.Join(dir, "alias")
		if err := os.Link(input, alias); err == nil {
			if err := processFile(input, alias, settings(t), false, format, nil); err == nil {
				t.Fatal("hard link accepted")
			}
		}
		for _, selected := range [][]string{{"missing"}, {"folder/"}, {"link"}, {"public.txt", "public.txt"}} {
			os.WriteFile(output, []byte("keep"), 0600)
			if err := processFile(input, output, settings(t), false, format, selected); err == nil {
				t.Fatalf("accepted %v", selected)
			}
			got, _ := os.ReadFile(output)
			if string(got) != "keep" {
				t.Fatal("output damaged")
			}
		}
		after, _ := os.ReadFile(input)
		if !bytes.Equal(before, after) {
			t.Fatal("input damaged")
		}
	}
}

func TestAttackZIPHeader(t *testing.T) {
	dir := t.TempDir()
	input, encrypted, known := filepath.Join(dir, "in.zip"), filepath.Join(dir, "enc"), filepath.Join(dir, "known")
	fixture(t, input, "zip", false)
	c, err := parseConfig("SECRET", "1,2,3,4", "0,0,0,0", "4b-50", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := processFile(input, encrypted, c, false, "zip", nil); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(input)
	os.WriteFile(known, data[:30], 0600)
	c.Plugboard = nil
	var output bytes.Buffer
	if err := attack(encrypted, known, c, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "4b-50") {
		t.Fatal(output.String())
	}
	t.Log(strings.TrimSpace(output.String()))
}

func TestConfigAndCLI(t *testing.T) {
	for _, args := range [][]string{
		{}, {"-e", "-d"}, {"-e", "-key", "x", "-in", "x", "-out", "y", "extra"},
		{"-d", "-key", "x", "-in", "x", "-out", "y", "-select", "z"},
		{"-attack", "-key", "x", "-in", "x"},
	} {
		if err := run(args, io.Discard, io.Discard); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	for _, bad := range []struct {
		rotors, pos, plug string
		reflector         int
	}{
		{"1,1,3,4", "0,0,0,0", "", 1}, {"0,2,3,4", "0,0,0,0", "", 1},
		{"1,2,3,9", "0,0,0,0", "", 1}, {"1,2,3,4", "256,0,0,0", "", 1},
		{"1,2,3,4", "0,0,0", "", 1}, {"1,2,3,4", "0,0,0,0", "aa-bb,aa-cc", 1},
		{"1,2,3,4", "0,0,0,0", "00-00", 1}, {"1,2,3,4", "0,0,0,0", "", 4},
	} {
		if _, err := parseConfig("x", bad.rotors, bad.pos, bad.plug, bad.reflector); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	a, _ := parseConfig("x", "1,2,3,4", "0,0,0,0", "bb-aa,02-01", 1)
	b, _ := parseConfig("x", "1,2,3,4", "0,0,0,0", "01-02,aa-bb", 1)
	if !bytes.Equal(a.macKey(make([]byte, 16)), b.macKey(make([]byte, 16))) {
		t.Fatal("pair order changes authentication")
	}
	dir := t.TempDir()
	in, enc, out := filepath.Join(dir, "in.zip"), filepath.Join(dir, "enc"), filepath.Join(dir, "out.zip")
	fixture(t, in, "zip", false)
	for _, args := range [][]string{
		{"-e", "-key", "x", "-in", in, "-out", enc, "-select", "folder/empty", "-select", "folder/one"},
		{"-d", "-key", "x", "-in", enc, "-out", out},
	} {
		if err := run(args, io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(fileEntries(t, in, "zip"), fileEntries(t, out, "zip")) {
		t.Fatal("CLI round trip")
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

type finalReader struct{ done bool }

func (r *finalReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	p[0] = 42
	return 1, io.EOF
}

func TestStreamIO(t *testing.T) {
	if _, err := copyStream(shortWriter{}, bytes.NewReader([]byte{1, 2}), nil); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if n, err := copyStream(&out, &finalReader{}, nil); err != nil || n != 1 || !bytes.Equal(out.Bytes(), []byte{42}) {
		t.Fatalf("%d %v %v", n, err, out.Bytes())
	}
}
