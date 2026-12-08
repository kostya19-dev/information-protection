package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

var testKey, otherKey *rsa.PrivateKey

func TestMain(m *testing.M) {
	var err error
	testKey, err = generateKey(2048)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	otherKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}
func TestMillerRabin(t *testing.T) {
	for n := int64(-3); n <= 1000; n++ {
		value := big.NewInt(n)
		got, err := isPrime(value, 16)
		if err != nil || got != value.ProbablyPrime(32) {
			t.Fatalf("n=%d: %v, %v", n, got, err)
		}
	}
	for _, value := range []string{"2047", "1373653", "3215031751", "3825123056546413051"} {
		n, _ := new(big.Int).SetString(value, 10)
		ok, err := isPrime(n, 64)
		if err != nil || ok {
			t.Fatalf("псевдопростое %s принято: %v", value, err)
		}
	}
	for _, bits := range []int{2, 17, 129} {
		p, err := generatePrime(bits)
		if err != nil || p.BitLen() != bits || !p.ProbablyPrime(64) {
			t.Fatalf("генерация %d бит: %v", bits, err)
		}
	}
}
func TestGeneratedKey(t *testing.T) {
	if testKey.N.BitLen() != 2048 || testKey.E != 65537 || testKey.Primes[0].Cmp(testKey.Primes[1]) == 0 {
		t.Fatal("неверные параметры RSA")
	}
	phi := big.NewInt(1)
	for _, p := range testKey.Primes {
		if !p.ProbablyPrime(64) {
			t.Fatal("множитель не прошёл независимую проверку")
		}
		phi.Mul(phi, new(big.Int).Sub(p, big.NewInt(1)))
	}
	product := new(big.Int).Mul(testKey.D, big.NewInt(int64(testKey.E)))
	if product.Mod(product, phi).Cmp(big.NewInt(1)) != 0 {
		t.Fatal("ed mod phi != 1")
	}
	if err := testKey.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bits := range []int{0, 512, 1024, 2049, 8192} {
		if _, err := generateKey(bits); err == nil {
			t.Fatalf("принята длина %d", bits)
		}
	}
}
func TestPBKDF2Vectors(t *testing.T) {
	for _, tc := range []struct {
		iterations int
		expected   string
	}{
		{1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"},
		{2, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"},
		{4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"},
	} {
		actual := hex.EncodeToString(deriveKey([]byte("password"), []byte("salt"), tc.iterations))
		if actual != tc.expected {
			t.Fatalf("PBKDF2 %d: %s", tc.iterations, actual)
		}
	}
}
func TestProtectedKeys(t *testing.T) {
	password := []byte("пароль для теста")
	encoded, err := encodePrivate(testKey, password)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(encoded) {
		t.Fatal("закрытый ключ не JSON")
	}
	if bytes.Contains(encoded, x509.MarshalPKCS1PrivateKey(testKey)) {
		t.Fatal("закрытый ключ записан открыто")
	}
	decoded, err := decodePrivate(encoded, password)
	if err != nil || decoded.D.Cmp(testKey.D) != 0 || decoded.N.Cmp(testKey.N) != 0 {
		t.Fatalf("ключ не восстановлен: %v", err)
	}
	repeated, err := encodePrivate(testKey, password)
	if err != nil || bytes.Equal(encoded, repeated) {
		t.Fatal("защита ключа должна использовать случайные соль и nonce")
	}
	if _, err := decodePrivate(encoded, []byte("неверный")); !errors.Is(err, errPassword) {
		t.Fatal("принят неверный пароль")
	}
	for _, pos := range []int{0, 12, 28, 40, len(encoded) - 1} {
		tampered := bytes.Clone(encoded)
		tampered[pos] ^= 1
		if _, err := decodePrivate(tampered, password); err == nil {
			t.Fatalf("принято повреждение ключа в позиции %d", pos)
		}
	}
	for _, pos := range []int{12, 28, 40} {
		var value privateKeyJSON
		if err := json.Unmarshal(encoded, &value); err != nil {
			t.Fatal(err)
		}
		value.ProtectedKey[pos] ^= 1
		tampered, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodePrivate(tampered, password); err == nil {
			t.Fatal("принято изменение защищённого ключа")
		}
	}
	for _, iterations := range []uint32{0, 1, 599999, 2000001, 0xffffffff} {
		var value privateKeyJSON
		if err := json.Unmarshal(encoded, &value); err != nil {
			t.Fatal(err)
		}
		binary.BigEndian.PutUint32(value.ProtectedKey[8:12], iterations)
		tampered, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodePrivate(tampered, password); err == nil {
			t.Fatal("принято недопустимое число итераций")
		}
	}
	if _, err := encodePrivate(testKey, nil); err == nil {
		t.Fatal("принят пустой пароль")
	}
	for _, data := range [][]byte{nil, encoded[:20], append(bytes.Clone(encoded), 0)} {
		if _, err := decodePrivate(data, password); err == nil {
			t.Fatal("принят некорректный формат ключа")
		}
	}
	pub, err := encodePublic(&testKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(pub) {
		t.Fatal("открытый ключ не JSON")
	}
	restored, err := decodePublic(pub)
	if err != nil || restored.N.Cmp(testKey.N) != 0 {
		t.Fatal("открытый ключ не восстановлен")
	}
	if _, err := decodePublic(append(pub, 'x')); err == nil {
		t.Fatal("приняты лишние данные JSON")
	}
}
func sample(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i)
	}
	return data
}
func encrypted(t *testing.T, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := encrypt(&out, bytes.NewReader(data), &testKey.PublicKey); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
func TestBoundaryRoundTrips(t *testing.T) {
	for _, size := range []int{0, 1, 190, 191, 256, 257, chunkSize - 1, chunkSize, chunkSize + 1, 3*chunkSize + 17} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			original := sample(size)
			ciphertext := encrypted(t, original)
			var restored bytes.Buffer
			if err := decrypt(&restored, bytes.NewReader(ciphertext), testKey); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(original, restored.Bytes()) {
				t.Fatal("данные отличаются")
			}
			signature, err := sign(bytes.NewReader(original), testKey)
			if err != nil {
				t.Fatal(err)
			}
			if err := verify(bytes.NewReader(original), signature, &testKey.PublicKey); err != nil {
				t.Fatal(err)
			}
			hash := sha256.Sum256(original)
			if err := rsa.VerifyPSS(&testKey.PublicKey, crypto.SHA256, hash[:], signature, &rsa.PSSOptions{SaltLength: 32}); err != nil {
				t.Fatal(err)
			}
		})
	}
	first := encrypted(t, []byte("same data"))
	second := encrypted(t, []byte("same data"))
	if bytes.Equal(first, second) {
		t.Fatal("шифрование должно быть рандомизировано")
	}
}
func TestContainerTampering(t *testing.T) {
	data := encrypted(t, sample(3*chunkSize+17))
	headerSize := 14 + testKey.Size()
	recordSize := 4 + chunkSize + 16
	cases := map[string][]byte{
		"empty":              {},
		"header truncated":   data[:headerSize-1],
		"no final record":    data[:len(data)-20],
		"last tag truncated": data[:len(data)-1],
		"first block only":   data[:headerSize+recordSize],
		"extra bytes":        append(bytes.Clone(data), 0),
	}
	for _, pos := range []int{0, 8, 10, headerSize - 1, headerSize, headerSize + 4, len(data) - 1} {
		changed := bytes.Clone(data)
		changed[pos] ^= 1
		cases[fmt.Sprintf("modified byte %d", pos)] = changed
	}
	swapped := bytes.Clone(data)
	copy(swapped[headerSize:headerSize+recordSize], data[headerSize+recordSize:headerSize+2*recordSize])
	copy(swapped[headerSize+recordSize:headerSize+2*recordSize], data[headerSize:headerSize+recordSize])
	cases["swapped blocks"] = swapped
	duplicated := append(bytes.Clone(data[:headerSize+recordSize]), data[headerSize:]...)
	cases["duplicated block"] = duplicated
	removed := append(bytes.Clone(data[:headerSize]), data[headerSize+recordSize:]...)
	cases["removed block"] = removed
	for name, changed := range cases {
		t.Run(name, func(t *testing.T) {
			if err := decrypt(io.Discard, bytes.NewReader(changed), testKey); err == nil {
				t.Fatal("повреждённый контейнер принят")
			}
		})
	}
	if err := decrypt(io.Discard, bytes.NewReader(data), otherKey); err == nil {
		t.Fatal("принят чужой ключ")
	}
}
func TestSignatureFailures(t *testing.T) {
	data := []byte("исходный файл")
	signature, err := sign(bytes.NewReader(data), testKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(bytes.NewReader(append(bytes.Clone(data), 0)), signature, &testKey.PublicKey); err == nil {
		t.Fatal("принят изменённый файл")
	}
	if err := verify(bytes.NewReader(data), signature, &otherKey.PublicKey); err == nil {
		t.Fatal("принят чужой ключ")
	}
	for _, sig := range [][]byte{nil, signature[:len(signature)-1], append(bytes.Clone(signature), 0)} {
		if err := verify(bytes.NewReader(data), sig, &testKey.PublicKey); err == nil {
			t.Fatal("принята неверная длина подписи")
		}
	}
	signature[0] ^= 1
	if err := verify(bytes.NewReader(data), signature, &testKey.PublicKey); err == nil {
		t.Fatal("принята изменённая подпись")
	}
}
func TestCLIAndAtomicOutput(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path(name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(path(name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	call := func(args ...string) error { return run(args, io.Discard, io.Discard) }
	t.Setenv("LAB3_PASSWORD", "test password")
	pub, _ := encodePublic(&testKey.PublicKey)
	priv, err := encodePrivate(testKey, []byte("test password"))
	if err != nil {
		t.Fatal(err)
	}
	write("public.json", pub)
	write("private.json", priv)
	write("plain", sample(chunkSize+1))
	if err := call("encrypt", "-public", path("public.json"), "-in", path("plain"), "-out", path("cipher")); err != nil {
		t.Fatal(err)
	}
	if err := call("decrypt", "-private", path("private.json"), "-in", path("cipher"), "-out", path("restored")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read("plain"), read("restored")) {
		t.Fatal("CLI не восстановил файл")
	}
	if err := call("sign", "-private", path("private.json"), "-in", path("plain"), "-sig", path("sig")); err != nil {
		t.Fatal(err)
	}
	if err := call("verify", "-public", path("public.json"), "-in", path("plain"), "-sig", path("sig")); err != nil {
		t.Fatal(err)
	}
	broken := read("cipher")
	broken[len(broken)-1] ^= 1
	write("broken", broken)
	write("restored", []byte("KEEP"))
	if err := call("decrypt", "-private", path("private.json"), "-in", path("broken"), "-out", path("restored")); err == nil {
		t.Fatal("повреждение не обнаружено")
	}
	if string(read("restored")) != "KEEP" {
		t.Fatal("результат повреждён после ошибки")
	}
	if err := call("decrypt", "-private", path("private.json"), "-in", path("broken"), "-out", path("absent")); err == nil {
		t.Fatal("повреждение не обнаружено")
	}
	if _, err := os.Stat(path("absent")); !os.IsNotExist(err) {
		t.Fatal("ошибка оставила выходной файл")
	}
	t.Setenv("LAB3_PASSWORD", "wrong")
	if err := call("decrypt", "-private", path("private.json"), "-in", path("cipher"), "-out", path("restored")); err == nil || string(read("restored")) != "KEEP" {
		t.Fatal("неверный пароль должен сохранить выход")
	}
	for _, args := range [][]string{
		{}, {"unknown"}, {"encrypt"}, {"encrypt", "-private", path("private.json")},
		{"encrypt", "-public", path("public.json"), "-in", path("plain"), "-out", path("plain")},
		{"keygen", "-public", path("public.json"), "-private", path("private.json")},
		{"sign", "-private", path("private.json"), "-in", path("plain"), "-sig", path("sig"), "-pass-file", path("pass"), "-pass-env", "CUSTOM"},
	} {
		if err := call(args...); err == nil {
			t.Fatalf("приняты неверные аргументы %v", args)
		}
	}
	if err := os.Link(path("plain"), path("alias")); err != nil {
		t.Fatal(err)
	}
	if err := call("encrypt", "-public", path("public.json"), "-in", path("plain"), "-out", path("alias")); err == nil {
		t.Fatal("совпадающие файлы не обнаружены")
	}
	if err := call("-h"); err != nil {
		t.Fatal(err)
	}
	leftovers, _ := filepath.Glob(path(".rsa-tmp-*"))
	if len(leftovers) != 0 {
		t.Fatal("остались временные файлы")
	}
}
func TestPasswordFileAndNewFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "password")
	if err := os.WriteFile(path, []byte("  secret  \r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	password, err := readPassword(path, "UNUSED")
	if err != nil || string(password) != "  secret  " {
		t.Fatal("пробелы пароля должны сохраняться")
	}
	t.Setenv("EMPTY_PASSWORD", "")
	if _, err := readPassword("", "EMPTY_PASSWORD"); err == nil {
		t.Fatal("пустой пароль принят")
	}
	if err := writeNew(path, []byte("changed"), 0600); err == nil {
		t.Fatal("существующий файл перезаписан")
	}
	fresh := filepath.Join(dir, "new")
	if err := writeNew(fresh, []byte("value"), 0600); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(fresh)
	if err != nil || stat.Mode().Perm() != 0600 {
		t.Fatal("неверные права закрытого файла")
	}
	failure := errors.New("write failure")
	if err := atomicWrite(fresh, func(w io.Writer) error {
		w.Write([]byte("partial"))
		return failure
	}); !errors.Is(err, failure) {
		t.Fatal("ошибка записи потеряна")
	}
	data, _ := os.ReadFile(fresh)
	if string(data) != "value" {
		t.Fatal("частичный результат заменил существующий файл")
	}
}
