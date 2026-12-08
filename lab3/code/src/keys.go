package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
)

const keyMagic = "RSA3KEY\n"
const passwordIterations = 600000

var errPassword = errors.New("неверный пароль или повреждённый закрытый ключ")

func isPrime(n *big.Int, rounds int) (bool, error) {
	if n.Sign() <= 0 || n.Cmp(big.NewInt(2)) < 0 || rounds < 1 {
		return false, nil
	}
	for _, p := range []int64{2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47} {
		prime := big.NewInt(p)
		if n.Cmp(prime) == 0 {
			return true, nil
		}
		if new(big.Int).Mod(n, prime).Sign() == 0 {
			return false, nil
		}
	}
	one := big.NewInt(1)
	nMinusOne := new(big.Int).Sub(n, one)
	d := new(big.Int).Set(nMinusOne)
	s := 0
	for d.Bit(0) == 0 {
		d.Rsh(d, 1)
		s++
	}
	limit := new(big.Int).Sub(n, big.NewInt(3))
	for i := 0; i < rounds; i++ {
		a, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return false, err
		}
		a.Add(a, big.NewInt(2))
		x := new(big.Int).Exp(a, d, n)
		if x.Cmp(one) == 0 || x.Cmp(nMinusOne) == 0 {
			continue
		}
		passed := false
		for j := 1; j < s; j++ {
			x.Mul(x, x).Mod(x, n)
			if x.Cmp(nMinusOne) == 0 {
				passed = true
				break
			}
			if x.Cmp(one) == 0 {
				return false, nil
			}
		}
		if !passed {
			return false, nil
		}
	}
	return true, nil
}

func generatePrime(bits int) (*big.Int, error) {
	if bits < 2 {
		return nil, fmt.Errorf("недопустимая длина простого числа")
	}
	data := make([]byte, (bits+7)/8)
	for {
		if _, err := rand.Read(data); err != nil {
			return nil, err
		}
		data[0] &= byte(255 >> (len(data)*8 - bits))
		data[0] |= byte(1 << ((bits - 1) % 8))
		data[len(data)-1] |= 1
		n := new(big.Int).SetBytes(data)
		ok, err := isPrime(n, 64)
		if err != nil {
			return nil, err
		}
		if ok {
			return n, nil
		}
	}
}

func generateKey(bits int) (*rsa.PrivateKey, error) {
	if bits != 2048 && bits != 3072 && bits != 4096 {
		return nil, fmt.Errorf("размер RSA должен быть 2048, 3072 или 4096 бит")
	}
	e := big.NewInt(65537)
	one := big.NewInt(1)
	for {
		p, err := generatePrime(bits / 2)
		if err != nil {
			return nil, err
		}
		q, err := generatePrime(bits - bits/2)
		if err != nil {
			return nil, err
		}
		n := new(big.Int).Mul(p, q)
		if p.Cmp(q) == 0 || n.BitLen() != bits {
			continue
		}
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		d := new(big.Int).ModInverse(e, phi)
		if d == nil {
			continue
		}
		key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: int(e.Int64())}, D: d, Primes: []*big.Int{p, q}}
		if err := key.Validate(); err != nil {
			return nil, err
		}
		key.Precompute()
		return key, nil
	}
}

func deriveKey(password, salt []byte, iterations int) []byte {
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	mac.Write([]byte{0, 0, 0, 1})
	u := mac.Sum(nil)
	result := append([]byte(nil), u...)
	for i := 1; i < iterations; i++ {
		mac.Reset()
		mac.Write(u)
		u = mac.Sum(u[:0])
		for j := range result {
			result[j] ^= u[j]
		}
	}
	return result
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func protectPrivate(key *rsa.PrivateKey, password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, fmt.Errorf("мастер-пароль не должен быть пустым")
	}
	header := make([]byte, 40)
	copy(header, keyMagic)
	binary.BigEndian.PutUint32(header[8:12], passwordIterations)
	if _, err := rand.Read(header[12:]); err != nil {
		return nil, err
	}
	derived := deriveKey(password, header[12:28], passwordIterations)
	defer clear(derived)
	gcm, err := newGCM(derived)
	if err != nil {
		return nil, err
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	defer clear(der)
	return gcm.Seal(header, header[28:40], der, header), nil
}

func unprotectPrivate(data, password []byte) (*rsa.PrivateKey, error) {
	if len(data) < 56 || string(data[:8]) != keyMagic || len(password) == 0 {
		return nil, errPassword
	}
	iterations := binary.BigEndian.Uint32(data[8:12])
	if iterations < passwordIterations || iterations > 2000000 {
		return nil, errPassword
	}
	derived := deriveKey(password, data[12:28], int(iterations))
	defer clear(derived)
	gcm, err := newGCM(derived)
	if err != nil {
		return nil, err
	}
	der, err := gcm.Open(nil, data[28:40], data[40:], data[:40])
	if err != nil {
		return nil, errPassword
	}
	defer clear(der)
	key, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, errPassword
	}
	if err := validatePublic(&key.PublicKey); err != nil {
		return nil, err
	}
	if len(key.Primes) != 2 {
		return nil, fmt.Errorf("требуется RSA с двумя простыми множителями")
	}
	if err := key.Validate(); err != nil {
		return nil, err
	}
	return key, nil
}

func validatePublic(key *rsa.PublicKey) error {
	if key == nil || key.N == nil || key.N.Sign() <= 0 || key.N.Bit(0) == 0 || key.E != 65537 {
		return fmt.Errorf("неверный открытый ключ RSA")
	}
	bits := key.N.BitLen()
	if bits != 2048 && bits != 3072 && bits != 4096 {
		return fmt.Errorf("неподдерживаемая длина ключа RSA")
	}
	return nil
}

type publicKeyJSON struct {
	Format string `json:"format"`
	N      string `json:"n"`
	E      int    `json:"e"`
}

type privateKeyJSON struct {
	Format       string `json:"format"`
	ProtectedKey []byte `json:"protected_key"`
}

func readKeyJSON(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("лишние данные после ключа JSON")
	}
	return nil
}

func encodePrivate(key *rsa.PrivateKey, password []byte) ([]byte, error) {
	data, err := protectPrivate(key, password)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(privateKeyJSON{Format: "lab3-rsa-private-v1", ProtectedKey: data}, "", "  ")
}

func decodePrivate(data, password []byte) (*rsa.PrivateKey, error) {
	var value privateKeyJSON
	if err := readKeyJSON(data, &value); err != nil || value.Format != "lab3-rsa-private-v1" {
		return nil, errPassword
	}
	return unprotectPrivate(value.ProtectedKey, password)
}

func encodePublic(key *rsa.PublicKey) ([]byte, error) {
	if err := validatePublic(key); err != nil {
		return nil, err
	}
	return json.MarshalIndent(publicKeyJSON{Format: "lab3-rsa-public-v1", N: key.N.String(), E: key.E}, "", "  ")
}

func decodePublic(data []byte) (*rsa.PublicKey, error) {
	var value publicKeyJSON
	if err := readKeyJSON(data, &value); err != nil {
		return nil, err
	}
	n, ok := new(big.Int).SetString(value.N, 10)
	if value.Format != "lab3-rsa-public-v1" || !ok || n.String() != value.N {
		return nil, fmt.Errorf("неверный открытый ключ JSON")
	}
	key := &rsa.PublicKey{N: n, E: value.E}
	return key, validatePublic(key)
}
