package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

const fileMagic = "RSA3ENC\n"
const chunkSize = 64 * 1024

var errIntegrity = errors.New("неверный ключ или повреждённый контейнер")

func encrypt(dst io.Writer, src io.Reader, key *rsa.PublicKey) error {
	if err := validatePublic(key); err != nil {
		return err
	}
	sessionKey := make([]byte, 32)
	defer clear(sessionKey)
	if _, err := rand.Read(sessionKey); err != nil {
		return err
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, key, sessionKey, []byte("lab3:file-key:v1"))
	if err != nil {
		return err
	}
	header := make([]byte, 14+len(wrapped))
	copy(header, fileMagic)
	binary.BigEndian.PutUint16(header[8:10], uint16(len(wrapped)))
	copy(header[10:], wrapped)
	if _, err := rand.Read(header[len(header)-4:]); err != nil {
		return err
	}
	if _, err := dst.Write(header); err != nil {
		return err
	}
	gcm, err := newGCM(sessionKey)
	if err != nil {
		return err
	}
	buf := make([]byte, chunkSize)
	defer clear(buf)
	aad := make([]byte, len(header)+12)
	copy(aad, header)
	nonce := make([]byte, 12)
	copy(nonce, header[len(header)-4:])
	var counter uint64
	writeRecord := func(plain []byte) error {
		if counter == math.MaxUint64 {
			return fmt.Errorf("превышено число блоков")
		}
		binary.BigEndian.PutUint64(nonce[4:], counter)
		binary.BigEndian.PutUint64(aad[len(header):], counter)
		binary.BigEndian.PutUint32(aad[len(header)+8:], uint32(len(plain)))
		sealed := gcm.Seal(nil, nonce, plain, aad)
		if _, err := dst.Write(aad[len(header)+8:]); err != nil {
			return err
		}
		if _, err := dst.Write(sealed); err != nil {
			return err
		}
		counter++
		return nil
	}
	for {
		n, readErr := io.ReadFull(src, buf)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return readErr
		}
		if n > 0 {
			if err := writeRecord(buf[:n]); err != nil {
				return err
			}
		}
		if readErr != nil {
			return writeRecord(nil)
		}
	}
}

func decrypt(dst io.Writer, src io.Reader, key *rsa.PrivateKey) error {
	prefix := make([]byte, 10)
	if _, err := io.ReadFull(src, prefix); err != nil {
		return errIntegrity
	}
	size := int(binary.BigEndian.Uint16(prefix[8:]))
	if string(prefix[:8]) != fileMagic || size != key.Size() {
		return errIntegrity
	}
	header := make([]byte, 14+size)
	copy(header, prefix)
	if _, err := io.ReadFull(src, header[10:]); err != nil {
		return errIntegrity
	}
	sessionKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, header[10:10+size], []byte("lab3:file-key:v1"))
	if err != nil || len(sessionKey) != 32 {
		return errIntegrity
	}
	defer clear(sessionKey)
	gcm, err := newGCM(sessionKey)
	if err != nil {
		return err
	}
	nonce := make([]byte, 12)
	copy(nonce, header[len(header)-4:])
	aad := make([]byte, len(header)+12)
	copy(aad, header)
	sealed := make([]byte, chunkSize+gcm.Overhead())
	plainBuf := make([]byte, chunkSize)
	defer clear(plainBuf)
	for counter := uint64(0); ; counter++ {
		if counter == math.MaxUint64 {
			return errIntegrity
		}
		length := aad[len(header)+8:]
		if _, err := io.ReadFull(src, length); err != nil {
			return errIntegrity
		}
		n := int(binary.BigEndian.Uint32(length))
		if n > chunkSize {
			return errIntegrity
		}
		if _, err := io.ReadFull(src, sealed[:n+gcm.Overhead()]); err != nil {
			return errIntegrity
		}
		binary.BigEndian.PutUint64(nonce[4:], counter)
		binary.BigEndian.PutUint64(aad[len(header):], counter)
		plain, err := gcm.Open(plainBuf[:0], nonce, sealed[:n+gcm.Overhead()], aad)
		if err != nil {
			return errIntegrity
		}
		if n == 0 {
			var extra [1]byte
			if _, err := io.ReadFull(src, extra[:]); err != io.EOF {
				return errIntegrity
			}
			return nil
		}
		if _, err := dst.Write(plain); err != nil {
			return err
		}
	}
}

func fileHash(src io.Reader) ([]byte, error) {
	hash := sha256.New()
	if _, err := io.Copy(hash, src); err != nil {
		return nil, err
	}
	return hash.Sum(nil), nil
}

func sign(src io.Reader, key *rsa.PrivateKey) ([]byte, error) {
	digest, err := fileHash(src)
	if err != nil {
		return nil, err
	}
	return rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
}

func verify(src io.Reader, signature []byte, key *rsa.PublicKey) error {
	digest, err := fileHash(src)
	if err != nil {
		return err
	}
	if err := rsa.VerifyPSS(key, crypto.SHA256, digest, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		return fmt.Errorf("подпись недействительна: неверный ключ, подпись или изменённый файл")
	}
	return nil
}
