package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"sort"
	"strconv"
	"strings"
)

const blockSize = 64 * 1024

type pair [2]byte

type config struct {
	Key       string `json:"-"`
	Rotors    [4]int
	Positions [4]byte
	Reflector int
	Plugboard []pair
}

type rotor struct {
	wiring, inverse [256]byte
	position, notch byte
}

type machine struct {
	rotors    [4]rotor
	reflector [256]byte
	panel     [256]byte
}

func generator(key, label string) *rand.Rand {
	h := sha256.Sum256([]byte(key + "::" + label))
	return rand.New(rand.NewSource(int64(binary.BigEndian.Uint64(h[:8]))))
}

func keyedHash(key []byte, data ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	for _, part := range data {
		h.Write(part)
	}
	return h.Sum(nil)
}

func (c config) macKey(salt []byte) []byte {
	settings, _ := json.Marshal(c)
	return keyedHash([]byte(c.Key), []byte("enigma2/auth\x00"), salt, settings)
}

func newMachine(c config, salt []byte, stream int) *machine {
	m := &machine{}
	offset := keyedHash([]byte(c.Key), []byte("enigma2/position\x00"), salt, []byte(strconv.Itoa(stream)))
	for i, id := range c.Rotors {
		r := &m.rotors[i]
		r.position = c.Positions[i] + offset[i]
		r.notch = byte(generator(c.Key, fmt.Sprintf("notch%d", id)).Intn(256))
		for a, b := range generator(c.Key, fmt.Sprintf("rotor%d", id)).Perm(256) {
			r.wiring[a], r.inverse[b] = byte(b), byte(a)
		}
	}
	perm := generator(c.Key, fmt.Sprintf("reflector%d", c.Reflector)).Perm(256)
	for i := 0; i < 256; i += 2 {
		a, b := byte(perm[i]), byte(perm[i+1])
		m.reflector[a], m.reflector[b] = b, a
	}
	for i := range m.panel {
		m.panel[i] = byte(i)
	}
	for _, p := range c.Plugboard {
		m.panel[p[0]], m.panel[p[1]] = p[1], p[0]
	}
	return m
}

func (m *machine) step() {
	var move [4]bool
	move[3] = true
	for i := 1; i < 4; i++ {
		if m.rotors[i].position == m.rotors[i].notch {
			move[i], move[i-1] = true, true
		}
	}
	for i := range m.rotors {
		if move[i] {
			m.rotors[i].position++
		}
	}
}

func (m *machine) core(x byte) byte {
	for i := 3; i >= 0; i-- {
		r := &m.rotors[i]
		x = r.wiring[x+r.position] - r.position
	}
	x = m.reflector[x]
	for i := range m.rotors {
		r := &m.rotors[i]
		x = r.inverse[x+r.position] - r.position
	}
	return x
}

func (m *machine) process(data []byte) {
	for i, x := range data {
		m.step()
		data[i] = m.panel[m.core(m.panel[x])]
	}
}

func copyStream(dst io.Writer, src io.Reader, m *machine) (int64, error) {
	buf := make([]byte, blockSize)
	var total int64
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			if m != nil {
				m.process(buf[:n])
			}
			written, err := dst.Write(buf[:n])
			total += int64(written)
			if err != nil {
				return total, err
			}
			if written != n {
				return total, io.ErrShortWrite
			}
		}
		if readErr == io.EOF {
			return total, nil
		}
		if readErr != nil {
			return total, readErr
		}
	}
}

func parseNumbers(s string, count, max int) ([]int, error) {
	parts := strings.Split(s, ",")
	if len(parts) != count {
		return nil, fmt.Errorf("ожидается %d чисел через запятую", count)
	}
	numbers := make([]int, count)
	for i, part := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 0 || n > max {
			return nil, fmt.Errorf("число %q вне диапазона 0..%d", part, max)
		}
		numbers[i] = n
	}
	return numbers, nil
}

func parseConfig(key, rotors, positions, plug string, reflector int) (config, error) {
	c := config{Key: key, Reflector: reflector}
	if key == "" || reflector < 1 || reflector > 3 {
		return c, fmt.Errorf("нужен непустой ключ и номер рефлектора 1..3")
	}
	ids, err := parseNumbers(rotors, 4, 8)
	if err != nil {
		return c, fmt.Errorf("-rotors: %w", err)
	}
	used := map[int]bool{}
	for i, id := range ids {
		if id == 0 || used[id] {
			return c, fmt.Errorf("-rotors: нужны четыре разных номера 1..8")
		}
		used[id], c.Rotors[i] = true, id
	}
	pos, err := parseNumbers(positions, 4, 255)
	if err != nil {
		return c, fmt.Errorf("-pos: %w", err)
	}
	for i, p := range pos {
		c.Positions[i] = byte(p)
	}
	var contacts [256]bool
	if plug != "" {
		for _, item := range strings.Split(plug, ",") {
			parts := strings.Split(strings.TrimSpace(item), "-")
			if len(parts) != 2 {
				return c, fmt.Errorf("-plug: пары задаются в hex, например 41-42,50-4b")
			}
			a, e1 := strconv.ParseUint(parts[0], 16, 8)
			b, e2 := strconv.ParseUint(parts[1], 16, 8)
			if e1 != nil || e2 != nil || a == b || contacts[a] || contacts[b] {
				return c, fmt.Errorf("-plug: неверная или пересекающаяся пара %q", item)
			}
			contacts[a], contacts[b] = true, true
			if a > b {
				a, b = b, a
			}
			c.Plugboard = append(c.Plugboard, pair{byte(a), byte(b)})
		}
		sort.Slice(c.Plugboard, func(i, j int) bool { return c.Plugboard[i][0] < c.Plugboard[j][0] })
	}
	return c, nil
}
