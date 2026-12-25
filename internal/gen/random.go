// Package gen holds every random value generator of veil: character
// passwords, EFF passphrases, usernames and alias local parts. All draws come
// from crypto/rand through rejection sampling so every alphabet position is
// equally likely (no modulo bias). The EFF wordlists are embedded gzipped
// under data/ and loaded on first use.
package gen

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrOptions is returned for generator options outside the documented
// ranges. Callers map it to 422 invalid.
var ErrOptions = errors.New("gen: invalid options")

// Intn returns a uniform random integer in [0, n) from crypto/rand. It uses
// rejection sampling: a 32 bit draw is discarded when it falls into the
// partial bucket above the largest multiple of n, so no residue is favoured.
// n must be positive and at most 1<<31; it panics otherwise because that is a
// programming error, not an input error.
func Intn(n int) int {
	if n <= 0 || n > 1<<31 {
		panic(fmt.Sprintf("gen: Intn(%d) out of range", n))
	}
	if n == 1 {
		return 0
	}
	un := uint32(n)
	// Largest multiple of n that fits in 32 bits; draws at or above it are
	// rejected so every residue class has exactly limit/n representatives.
	limit := (uint32(1<<32-1) / un) * un
	var buf [4]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			panic(fmt.Sprintf("gen: crypto/rand failed: %v", err))
		}
		x := binary.BigEndian.Uint32(buf[:])
		if x < limit {
			return int(x % un)
		}
	}
}

// pick returns one uniformly chosen byte of alphabet.
func pick(alphabet string) byte {
	return alphabet[Intn(len(alphabet))]
}

// pickWord returns one uniformly chosen word of list.
func pickWord(list []string) string {
	return list[Intn(len(list))]
}

// shuffle permutes b in place with a Fisher-Yates walk over uniform draws.
func shuffle(b []byte) {
	for i := len(b) - 1; i > 0; i-- {
		j := Intn(i + 1)
		b[i], b[j] = b[j], b[i]
	}
}

// Chars returns n characters drawn uniformly from alphabet. It is the
// building block of the "chars" alias format and the site suffix.
func Chars(alphabet string, n int) string {
	if n <= 0 || alphabet == "" {
		return ""
	}
	out := make([]byte, n)
	for i := range out {
		out[i] = pick(alphabet)
	}
	return string(out)
}
