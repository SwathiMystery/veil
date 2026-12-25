// Package ids generates row identifiers: 16 random bytes rendered as 26
// lowercase base32 characters (RFC 4648 alphabet, no padding). It also formats
// random bytes as a UUIDv4 string for the "uuid" alias format, which is the
// only place veil shows a UUID.
package ids

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"fmt"
)

// Length is the number of characters in an id produced by New.
const Length = 26

var enc = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// New returns a fresh 26 character id. It panics only if the operating
// system random source is unavailable, which is unrecoverable.
func New() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("ids: crypto/rand failed: %v", err))
	}
	return enc.EncodeToString(b[:])
}

// Encode renders 16 bytes the same way New does. It is used by tests and by
// callers that already hold random bytes.
func Encode(b [16]byte) string {
	return enc.EncodeToString(b[:])
}

// Valid reports whether s has the shape New produces: 26 characters from the
// lowercase base32 alphabet.
func Valid(s string) bool {
	if len(s) != Length {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

// UUIDv4 returns a random RFC 4122 version 4 UUID in its canonical lowercase
// 8-4-4-4-12 text form.
func UUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("ids: crypto/rand failed: %v", err))
	}
	return FormatUUID(b)
}

// FormatUUID sets the version 4 and RFC 4122 variant bits on b and formats it
// as a canonical UUID string.
func FormatUUID(b [16]byte) string {
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:])
}
