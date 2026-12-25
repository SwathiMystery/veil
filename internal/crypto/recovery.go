package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// RecoveryKeyLen is the length of the unpadded base64url form of the 32 byte
// recovery key.
const RecoveryKeyLen = 43

// recoveryGroups is the 8-8-8-8-8-3 display grouping of section 4.1.
var recoveryGroups = []int{8, 8, 8, 8, 8, 3}

// ErrRecoveryKey is returned for input that is not a recovery key.
var ErrRecoveryKey = errors.New("crypto: not a recovery key")

// NewRecoveryKey returns 32 random bytes for RK. The bytes are resampled until
// their base64url encoding contains no "-", so the hyphen separated display
// form can be pasted back and decoded without ambiguity (the "_" character of
// the alphabet is kept). About half of all candidates are accepted, which
// costs 128 bits minus one bit of entropy.
func NewRecoveryKey() ([]byte, error) {
	rk := make([]byte, KeySize)
	for {
		if _, err := rand.Read(rk); err != nil {
			return nil, fmt.Errorf("crypto: recovery key: %w", err)
		}
		if !strings.Contains(EncodeRecoveryKey(rk), "-") {
			return rk, nil
		}
	}
}

// EncodeRecoveryKey renders rk as 43 unpadded base64url characters.
func EncodeRecoveryKey(rk []byte) string {
	return base64.RawURLEncoding.EncodeToString(rk)
}

// FormatRecoveryKey renders rk in display groups of 8-8-8-8-8-3 joined by
// hyphens, the form shown once at setup and in the recovery kit.
func FormatRecoveryKey(rk []byte) string {
	s := EncodeRecoveryKey(rk)
	var parts []string
	for _, n := range recoveryGroups {
		if len(s) < n {
			n = len(s)
		}
		parts = append(parts, s[:n])
		s = s[n:]
		if s == "" {
			break
		}
	}
	return strings.Join(parts, "-")
}

// DecodeRecoveryKey accepts the plain 43 character form or any spaced or
// hyphenated grouping of it (also trailing "=" padding) and returns the 32
// byte key.
func DecodeRecoveryKey(s string) ([]byte, error) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == ' ', r == '\t', r == '\n', r == '\r', r == '-', r == '=':
			continue
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			b.WriteRune(r)
		default:
			return nil, fmt.Errorf("%w: unexpected character %q", ErrRecoveryKey, r)
		}
	}
	clean := b.String()
	if len(clean) != RecoveryKeyLen {
		return nil, fmt.Errorf("%w: expected %d characters, got %d", ErrRecoveryKey, RecoveryKeyLen, len(clean))
	}
	rk, err := base64.RawURLEncoding.DecodeString(clean)
	if err != nil || len(rk) != KeySize {
		return nil, ErrRecoveryKey
	}
	return rk, nil
}
