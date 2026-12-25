// Package totp implements HOTP (RFC 4226) and TOTP (RFC 6238) with SHA1,
// SHA256 and SHA512, 6 to 10 digits and any period, plus the otpauth:// URI
// format that authenticator apps exchange. It depends on the standard
// library only.
package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Supported algorithms, spelled as otpauth URIs spell them.
const (
	SHA1   = "SHA1"
	SHA256 = "SHA256"
	SHA512 = "SHA512"

	DefaultDigits = 6
	DefaultPeriod = 30
	MinDigits     = 6
	MaxDigits     = 10
	MinPeriod     = 5
	MaxPeriod     = 300
)

// Errors returned by the parsers. Callers map ErrInvalid to 422.
var (
	ErrInvalid = errors.New("totp: invalid")
	ErrSecret  = fmt.Errorf("%w secret", ErrInvalid)
	ErrURI     = fmt.Errorf("%w otpauth uri", ErrInvalid)
)

// Key is one enrolled TOTP secret with its parameters.
type Key struct {
	Secret    []byte
	Issuer    string
	Account   string
	Algorithm string // SHA1, SHA256 or SHA512
	Digits    int    // 6 to 10
	Period    int    // seconds
}

// New builds a Key from a base32 secret as shown by the enrolling site
// (case insensitive, spaces and hyphens ignored, padding optional). Zero
// digits, period or algorithm take the defaults 6, 30 and SHA1. Issuer and
// account are kept as given.
func New(secret, issuer, account string, digits, period int, algorithm string) (*Key, error) {
	raw, err := DecodeSecret(secret)
	if err != nil {
		return nil, err
	}
	k := &Key{Secret: raw, Issuer: issuer, Account: account, Algorithm: algorithm, Digits: digits, Period: period}
	if err := k.normalize(); err != nil {
		return nil, err
	}
	return k, nil
}

// DecodeSecret decodes a base32 secret leniently: whitespace and hyphens
// are dropped, case is ignored and missing padding is added. It fails on
// an empty result or characters outside the RFC 4648 alphabet.
func DecodeSecret(s string) ([]byte, error) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == ' ' || r == '-' || r == '\t' || r == '\n' || r == '=':
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
		default:
			b.WriteRune(r)
		}
	}
	clean := b.String()
	if clean == "" {
		return nil, ErrSecret
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil || len(raw) == 0 {
		return nil, ErrSecret
	}
	return raw, nil
}

// EncodeSecret renders raw as unpadded upper case base32, the form used in
// otpauth URIs.
func EncodeSecret(raw []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

// normalize fills defaults and validates the ranges.
func (k *Key) normalize() error {
	if len(k.Secret) == 0 {
		return ErrSecret
	}
	if k.Digits == 0 {
		k.Digits = DefaultDigits
	}
	if k.Period == 0 {
		k.Period = DefaultPeriod
	}
	if k.Algorithm == "" {
		k.Algorithm = SHA1
	}
	k.Algorithm = strings.ToUpper(strings.ReplaceAll(k.Algorithm, "-", ""))
	if hashFor(k.Algorithm) == nil {
		return fmt.Errorf("%w: algorithm %q", ErrInvalid, k.Algorithm)
	}
	if k.Digits < MinDigits || k.Digits > MaxDigits {
		return fmt.Errorf("%w: digits must be %d to %d", ErrInvalid, MinDigits, MaxDigits)
	}
	if k.Period < MinPeriod || k.Period > MaxPeriod {
		return fmt.Errorf("%w: period must be %d to %d seconds", ErrInvalid, MinPeriod, MaxPeriod)
	}
	return nil
}

// Validate reports whether the key's parameters are usable.
func (k *Key) Validate() error {
	c := *k
	return c.normalize()
}

func hashFor(alg string) func() hash.Hash {
	switch alg {
	case SHA1:
		return sha1.New
	case SHA256:
		return sha256.New
	case SHA512:
		return sha512.New
	}
	return nil
}

// HOTP is RFC 4226 with the RFC 6238 hash extension: the dynamic truncation
// of HMAC(secret, counter) to digits decimal digits, zero padded. Unknown
// algorithms fall back to SHA1 and digits outside 6 to 10 are clamped, so
// the function never fails; validate with Key first.
func HOTP(secret []byte, counter uint64, digits int, algorithm string) string {
	h := hashFor(strings.ToUpper(algorithm))
	if h == nil {
		h = sha1.New
	}
	if digits < MinDigits {
		digits = MinDigits
	}
	if digits > MaxDigits {
		digits = MaxDigits
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(h, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	// 10 digits need the full 31 bit value, so skip the modulo there
	// (RFC 6238 Appendix A does the same).
	if digits < 10 {
		code %= mod
	}
	return fmt.Sprintf("%0*d", digits, code)
}

// Counter returns the TOTP time step of t for this key's period.
func (k *Key) Counter(t time.Time) uint64 {
	return uint64(t.Unix() / int64(k.Period))
}

// Code returns the code valid at t.
func (k *Key) Code(t time.Time) string {
	return HOTP(k.Secret, k.Counter(t), k.Digits, k.Algorithm)
}

// Now returns the code valid at t and how many whole seconds remain before
// the next step (1 to Period).
func (k *Key) Now(t time.Time) (code string, secondsLeft int) {
	code = k.Code(t)
	secondsLeft = k.Period - int(t.Unix()%int64(k.Period))
	return code, secondsLeft
}

// Verify reports whether code matches at t or within skew steps on either
// side (skew 1 accepts the previous and next code). The comparison is
// constant time per candidate.
func (k *Key) Verify(code string, t time.Time, skew int) bool {
	c := k.Counter(t)
	ok := false
	for d := -skew; d <= skew; d++ {
		n := int64(c) + int64(d)
		if n < 0 {
			continue
		}
		want := HOTP(k.Secret, uint64(n), k.Digits, k.Algorithm)
		if hmac.Equal([]byte(want), []byte(code)) {
			ok = true
		}
	}
	return ok
}

// ParseURI parses an otpauth://totp/ URI as produced by enrolling sites:
//
//	otpauth://totp/Issuer:account?secret=BASE32&issuer=Issuer&algorithm=SHA1&digits=6&period=30
//
// The label is "issuer:account" or just "account"; a query issuer wins over
// the label issuer. hotp URIs are refused (ErrURI) because veil has no
// counter storage.
func ParseURI(s string) (*Key, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return nil, ErrURI
	}
	if !strings.EqualFold(u.Scheme, "otpauth") {
		return nil, ErrURI
	}
	if !strings.EqualFold(u.Host, "totp") {
		return nil, fmt.Errorf("%w: only totp is supported", ErrURI)
	}
	q := u.Query()
	k := &Key{Algorithm: q.Get("algorithm")}
	label := strings.TrimPrefix(u.Path, "/")
	if i := strings.Index(label, ":"); i >= 0 {
		k.Issuer = strings.TrimSpace(label[:i])
		k.Account = strings.TrimSpace(label[i+1:])
	} else {
		k.Account = strings.TrimSpace(label)
	}
	if iss := q.Get("issuer"); iss != "" {
		k.Issuer = iss
	}
	k.Secret, err = DecodeSecret(q.Get("secret"))
	if err != nil {
		return nil, err
	}
	if d := q.Get("digits"); d != "" {
		k.Digits, err = strconv.Atoi(d)
		if err != nil {
			return nil, fmt.Errorf("%w: digits", ErrURI)
		}
	}
	if p := q.Get("period"); p != "" {
		k.Period, err = strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("%w: period", ErrURI)
		}
	}
	if err := k.normalize(); err != nil {
		return nil, err
	}
	return k, nil
}

// URI formats the key as an otpauth://totp/ URI. Every parameter is
// written explicitly so a round trip through ParseURI is exact.
func (k *Key) URI() string {
	c := *k
	_ = c.normalize()
	label := c.Account
	if c.Issuer != "" {
		label = c.Issuer + ":" + c.Account
	}
	q := url.Values{}
	q.Set("secret", EncodeSecret(c.Secret))
	if c.Issuer != "" {
		q.Set("issuer", c.Issuer)
	}
	q.Set("algorithm", c.Algorithm)
	q.Set("digits", strconv.Itoa(c.Digits))
	q.Set("period", strconv.Itoa(c.Period))
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + label, RawQuery: q.Encode()}
	return u.String()
}
