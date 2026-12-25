package gen

import (
	"fmt"
	"strings"

	"github.com/SwathiMystery/veil/internal/model"
)

// Character classes of the password generator. Symbols exclude quotes,
// backslash, backtick, angle brackets and space, which many sites reject or
// mangle.
const (
	Upper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	Lower   = "abcdefghijklmnopqrstuvwxyz"
	Digits  = "0123456789"
	Symbols = "!@#$%^&*()-_=+[]{};:,.?/"

	// Ambiguous characters removed when avoid_ambiguous is set.
	Ambiguous = "Il1O0o|"

	MinPasswordLength = 8
	MaxPasswordLength = 128
	DefaultLength     = 20
)

// DefaultPasswordOptions is the generator configuration of section 6:
// 20 characters, every class, at least one digit and one symbol.
func DefaultPasswordOptions() model.PasswordOptions {
	return model.PasswordOptions{
		Length: DefaultLength, Upper: true, Lower: true, Digits: true, Symbols: true,
		MinDigits: 1, MinSymbols: 1,
	}
}

// Password generates a character password or, when opts.Passphrase is set, a
// passphrase. A zero Length means DefaultLength; when no class is enabled
// the section 6 defaults apply (all four classes, one digit and one symbol
// minimum). ErrOptions is returned for a length outside 8 to 128 or
// minimums the length cannot hold.
func Password(opts model.PasswordOptions) (string, error) {
	if opts.Passphrase != nil {
		return Passphrase(*opts.Passphrase)
	}
	if opts.Length == 0 {
		opts.Length = DefaultLength
	}
	if opts.Length < MinPasswordLength || opts.Length > MaxPasswordLength {
		return "", fmt.Errorf("%w: length must be %d to %d", ErrOptions, MinPasswordLength, MaxPasswordLength)
	}
	if !opts.Upper && !opts.Lower && !opts.Digits && !opts.Symbols {
		// No class chosen: the section 6 defaults, keeping the length.
		d := DefaultPasswordOptions()
		d.Length, d.AvoidAmbiguous = opts.Length, opts.AvoidAmbiguous
		opts = d
	}
	if opts.MinDigits < 0 || opts.MinSymbols < 0 {
		return "", fmt.Errorf("%w: minimums must not be negative", ErrOptions)
	}
	if opts.MinDigits > 0 && !opts.Digits {
		return "", fmt.Errorf("%w: min_digits needs digits enabled", ErrOptions)
	}
	if opts.MinSymbols > 0 && !opts.Symbols {
		return "", fmt.Errorf("%w: min_symbols needs symbols enabled", ErrOptions)
	}
	if opts.MinDigits+opts.MinSymbols > opts.Length {
		return "", fmt.Errorf("%w: minimums exceed length", ErrOptions)
	}

	strip := func(s string) string {
		if !opts.AvoidAmbiguous {
			return s
		}
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if strings.IndexByte(Ambiguous, s[i]) < 0 {
				b.WriteByte(s[i])
			}
		}
		return b.String()
	}
	var all strings.Builder
	digits, symbols := strip(Digits), Symbols
	if opts.Upper {
		all.WriteString(strip(Upper))
	}
	if opts.Lower {
		all.WriteString(strip(Lower))
	}
	if opts.Digits {
		all.WriteString(digits)
	}
	if opts.Symbols {
		all.WriteString(symbols)
	}
	alphabet := all.String()
	if alphabet == "" {
		return "", fmt.Errorf("%w: empty alphabet", ErrOptions)
	}

	out := make([]byte, 0, opts.Length)
	for i := 0; i < opts.MinDigits; i++ {
		out = append(out, pick(digits))
	}
	for i := 0; i < opts.MinSymbols; i++ {
		out = append(out, pick(symbols))
	}
	for len(out) < opts.Length {
		out = append(out, pick(alphabet))
	}
	shuffle(out)
	return string(out), nil
}

// CountClass returns how many bytes of s belong to class.
func CountClass(s, class string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(class, s[i]) >= 0 {
			n++
		}
	}
	return n
}
