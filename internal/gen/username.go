package gen

import "strings"

// Username returns a memorable handle of two EFF short list words followed
// by two digits, lowercase alphanumeric only (hyphens inside list words are
// removed), at most 12 characters, for example "acorntiger42". Two words from
// the 1296 word list plus two digits give about 27 bits, enough to be
// unique on any one site and short enough to type. The generator loops
// until the result is not a reserved local part so the same value can serve
// as an alias local part.
func Username() string {
	list := ShortWords()
	for {
		u := alnum(pickWord(list)) + alnum(pickWord(list)) + Chars(Digits, 2)
		if !IsReservedLocal(u) {
			return u
		}
	}
}

// alnum keeps only [a-z0-9] of s.
func alnum(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	return b.String()
}
