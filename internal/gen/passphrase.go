package gen

import (
	"fmt"
	"strings"

	"github.com/SwathiMystery/veil/internal/model"
)

// Passphrase bounds.
const (
	MinWords     = 3
	MaxWords     = 12
	DefaultWords = 5
)

// Passphrase draws opts.Words words from the EFF large list and joins them
// with opts.Separator (default "-"). Capitalize upper cases the first letter
// of every word; Number appends one random digit to one random word, the
// Bitwarden convention. A zero Words means DefaultWords; ErrOptions outside
// 3 to 12. Separators are limited to eight characters.
func Passphrase(opts model.PassphraseOptions) (string, error) {
	if opts.Words == 0 {
		opts.Words = DefaultWords
	}
	if opts.Words < MinWords || opts.Words > MaxWords {
		return "", fmt.Errorf("%w: words must be %d to %d", ErrOptions, MinWords, MaxWords)
	}
	if opts.Separator == "" {
		opts.Separator = "-"
	}
	if len(opts.Separator) > 8 {
		return "", fmt.Errorf("%w: separator too long", ErrOptions)
	}
	list := LargeWords()
	words := make([]string, opts.Words)
	for i := range words {
		w := pickWord(list)
		if opts.Capitalize {
			w = strings.ToUpper(w[:1]) + w[1:]
		}
		words[i] = w
	}
	if opts.Number {
		i := Intn(len(words))
		words[i] += string(pick(Digits))
	}
	return strings.Join(words, opts.Separator), nil
}
