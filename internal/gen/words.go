package gen

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"embed"
	"fmt"
	"strings"
	"sync"
)

// The two wordlists under data/ are the EFF Short Wordlist 1 (1296 words of
// at most five letters) and the EFF Large Wordlist (7776 words), published
// by the Electronic Frontier Foundation at
// https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases
// under the Creative Commons Attribution 3.0 license (CC BY 3.0,
// https://creativecommons.org/licenses/by/3.0/). The dice indices of the
// originals are dropped; each file is one lowercase word per line, gzipped.
// The attribution also appears in the repository NOTICE file.
//
//go:embed data/eff_short_wordlist_1.txt.gz data/eff_large_wordlist.txt.gz
var wordFS embed.FS

const (
	shortListFile = "data/eff_short_wordlist_1.txt.gz"
	largeListFile = "data/eff_large_wordlist.txt.gz"

	// ShortListSize and LargeListSize are the expected word counts; loading
	// fails loudly when an embedded file is not the list it claims to be.
	ShortListSize = 1296
	LargeListSize = 7776
)

var (
	shortOnce sync.Once
	shortList []string
	largeOnce sync.Once
	largeList []string
)

// ShortWords returns the EFF short list 1 (1296 words, five letters or
// fewer), used for usernames and the "words" alias format where the result
// must stay short and typeable.
func ShortWords() []string {
	shortOnce.Do(func() { shortList = mustLoad(shortListFile, ShortListSize) })
	return shortList
}

// LargeWords returns the EFF large list (7776 words, 12.9 bits each), used
// for passphrases.
func LargeWords() []string {
	largeOnce.Do(func() { largeList = mustLoad(largeListFile, LargeListSize) })
	return largeList
}

// mustLoad decompresses an embedded list. A corrupt embed is a build error,
// not a runtime condition, so it panics.
func mustLoad(name string, want int) []string {
	words, err := loadList(name)
	if err != nil {
		panic(fmt.Sprintf("gen: %s: %v", name, err))
	}
	if len(words) != want {
		panic(fmt.Sprintf("gen: %s has %d words, want %d", name, len(words), want))
	}
	return words
}

func loadList(name string) ([]string, error) {
	raw, err := wordFS.ReadFile(name)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("gunzip: %w", err)
	}
	defer zr.Close()
	var out []string
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		w := strings.TrimSpace(sc.Text())
		if w == "" {
			continue
		}
		out = append(out, w)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	return out, nil
}
