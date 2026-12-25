package gen

import (
	"fmt"
	"net"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
)

// Reserved local parts the generator never emits and aliases may never
// claim (section 7.8). The list is also published by package alias; it is
// repeated here so gen has no dependency on the alias service.
var Reserved = []string{
	"ra", "b", "postmaster", "abuse", "hostmaster", "webmaster", "admin", "root",
	"noreply", "no-reply", "mailer-daemon", "dmarc", "veil",
}

// IsReservedLocal reports whether local (case insensitive, any +extension
// removed) is a reserved local part.
func IsReservedLocal(local string) bool {
	local = strings.ToLower(local)
	if i := strings.IndexByte(local, '+'); i >= 0 {
		local = local[:i]
	}
	for _, r := range Reserved {
		if local == r {
			return true
		}
	}
	return false
}

// Shapes of the generated alias local parts.
const (
	// LocalAlphabet is the alphabet of the "chars" format and of the random
	// suffix of the "site" format.
	LocalAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	// CharsLength is the length of a "chars" local part: 36^12 is 62 bits.
	CharsLength = 12
	// SiteSuffixLength is the random tail appended to the site label so two
	// identities for the same site never collide: 36^4 is 20.7 bits.
	SiteSuffixLength = 4
	// SiteLabelMax truncates very long site labels.
	SiteLabelMax = 20
	// WordsDigits is the digit count after the two words of the "words"
	// format.
	WordsDigits = 2
)

// Local returns a fresh local part in the given alias format:
//
//	words  two EFF short list words and two digits: "acorn.tiger42"
//	site   the registrable label of site plus a dot and four random
//	       characters: "github.k3x9"; "site" when the label is empty
//	chars  twelve random characters from [a-z0-9]
//	uuid   a random version 4 UUID
//
// "custom" is the user's own value and is validated by the alias service,
// so Local returns ErrOptions for it and for unknown formats. Results are
// lowercase, contain only [a-z0-9.-] and are never reserved.
func Local(format, site string) (string, error) {
	for {
		var local string
		switch format {
		case model.AliasFormatWords:
			local = LocalWords()
		case model.AliasFormatSite:
			local = LocalSite(site)
		case model.AliasFormatChars:
			local = LocalChars()
		case model.AliasFormatUUID:
			local = LocalUUID()
		default:
			return "", fmt.Errorf("%w: unknown alias format %q", ErrOptions, format)
		}
		if !IsReservedLocal(local) {
			return local, nil
		}
	}
}

// LocalWords is the "words" format: word.word plus two digits.
func LocalWords() string {
	list := ShortWords()
	return pickWord(list) + "." + pickWord(list) + Chars(Digits, WordsDigits)
}

// LocalChars is the "chars" format: twelve characters from [a-z0-9].
func LocalChars() string {
	return Chars(LocalAlphabet, CharsLength)
}

// LocalUUID is the "uuid" format.
func LocalUUID() string {
	return ids.UUIDv4()
}

// LocalSite is the "site" format: SiteLabel(site), or "site" when that is
// empty, then "." and four random characters.
func LocalSite(site string) string {
	label := SiteLabel(site)
	if label == "" {
		label = "site"
	}
	return label + "." + Chars(LocalAlphabet, SiteSuffixLength)
}

// SiteLabel reduces a hostname or URL to the leftmost label of its
// registrable domain (eTLD+1), stripped to [a-z0-9] and cut to SiteLabelMax
// characters: "https://accounts.google.com/x" becomes "google",
// "shop.example.co.uk" becomes "example", "GitHub" becomes "github". IP
// addresses keep all their digits. The result is empty when nothing
// alphanumeric remains.
func SiteLabel(site string) string {
	host := hostOf(site)
	if host == "" {
		return ""
	}
	label := host
	if strings.Contains(host, ".") && net.ParseIP(host) == nil {
		if e, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
			label = e
		}
		if i := strings.IndexByte(label, '.'); i >= 0 {
			label = label[:i]
		}
	}
	label = alnum(label)
	if len(label) > SiteLabelMax {
		label = label[:SiteLabelMax]
	}
	return label
}

// hostOf lowercases s and strips scheme, userinfo, port, path and query so
// that a pasted URL and a bare hostname reduce to the same host.
func hostOf(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.IndexByte(s, ']'); i >= 0 {
			s = s[1:i]
		}
	} else if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(s, ".")
}
