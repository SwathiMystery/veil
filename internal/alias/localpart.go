package alias

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/net/idna"

	"github.com/SwathiMystery/veil/internal/gen"
	"github.com/SwathiMystery/veil/internal/model"
)

// Local part rules (section 7.4 and 7.8). An alias local part is 1 to 64
// characters of [a-z0-9._-], never starts or ends with a dot, has no two
// dots in a row, contains no "+" (the extension separator) and is not
// reserved.

// MaxLocalPart is the RFC 5321 local part length limit.
const MaxLocalPart = 64

// Local part validation errors.
var (
	ErrLocalEmpty    = errors.New("alias: empty local part")
	ErrLocalTooLong  = errors.New("alias: local part longer than 64 characters")
	ErrLocalChars    = errors.New("alias: local part may only contain a-z, 0-9, dot, underscore and hyphen")
	ErrLocalDots     = errors.New("alias: local part may not start or end with a dot or contain two dots in a row")
	ErrLocalReserved = errors.New("alias: reserved local part")
	ErrFormat        = errors.New("alias: unknown alias format")
)

// NormalizeLocalPart lowercases and trims a user supplied local part.
func NormalizeLocalPart(local string) string {
	return strings.ToLower(strings.TrimSpace(local))
}

// ValidateLocalPart checks a normalized local part against the rules above.
func ValidateLocalPart(local string) error {
	if local == "" {
		return ErrLocalEmpty
	}
	if len(local) > MaxLocalPart {
		return ErrLocalTooLong
	}
	for i := 0; i < len(local); i++ {
		c := local[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return ErrLocalChars
		}
	}
	if local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") {
		return ErrLocalDots
	}
	if IsReserved(local) {
		return ErrLocalReserved
	}
	return nil
}

// ValidFormat reports whether f is one of the five alias formats.
func ValidFormat(f string) bool {
	switch f {
	case model.AliasFormatWords, model.AliasFormatSite, model.AliasFormatChars, model.AliasFormatUUID, model.AliasFormatCustom:
		return true
	}
	return false
}

// Generator produces alias local parts. Package gen (identity step) is the
// production implementation; NewService installs it when Deps.Gen is nil,
// so there is exactly one generator for every format.
type Generator interface {
	// LocalPart returns a candidate local part for format with the site hint
	// (used by the "site" format). The caller checks collisions and retries.
	LocalPart(format, site string) (string, error)
}

// defaultGenerator is the Generator used when Deps.Gen is nil: gen.Local.
type defaultGenerator struct{}

// LocalPart implements Generator.
func (defaultGenerator) LocalPart(format, site string) (string, error) {
	if format == model.AliasFormatCustom {
		return "", fmt.Errorf("%w: custom format needs a local part", ErrFormat)
	}
	return gen.Local(format, site)
}

// NormalizeAddress lowercases an address and converts the domain to IDNA
// ASCII. It returns ok=false when the address has no "@", an empty side, or
// an invalid domain.
func NormalizeAddress(address string) (string, bool) {
	local, domain, ok := SplitAddress(address)
	if !ok {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil || ascii == "" {
		return "", false
	}
	if strings.ContainsAny(local, " \t\r\n<>\"") {
		return "", false
	}
	return local + "@" + ascii, true
}

// NormalizeEnvelopeAddress normalizes an SMTP envelope address the way both
// ingresses (port 25 and the Cloudflare worker) hand it to the pipeline:
// surrounding whitespace and angle brackets are removed, then the address is
// lowercased and its domain IDNA encoded as NormalizeAddress does. It is
// stricter than NormalizeAddress, which sees addresses a header parser has
// already unquoted: here the local part may not contain a comma or a
// semicolon and the domain may not contain a slash, so a wire address can be
// passed back into SMTP commands and log lines unchanged.
func NormalizeEnvelopeAddress(address string) (string, bool) {
	address = strings.TrimSpace(address)
	address = strings.TrimSuffix(strings.TrimPrefix(address, "<"), ">")
	local, domain, ok := SplitAddress(address)
	if !ok {
		return "", false
	}
	if strings.ContainsAny(local, " \t\r\n\"<>,;") || strings.ContainsAny(domain, " \t\r\n\"<>,;/") {
		return "", false
	}
	return NormalizeAddress(local + "@" + domain)
}
