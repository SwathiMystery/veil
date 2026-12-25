package mail

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net/mail"
	"strings"
	"unicode/utf8"

	"github.com/emersion/go-message/textproto"

	"github.com/SwathiMystery/veil/internal/alias"
)

// Header handling shared by forward, reply and compose: the raw header
// splitter with the 200 line cap, the strip lists of sections 7.7 and 7.8,
// display name sanitization and the CR/LF guard of A9.

// Errors from ParseHeaders.
var (
	ErrTooManyHeaders = errors.New("mail: more than 200 header lines")
	ErrMalformed      = errors.New("mail: malformed message header")
)

// MaxDisplayName is the rune cap on a sanitized display name.
const MaxDisplayName = 64

// ParseHeaders splits raw into its parsed header block and the body bytes
// that follow the blank line, untouched. It fails with ErrTooManyHeaders
// when the header block has more than MaxHeaderLines physical lines and
// with ErrMalformed when go-message rejects the block.
func ParseHeaders(raw []byte) (textproto.Header, []byte, error) {
	end, bodyStart := headerEnd(raw)
	// Full slice expression: the append below must never write into the
	// body bytes that follow the header block.
	block := raw[:end:end]
	if countLines(block) > MaxHeaderLines {
		return textproto.Header{}, nil, ErrTooManyHeaders
	}
	h, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(append(block, '\r', '\n'))))
	if err != nil {
		return textproto.Header{}, nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	var body []byte
	if bodyStart < len(raw) {
		body = raw[bodyStart:]
	}
	return h, body, nil
}

// headerEnd finds the first blank line. It returns the end of the header
// block (exclusive, without the blank line) and the start of the body.
func headerEnd(raw []byte) (end, bodyStart int) {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		j := bytes.Index(raw, []byte("\n\n"))
		if j >= 0 && j < i {
			return j + 1, j + 2
		}
		return i + 2, i + 4
	}
	if j := bytes.Index(raw, []byte("\n\n")); j >= 0 {
		return j + 1, j + 2
	}
	// No body at all: the whole thing is header.
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return len(raw), len(raw)
	}
	return len(raw), len(raw)
}

func countLines(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	n := bytes.Count(b, []byte{'\n'})
	if b[len(b)-1] != '\n' {
		n++
	}
	return n
}

// Serialize writes a header block and the body back into one message.
func Serialize(h textproto.Header, body []byte) ([]byte, error) {
	var out bytes.Buffer
	out.Grow(len(body) + 2048)
	if err := textproto.WriteHeader(&out, h); err != nil {
		return nil, fmt.Errorf("mail: write header: %w", err)
	}
	out.Write(body)
	return out.Bytes(), nil
}

// StripCRLF removes CR, LF and NUL from a user supplied header value so no
// value can inject a header (A9).
func StripCRLF(s string) string {
	if !strings.ContainsAny(s, "\r\n\x00") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// SanitizeDisplayName prepares an original display name for the forwarded
// From: CR, LF, double quote, angle brackets removed; every parenthetical
// that contains " at " or "@" removed so a sender cannot forge the
// "(x at y)" suffix veil adds; whitespace collapsed; cut to 64 runes.
func SanitizeDisplayName(name string) string {
	name = StripCRLF(name)
	name = strings.Map(func(r rune) rune {
		switch r {
		case '"', '<', '>':
			return -1
		}
		return r
	}, name)
	name = removeAddressParentheticals(name)
	name = strings.Join(strings.Fields(name), " ")
	if utf8.RuneCountInString(name) > MaxDisplayName {
		runes := []rune(name)
		name = strings.TrimSpace(string(runes[:MaxDisplayName]))
	}
	return name
}

// removeAddressParentheticals drops "(...)" and "[...]" groups whose content
// mentions an address ("@" or the word "at").
func removeAddressParentheticals(s string) string {
	for _, pair := range [][2]byte{{'(', ')'}, {'[', ']'}} {
		for {
			open := strings.IndexByte(s, pair[0])
			if open < 0 {
				break
			}
			rel := strings.IndexByte(s[open+1:], pair[1])
			var content string
			var next int
			if rel < 0 {
				content = s[open+1:]
				next = len(s)
			} else {
				content = s[open+1 : open+1+rel]
				next = open + 1 + rel + 1
			}
			if looksLikeAddress(content) {
				s = s[:open] + " " + s[next:]
				continue
			}
			// Keep this group; look past it. Replace the opener temporarily is
			// not needed: recurse on the remainder.
			rest := removeAddressParentheticals(s[next:])
			s = s[:next] + rest
			break
		}
	}
	return s
}

func looksLikeAddress(content string) bool {
	if strings.Contains(content, "@") {
		return true
	}
	low := " " + strings.ToLower(strings.Join(strings.Fields(content), " ")) + " "
	return strings.Contains(low, " at ") || strings.Contains(low, "(at)") || strings.Contains(low, "[at]")
}

// Header strip lists.
var (
	// ForwardStrip are removed from a forwarded message (7.7).
	ForwardStrip = []string{
		"Dkim-Signature", "Arc-Seal", "Arc-Message-Signature", "Arc-Authentication-Results",
		"Return-Path", "Sender", "Disposition-Notification-To", "Received-Spf", "Bcc",
	}
	// ForwardStripPrefixes are removed by prefix match (7.7).
	ForwardStripPrefixes = []string{"X-Original-"}
	// ReplyStrip are removed when a reply is rebuilt (7.8). Received and
	// Authentication-Results go too.
	ReplyStrip = []string{
		"Received", "Dkim-Signature", "Authentication-Results", "Return-Path", "Sender", "Reply-To",
		"X-Mailer", "User-Agent", "X-Originating-Ip", "Disposition-Notification-To", "Bcc",
	}
	// ReplyStripPrefixes are removed by prefix match (7.8).
	ReplyStripPrefixes = []string{"Arc-", "X-Google-", "X-Ms-", "X-Veil-"}
)

// RemoveHeaders deletes every field whose canonical key is in exact or
// starts with one of prefixes (both compared canonically). It returns the
// number of fields removed.
func RemoveHeaders(h *textproto.Header, exact []string, prefixes []string) int {
	n := 0
	fields := h.Fields()
	for fields.Next() {
		k := fields.Key()
		if matchHeader(k, exact, prefixes) {
			fields.Del()
			n++
		}
	}
	return n
}

func matchHeader(key string, exact, prefixes []string) bool {
	for _, e := range exact {
		if strings.EqualFold(key, e) {
			return true
		}
	}
	lk := strings.ToLower(key)
	for _, p := range prefixes {
		if strings.HasPrefix(lk, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

// SingleFrom returns the one mailbox of the one From header, or ok=false
// when the message has zero or several From headers or mailboxes (rule 2 of
// section 7.8 and the contact fallback of 7.6).
func SingleFrom(h textproto.Header) (*mail.Address, bool) {
	vals := h.Values("From")
	if len(vals) != 1 {
		return nil, false
	}
	list, err := parseAddressList(vals[0])
	if err != nil || len(list) != 1 {
		return nil, false
	}
	return list[0], true
}

// parseAddressList parses with go-message's charset aware decoder so
// RFC 2047 encoded names come back as UTF-8.
func parseAddressList(v string) ([]*mail.Address, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, errors.New("mail: empty address list")
	}
	return gomailParseAddressList(v)
}

// NormalizeAddress lowercases an address and converts the domain to IDNA
// ASCII; "" when invalid.
func NormalizeAddress(address string) string {
	a, ok := alias.NormalizeAddress(address)
	if !ok {
		return ""
	}
	return a
}

// DomainOf returns the lowercase domain part of an address, "" when none.
func DomainOf(address string) string {
	i := strings.LastIndexByte(address, '@')
	if i < 0 {
		return ""
	}
	return strings.ToLower(address[i+1:])
}

// LocalOf returns the local part of an address.
func LocalOf(address string) string {
	i := strings.LastIndexByte(address, '@')
	if i < 0 {
		return address
	}
	return address[:i]
}

// HashedAddress renders an address for logs and audit details as the first
// 6 hex characters of sha256(address) plus the domain, never the local
// part: "3f9a1c@example.com".
func HashedAddress(address string) string {
	address = strings.ToLower(strings.TrimSpace(address))
	sum := sha256.Sum256([]byte(address))
	return hex.EncodeToString(sum[:3]) + "@" + DomainOf(address)
}

// parseMediaType wraps mime.ParseMediaType.
func parseMediaType(v string) (string, map[string]string, error) {
	return mime.ParseMediaType(v)
}
