package mail

import (
	"bufio"
	"bytes"
	"html"
	"mime/quotedprintable"
	"regexp"
	"strings"

	"github.com/emersion/go-message/textproto"
)

// Banner of section 7.7: one text/plain line prepended to the first text
// part of a forward, and the same line in a div for HTML parts; both are
// stripped when a reply is rebuilt. Insertion works on the raw body so no
// MIME part is re-encoded: parts carrying base64 are left alone, 7bit, 8bit
// and binary parts get the line verbatim, quoted-printable parts get it QP
// encoded.

// Banner wording.
const (
	bannerPrefix = "-- veil: forwarded for "
	bannerSuffix = ". Reply to this mail to answer from the alias. --"
	bannerAttr   = "data-veil-banner"
)

// BannerText returns the plain text banner line for an alias address.
func BannerText(aliasAddress string) string {
	return bannerPrefix + aliasAddress + bannerSuffix
}

// BannerHTML returns the banner wrapped in <div data-veil-banner>.
func BannerHTML(aliasAddress string) string {
	return "<div " + bannerAttr + ">" + html.EscapeString(BannerText(aliasAddress)) + "</div>"
}

var (
	reBannerHTML = regexp.MustCompile(`(?is)\s*<div\s+` + bannerAttr + `[^>]*>.*?</div>\s*`)
	reBannerText = regexp.MustCompile(`(?m)^[> ]*` + regexp.QuoteMeta(bannerPrefix) + `[^\r\n]*` + regexp.QuoteMeta(bannerSuffix) + `[ \t]*\r?\n?`)
)

// StripBannerText removes every banner line from plain text, including
// quoted copies ("> -- veil: ...").
func StripBannerText(s string) string {
	return reBannerText.ReplaceAllString(s, "")
}

// StripBannerHTML removes every banner div from HTML.
func StripBannerHTML(s string) string {
	return reBannerHTML.ReplaceAllString(s, "")
}

// InsertBanner adds the banner to the first text/plain and the first
// text/html part found in body, described by the top level header h. Parts
// that cannot be edited in place (base64, unknown encodings) are skipped.
// The returned body shares no memory with the input.
func InsertBanner(h textproto.Header, body []byte, aliasAddress string) []byte {
	st := &bannerState{text: BannerText(aliasAddress), html: BannerHTML(aliasAddress)}
	out := st.visit(h, body, 0)
	return out
}

type bannerState struct {
	text, html       string
	didText, didHTML bool
}

const maxBannerDepth = 8

func (st *bannerState) visit(h textproto.Header, body []byte, depth int) []byte {
	if depth > maxBannerDepth || (st.didText && st.didHTML) {
		return append([]byte(nil), body...)
	}
	ctype, params := contentTypeOf(h)
	if strings.HasPrefix(ctype, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return append([]byte(nil), body...)
		}
		return st.visitMultipart(body, boundary, depth)
	}
	cte := strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding")))
	switch ctype {
	case "text/plain":
		if st.didText {
			break
		}
		if ins, ok := encodeBanner(st.text+"\r\n\r\n", cte); ok {
			st.didText = true
			return append(ins, body...)
		}
	case "text/html":
		if st.didHTML {
			break
		}
		if ins, ok := encodeBanner(st.html, cte); ok {
			st.didHTML = true
			return insertAfterBodyTag(body, ins)
		}
	}
	return append([]byte(nil), body...)
}

// encodeBanner renders the banner for a transfer encoding; ok is false for
// encodings that cannot be edited in place.
func encodeBanner(s, cte string) ([]byte, bool) {
	switch cte {
	case "", "7bit", "8bit", "binary":
		return []byte(s), true
	case "quoted-printable":
		var buf bytes.Buffer
		w := quotedprintable.NewWriter(&buf)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		out := buf.Bytes()
		if !bytes.HasSuffix(out, []byte("\r\n")) {
			out = append(out, '\r', '\n')
		}
		return out, true
	}
	return nil, false
}

var reBodyTag = regexp.MustCompile(`(?i)<body[^>]*>`)

func insertAfterBodyTag(body, ins []byte) []byte {
	loc := reBodyTag.FindIndex(body)
	out := make([]byte, 0, len(body)+len(ins)+2)
	if loc == nil {
		out = append(out, ins...)
		out = append(out, '\r', '\n')
		return append(out, body...)
	}
	out = append(out, body[:loc[1]]...)
	out = append(out, '\r', '\n')
	out = append(out, ins...)
	return append(out, body[loc[1]:]...)
}

// visitMultipart rewrites the parts of a multipart body without touching
// preamble, delimiters or epilogue.
func (st *bannerState) visitMultipart(body []byte, boundary string, depth int) []byte {
	delim := []byte("--" + boundary)
	var out bytes.Buffer
	out.Grow(len(body) + 512)
	pos := 0
	inPart := false
	partStart := 0
	for pos <= len(body) {
		lineEnd := bytes.IndexByte(body[pos:], '\n')
		var line []byte
		next := len(body)
		if lineEnd >= 0 {
			line = body[pos : pos+lineEnd+1]
			next = pos + lineEnd + 1
		} else {
			line = body[pos:]
		}
		trimmed := bytes.TrimRight(line, "\r\n")
		isDelim := bytes.HasPrefix(trimmed, delim) && (len(trimmed) == len(delim) || bytes.Equal(trimmed[len(delim):], []byte("--")) || isWhitespace(trimmed[len(delim):]))
		if isDelim {
			if inPart {
				// The part body ends before the line ending that precedes this
				// delimiter line.
				part := body[partStart:pos]
				ending := []byte{}
				if bytes.HasSuffix(part, []byte("\r\n")) {
					ending = part[len(part)-2:]
					part = part[:len(part)-2]
				} else if bytes.HasSuffix(part, []byte("\n")) {
					ending = part[len(part)-1:]
					part = part[:len(part)-1]
				}
				out.Write(st.visitPart(part, depth))
				out.Write(ending)
			}
			out.Write(line)
			if bytes.Equal(trimmed[len(delim):], []byte("--")) {
				// Closing delimiter: epilogue copied verbatim.
				out.Write(body[next:])
				return out.Bytes()
			}
			inPart = true
			partStart = next
		} else if !inPart {
			out.Write(line)
		}
		if lineEnd < 0 {
			break
		}
		pos = next
	}
	if inPart {
		out.Write(st.visitPart(body[partStart:], depth))
	}
	return out.Bytes()
}

func isWhitespace(b []byte) bool {
	for _, c := range b {
		if c != ' ' && c != '\t' {
			return false
		}
	}
	return true
}

// visitPart splits one MIME part into its header and body and recurses.
func (st *bannerState) visitPart(part []byte, depth int) []byte {
	end, bodyStart := headerEnd(part)
	block := part[:end]
	h, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(append(append([]byte(nil), block...), '\r', '\n'))))
	if err != nil {
		return append([]byte(nil), part...)
	}
	var partBody []byte
	if bodyStart < len(part) {
		partBody = part[bodyStart:]
	}
	newBody := st.visit(h, partBody, depth+1)
	out := make([]byte, 0, len(part)+len(newBody))
	out = append(out, part[:bodyStart]...)
	return append(out, newBody...)
}

// contentTypeOf parses Content-Type leniently; a missing header means
// text/plain (RFC 2045).
func contentTypeOf(h textproto.Header) (string, map[string]string) {
	v := h.Get("Content-Type")
	if strings.TrimSpace(v) == "" {
		return "text/plain", map[string]string{}
	}
	t, params, err := parseMediaType(v)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(strings.SplitN(v, ";", 2)[0])), map[string]string{}
	}
	return strings.ToLower(t), params
}
