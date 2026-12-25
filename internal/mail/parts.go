package mail

import (
	"bytes"
	"encoding/base64"
	"errors"
	"html"
	"io"
	"mime"
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/emersion/go-message"
	gomail "github.com/emersion/go-message/mail"

	"github.com/SwathiMystery/veil/internal/model"
)

// SnippetLen is the number of characters stored in snippet_enc.
const SnippetLen = 200

// Parsed is a decoded view of one message: the first text and HTML inline
// parts as UTF-8 and, depending on the PartSelect, the other parts with
// their bytes. Attachments always lists every non text part with its
// decoded size.
type Parsed struct {
	Header      gomail.Header
	Text        string
	HTML        string
	HasHTML     bool
	Attachments []model.AttachmentInfo
	// Parts holds attachments and inline non text parts (cid images) in the
	// order found, numbered from 1 in N.
	Parts []model.MessagePart
	// PGP is true when a pgp-keys or pgp-signature part was present.
	PGP bool
}

var pgpTypes = map[string]bool{
	"application/pgp-keys":      true,
	"application/pgp-signature": true,
}

// PartSelect says which part bodies ParseMessageWith keeps. Every part is
// still walked, so Parsed.Attachments (names, types, decoded sizes, cids)
// is complete whatever the selection; the bodies that are not wanted are
// streamed to a byte counter and never copied into memory.
type PartSelect struct {
	// Text keeps the first text/plain and text/html bodies.
	Text bool
	// Parts keeps every attachment and inline non text body.
	Parts bool
	// N keeps the body of part N (1 based, as numbered in Attachments)
	// when Parts is false.
	N int
	// CID keeps the body of the part with this Content-ID (brackets
	// ignored) when Parts is false.
	CID string
}

// Selections for the common callers.
var (
	// SelectAll keeps every body (reply rebuild, tests).
	SelectAll = PartSelect{Text: true, Parts: true}
	// SelectText keeps the text and HTML bodies only (message detail,
	// snippets, OTP scanning).
	SelectText = PartSelect{Text: true}
	// SelectHeaders keeps no body: headers and part sizes only.
	SelectHeaders = PartSelect{}
)

// wants reports whether the body of part n with Content-ID cid is kept.
func (s PartSelect) wants(n int, cid string) bool {
	if s.Parts {
		return true
	}
	if s.N != 0 && s.N == n {
		return true
	}
	return s.CID != "" && cid != "" && strings.Trim(s.CID, "<>") == strings.Trim(cid, "<>")
}

// ParseMessage walks the MIME tree of raw and keeps every body. It
// tolerates unknown charsets and encodings (those parts become attachments)
// and never fails on a message with a readable header.
func ParseMessage(raw []byte) (*Parsed, error) {
	return ParseMessageWith(raw, SelectAll)
}

// ParseMessageText is ParseMessageWith(raw, SelectText): headers, the text
// and HTML bodies and the attachment metadata (ingest snippets, OTP
// scanning); attachment and inline non text bodies are measured but not
// kept, so a large attachment is never decoded into a second buffer.
// Parsed.Parts is empty and AttachmentInfo.Size is the decoded size.
func ParseMessageText(raw []byte) (*Parsed, error) {
	return ParseMessageWith(raw, SelectText)
}

// countWriter counts bytes without storing them.
type countWriter struct{ n int }

func (c *countWriter) Write(p []byte) (int, error) {
	c.n += len(p)
	return len(p), nil
}

// ParseMessageWith walks the MIME tree of raw keeping the bodies sel
// selects; the others are streamed to io.Discard through a counter so
// their sizes are known. It tolerates unknown charsets and encodings
// (those parts become attachments) and never fails on a message with a
// readable header.
func ParseMessageWith(raw []byte, sel PartSelect) (*Parsed, error) {
	mr, err := gomail.CreateReader(bytes.NewReader(raw))
	if err != nil && mr == nil {
		return nil, err
	}
	p := &Parsed{Header: mr.Header}
	n := 0
	// readPart decodes a part body when keep is set and only measures it
	// otherwise.
	readPart := func(body io.Reader, keep bool) ([]byte, int) {
		limited := io.LimitReader(body, MaxMessageBytes)
		if keep {
			data, _ := io.ReadAll(limited)
			return data, len(data)
		}
		var cw countWriter
		_, _ = io.Copy(&cw, limited)
		return nil, cw.n
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil && !message.IsUnknownCharset(err) && !message.IsUnknownEncoding(err) {
			if part == nil {
				break
			}
		}
		if part == nil {
			break
		}
		ctype, params := partContentType(part.Header)
		if pgpTypes[ctype] {
			p.PGP = true
		}
		switch h := part.Header.(type) {
		case *gomail.InlineHeader:
			isText := ctype == "text/plain" && p.Text == ""
			isHTML := ctype == "text/html" && !p.HasHTML
			if isText || isHTML {
				data, _ := readPart(part.Body, sel.Text)
				if isText {
					p.Text = string(data)
				} else {
					p.HTML = string(data)
					p.HasHTML = true
				}
				continue
			}
			n++
			cid := strings.Trim(h.Get("Content-Id"), "<>")
			name := params["name"]
			if name == "" {
				_, dparams, _ := h.ContentDisposition()
				name = dparams["filename"]
			}
			keep := sel.wants(n, cid)
			data, size := readPart(part.Body, keep)
			if keep {
				p.Parts = append(p.Parts, model.MessagePart{N: n, Name: name, ContentType: ctype, CID: cid, Data: data})
			}
			p.Attachments = append(p.Attachments, model.AttachmentInfo{N: n, Name: name, ContentType: ctype, Size: size, CID: cid})
		case *gomail.AttachmentHeader:
			n++
			name, _ := h.Filename()
			if name == "" {
				name = params["name"]
			}
			cid := strings.Trim(h.Get("Content-Id"), "<>")
			keep := sel.wants(n, cid)
			data, size := readPart(part.Body, keep)
			if keep {
				p.Parts = append(p.Parts, model.MessagePart{N: n, Name: name, ContentType: ctype, CID: cid, Data: data})
			}
			p.Attachments = append(p.Attachments, model.AttachmentInfo{N: n, Name: name, ContentType: ctype, Size: size, CID: cid})
		default:
			readPart(part.Body, false)
		}
	}
	return p, nil
}

// Snippet returns the first 200 characters of the plain text, or of the
// HTML stripped of tags when there is no plain text, on one line.
func Snippet(text, htmlBody string) string {
	s := text
	if strings.TrimSpace(s) == "" && htmlBody != "" {
		s = HTMLToText(htmlBody)
	}
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > SnippetLen {
		r := []rune(s)
		s = string(r[:SnippetLen])
	}
	return s
}

var (
	reScriptStyle = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>`)
	reTag         = regexp.MustCompile(`(?s)<[^>]*>`)
	reBlockTag    = regexp.MustCompile(`(?i)</?(p|div|br|tr|li|h[1-6]|blockquote|table)[^>]*>`)
)

// HTMLToText is the small tag stripper used for snippets and OTP scanning
// when a message has no plain text part.
func HTMLToText(s string) string {
	s = reScriptStyle.ReplaceAllString(s, " ")
	s = reBlockTag.ReplaceAllString(s, "\n")
	s = reTag.ReplaceAllString(s, " ")
	return html.UnescapeString(s)
}

// Attachment is a decoded attachment for the compose builder.
type Attachment struct {
	Name        string
	ContentType string
	Data        []byte
}

// ErrAttachmentTooLarge is returned when attachments exceed MaxMessageBytes.
var ErrAttachmentTooLarge = errors.New("mail: attachments exceed the 25 MiB limit")

// DecodeAttachments turns API attachments (base64) into Attachment values,
// enforcing the total size cap and a sane content type.
func DecodeAttachments(in []model.ComposeAttachment) ([]Attachment, error) {
	var out []Attachment
	total := 0
	for _, a := range in {
		data, err := decodeBase64(a.Base64)
		if err != nil {
			return nil, model.Invalid(map[string]string{"attachments": "attachment " + a.Name + " is not valid base64"})
		}
		total += len(data)
		if total > MaxMessageBytes {
			return nil, ErrAttachmentTooLarge
		}
		out = append(out, Attachment{Name: SafeFilename(a.Name), ContentType: SafeContentType(a.ContentType), Data: data})
	}
	return out, nil
}

// SafeFilename strips CR, LF, path separators and quotes from a file name.
func SafeFilename(name string) string {
	name = StripCRLF(name)
	name = strings.NewReplacer("/", "_", "\\", "_", "\"", "").Replace(name)
	name = strings.TrimSpace(name)
	if name == "" {
		name = "attachment"
	}
	return name
}

// SafeContentType returns a parseable media type or
// application/octet-stream.
func SafeContentType(ct string) string {
	ct = StripCRLF(ct)
	t, params, err := mime.ParseMediaType(ct)
	if err != nil || t == "" {
		return "application/octet-stream"
	}
	delete(params, "boundary")
	return mime.FormatMediaType(t, params)
}

// gomailParseAddressList is the charset aware address list parser.
func gomailParseAddressList(v string) ([]*mail.Address, error) {
	return gomail.ParseAddressList(v)
}

// partContentType reads the lowercase media type and its parameters from
// either part header kind.
func partContentType(ph gomail.PartHeader) (string, map[string]string) {
	var t string
	var params map[string]string
	switch h := ph.(type) {
	case *gomail.InlineHeader:
		t, params, _ = h.ContentType()
	case *gomail.AttachmentHeader:
		t, params, _ = h.ContentType()
	}
	if params == nil {
		params = map[string]string{}
	}
	if t == "" {
		t = "text/plain"
	}
	return strings.ToLower(t), params
}

func base64Decode(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func decodeBase64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if i := strings.Index(s, ";base64,"); i >= 0 {
		s = s[i+len(";base64,"):]
	}
	return base64Decode(s)
}
