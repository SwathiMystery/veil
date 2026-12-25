package mail

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"strings"
	"time"

	gomail "github.com/emersion/go-message/mail"

	"github.com/SwathiMystery/veil/internal/ids"
)

// Compose is the single outbound builder used by reply relay, in-app reply,
// in-app compose and SMTP submission (section 7.8): fresh Message-ID and
// Date, scrubbed headers, every value CR/LF stripped, text and HTML
// alternatives, base64 attachments.
type Compose struct {
	FromName string
	From     string
	To       []string
	Cc       []string
	Subject  string
	Text     string
	HTML     string
	// InReplyTo and References are message ids without angle brackets.
	InReplyTo   string
	References  []string
	Attachments []Attachment
	// MessageIDDomain is the right hand side of the generated Message-ID.
	MessageIDDomain string
	Now             time.Time
}

// Compose errors.
var (
	ErrNoRecipients      = errors.New("mail: no recipients")
	ErrTooManyRecipients = errors.New("mail: more than 10 recipients")
	ErrBadAddress        = errors.New("mail: invalid address")
	ErrTooLarge          = errors.New("mail: message exceeds the 25 MiB limit")
)

// Build renders the message and returns its bytes and the Message-ID (with
// angle brackets) it carries.
func (c Compose) Build() ([]byte, string, error) {
	from := NormalizeAddress(c.From)
	if from == "" {
		return nil, "", fmt.Errorf("%w: from %q", ErrBadAddress, c.From)
	}
	to, err := normalizeList(c.To)
	if err != nil {
		return nil, "", err
	}
	cc, err := normalizeList(c.Cc)
	if err != nil {
		return nil, "", err
	}
	if len(to)+len(cc) == 0 {
		return nil, "", ErrNoRecipients
	}
	if len(to)+len(cc) > MaxRecipients {
		return nil, "", ErrTooManyRecipients
	}
	now := c.Now
	if now.IsZero() {
		now = time.Now()
	}
	domain := c.MessageIDDomain
	if domain == "" {
		domain = DomainOf(from)
	}
	msgID := "<" + ids.New() + "@" + StripCRLF(domain) + ">"

	var h gomail.Header
	h.SetAddressList("From", []*mail.Address{{Name: StripCRLF(c.FromName), Address: from}})
	h.SetAddressList("To", addrList(to))
	if len(cc) > 0 {
		h.SetAddressList("Cc", addrList(cc))
	}
	h.SetSubject(StripCRLF(c.Subject))
	h.SetDate(now)
	h.Set("Message-ID", msgID)
	if irt := cleanMsgID(c.InReplyTo); irt != "" {
		h.SetMsgIDList("In-Reply-To", []string{irt})
	}
	var refs []string
	for _, r := range c.References {
		if r = cleanMsgID(r); r != "" {
			refs = append(refs, r)
		}
	}
	if len(refs) > 0 {
		h.SetMsgIDList("References", refs)
	}
	h.Set("MIME-Version", "1.0")

	text := c.Text
	var buf bytes.Buffer
	switch {
	case len(c.Attachments) > 0:
		mw, err := gomail.CreateWriter(&buf, h)
		if err != nil {
			return nil, "", fmt.Errorf("mail: compose: %w", err)
		}
		if err := writeInline(mw, text, c.HTML); err != nil {
			return nil, "", err
		}
		for _, a := range c.Attachments {
			var ah gomail.AttachmentHeader
			ah.SetContentType(a.ContentType, nil)
			ah.SetFilename(a.Name)
			w, err := mw.CreateAttachment(ah)
			if err != nil {
				return nil, "", fmt.Errorf("mail: attachment: %w", err)
			}
			if _, err := w.Write(a.Data); err != nil {
				return nil, "", err
			}
			if err := w.Close(); err != nil {
				return nil, "", err
			}
		}
		if err := mw.Close(); err != nil {
			return nil, "", err
		}
	case c.HTML != "":
		iw, err := gomail.CreateInlineWriter(&buf, h)
		if err != nil {
			return nil, "", fmt.Errorf("mail: compose: %w", err)
		}
		if err := writeInlineParts(iw, text, c.HTML); err != nil {
			return nil, "", err
		}
		if err := iw.Close(); err != nil {
			return nil, "", err
		}
	default:
		h.SetContentType("text/plain", map[string]string{"charset": "utf-8"})
		w, err := gomail.CreateSingleInlineWriter(&buf, h)
		if err != nil {
			return nil, "", fmt.Errorf("mail: compose: %w", err)
		}
		if _, err := io.WriteString(w, text); err != nil {
			return nil, "", err
		}
		if err := w.Close(); err != nil {
			return nil, "", err
		}
	}
	if buf.Len() > MaxMessageBytes {
		return nil, "", ErrTooLarge
	}
	return buf.Bytes(), msgID, nil
}

func writeInline(mw *gomail.Writer, text, html string) error {
	if html == "" {
		var ih gomail.InlineHeader
		ih.SetContentType("text/plain", map[string]string{"charset": "utf-8"})
		w, err := mw.CreateSingleInline(ih)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(w, text); err != nil {
			return err
		}
		return w.Close()
	}
	iw, err := mw.CreateInline()
	if err != nil {
		return err
	}
	if err := writeInlineParts(iw, text, html); err != nil {
		return err
	}
	return iw.Close()
}

func writeInlineParts(iw *gomail.InlineWriter, text, html string) error {
	var th gomail.InlineHeader
	th.SetContentType("text/plain", map[string]string{"charset": "utf-8"})
	w, err := iw.CreatePart(th)
	if err != nil {
		return err
	}
	if text == "" {
		text = HTMLToText(html)
	}
	if _, err := io.WriteString(w, text); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	var hh gomail.InlineHeader
	hh.SetContentType("text/html", map[string]string{"charset": "utf-8"})
	w, err = iw.CreatePart(hh)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, html); err != nil {
		return err
	}
	return w.Close()
}

// cleanMsgID returns a bare message id (no angle brackets) from a header
// value, cutting anything after the closing bracket or whitespace so a
// value can never smuggle a second header.
func cleanMsgID(s string) string {
	s = strings.TrimSpace(StripCRLF(s))
	s = strings.TrimPrefix(s, "<")
	if i := strings.IndexAny(s, "> \t"); i >= 0 {
		s = s[:i]
	}
	return s
}

func normalizeList(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, a := range in {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		// Accept "Name <addr>" too.
		if p, err := mail.ParseAddress(a); err == nil {
			a = p.Address
		}
		n := NormalizeAddress(a)
		if n == "" {
			return nil, fmt.Errorf("%w: %q", ErrBadAddress, a)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

func addrList(addrs []string) []*mail.Address {
	out := make([]*mail.Address, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, &mail.Address{Address: a})
	}
	return out
}
