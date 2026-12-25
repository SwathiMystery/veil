package smtp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	gosmtp "github.com/emersion/go-smtp"

	"github.com/SwathiMystery/veil/internal/alias"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/mail"
	"github.com/SwathiMystery/veil/internal/model"
)

// backend hands every connection a plain Session. It deliberately does not
// implement gosmtp.AuthSession, so AUTH is never advertised or accepted.
type backend struct{ s *Server }

func (b backend) NewSession(c *gosmtp.Conn) (gosmtp.Session, error) {
	return &session{
		s:        b.s,
		remoteIP: remoteIP(c.Conn().RemoteAddr()),
		helo:     c.Hostname(),
	}, nil
}

// session is one SMTP connection. State is reset after every transaction.
type session struct {
	s        *Server
	remoteIP string
	helo     string

	from     string
	fromSet  bool
	rcpts    []rcpt // normalized accepted recipients, deduplicated
	rcptSeen map[string]bool
}

// rcpt is one accepted recipient with the resolver's classification, handed
// to the pipeline at DATA so the recipient is not resolved (and its inbound
// limit not charged) a second time.
type rcpt struct {
	addr   string
	target mail.Target
}

var _ gosmtp.Session = (*session)(nil)

func (se *session) Reset() {
	se.from = ""
	se.fromSet = false
	se.rcpts = nil
	se.rcptSeen = nil
}

func (se *session) Logout() error { return nil }

// Mail records the return path. An empty from ("<>") is a bounce and is
// accepted. The SIZE parameter is checked by go-smtp against MaxMessageBytes.
func (se *session) Mail(from string, _ *gosmtp.MailOptions) error {
	if from != "" {
		norm, err := normalizeAddress(from)
		if err != nil {
			return &gosmtp.SMTPError{Code: 501, EnhancedCode: gosmtp.EnhancedCode{5, 1, 7}, Message: "Bad sender address syntax"}
		}
		from = norm
	}
	se.from = from
	se.fromSet = true
	return nil
}

// Rcpt asks the resolver about one recipient and maps its decision to the
// SMTP reply of section 7.4. The address is lowercased and its domain IDNA
// encoded before the lookup; everything else (reserved prefixes, plus
// stripping, catch all) is the resolver's job and it sees the full local
// part.
func (se *session) Rcpt(to string, _ *gosmtp.RcptOptions) error {
	addr, err := normalizeAddress(to)
	if err != nil {
		return &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 1, 3}, Message: "Bad recipient address syntax"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), se.s.opts.HandleTimeout)
	defer cancel()
	target, dec, text := se.s.resolver.ResolveRecipient(ctx, addr)
	if dec == mail.Accept && target.Domain != nil && target.Domain.Backend != model.BackendNativeSMTP {
		// A Cloudflare routed domain receives its mail through the worker
		// or the routing rules; accepting it here would bypass that path.
		se.s.log.Info("rcpt rejected", "remote_ip", se.remoteIP, "to", addr, "reason", "domain is not native_smtp")
		return smtpError(550, gosmtp.EnhancedCode{5, 7, 1}, "5.7.1 Relay not permitted", "Relay not permitted")
	}
	switch dec {
	case mail.Accept:
		if se.rcptSeen == nil {
			se.rcptSeen = make(map[string]bool)
		}
		if !se.rcptSeen[addr] {
			se.rcptSeen[addr] = true
			se.rcpts = append(se.rcpts, rcpt{addr: addr, target: target})
		}
		return nil
	case mail.TempFail451:
		se.s.log.Info("rcpt deferred", "remote_ip", se.remoteIP, "to", addr, "reason", text)
		return smtpError(450, gosmtp.EnhancedCode{4, 7, 1}, text, "Rate limit, try later")
	default:
		se.s.log.Info("rcpt rejected", "remote_ip", se.remoteIP, "to", addr, "reason", text)
		return smtpError(550, gosmtp.EnhancedCode{5, 1, 1}, text, "No such address")
	}
}

// Data reads the message up to the cap, enforces the header line limit and
// runs the pipeline once per accepted recipient. 250 is returned only when
// every Handle call returned Accept; a temporary failure wins over a
// permanent one so the sender retries instead of bouncing.
func (se *session) Data(r io.Reader) error {
	if !se.fromSet || len(se.rcpts) == 0 {
		return &gosmtp.SMTPError{Code: 503, EnhancedCode: gosmtp.EnhancedCode{5, 5, 1}, Message: "Missing RCPT TO command"}
	}
	raw, err := readCapped(r, se.s.opts.MaxMessageBytes)
	if err != nil {
		if errors.Is(err, gosmtp.ErrDataTooLarge) {
			se.s.log.Info("message over size cap", "remote_ip", se.remoteIP, "cap", se.s.opts.MaxMessageBytes)
			return gosmtp.ErrDataTooLarge
		}
		if errors.Is(err, gosmtp.ErrTooLongLine) {
			return &gosmtp.SMTPError{Code: 500, EnhancedCode: gosmtp.EnhancedCode{5, 6, 0}, Message: "Line too long"}
		}
		se.s.log.Warn("reading data failed", "remote_ip", se.remoteIP, "err", err)
		return &gosmtp.SMTPError{Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 3, 0}, Message: "Try again later"}
	}
	if n := headerLines(raw); n > se.s.opts.MaxHeaderLines {
		se.s.log.Info("too many header lines", "remote_ip", se.remoteIP, "lines", n)
		return &gosmtp.SMTPError{Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 6, 0}, Message: "Too many header lines"}
	}

	queueID := ids.New()
	now := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), se.s.opts.HandleTimeout)
	defer cancel()

	var tempText, rejectText string
	tempFail, rejected := false, false
	for i := range se.rcpts {
		to := se.rcpts[i].addr
		in := mail.Inbound{
			Source:       "smtp",
			RemoteIP:     se.remoteIP,
			EnvelopeFrom: se.from,
			EnvelopeTo:   to,
			Raw:          raw,
			ReceivedAt:   now,
			Target:       &se.rcpts[i].target,
		}
		dec, text, herr := se.s.handler.Handle(ctx, in)
		switch {
		case herr != nil || dec == mail.TempFail451:
			tempFail = true
			if tempText == "" {
				tempText = text
			}
			se.s.log.Error("pipeline failed", "queue_id", queueID, "to", to, "err", herr, "reason", text)
		case dec == mail.Reject550:
			rejected = true
			if rejectText == "" {
				rejectText = text
			}
			se.s.log.Info("message rejected at data", "queue_id", queueID, "to", to, "reason", text)
		default:
			se.s.log.Info("message accepted", "queue_id", queueID, "to", to, "bytes", len(raw))
		}
	}
	if tempFail {
		return smtpError(451, gosmtp.EnhancedCode{4, 3, 0}, tempText, "Try again later")
	}
	if rejected {
		return smtpError(550, gosmtp.EnhancedCode{5, 7, 1}, rejectText, "Message refused")
	}
	return &gosmtp.SMTPError{Code: 250, EnhancedCode: gosmtp.EnhancedCode{2, 0, 0}, Message: "Queued as " + queueID}
}

// readCapped reads at most max bytes. The go-smtp data reader already fails
// with ErrDataTooLarge past Server.MaxMessageBytes; this is the independent
// check for Serve callers who tune the option.
func readCapped(r io.Reader, max int64) ([]byte, error) {
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, max+1))
	if err != nil {
		if errors.Is(err, gosmtp.ErrDataTooLarge) || errors.Is(err, gosmtp.ErrTooLongLine) {
			return nil, err
		}
		return nil, fmt.Errorf("read data: %w", err)
	}
	if n > max {
		return nil, gosmtp.ErrDataTooLarge
	}
	return buf.Bytes(), nil
}

// headerLines counts physical lines before the first empty line (the header
// and body separator). A message with no separator counts every line.
func headerLines(raw []byte) int {
	n := 0
	for len(raw) > 0 {
		i := bytes.IndexByte(raw, '\n')
		var line []byte
		if i < 0 {
			line, raw = raw, nil
		} else {
			line, raw = raw[:i], raw[i+1:]
		}
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			break
		}
		n++
	}
	return n
}

// normalizeAddress lowercases, trims and IDNA encodes the domain of an
// envelope address (section 7.4 step 1), with the shared envelope rules of
// alias.NormalizeEnvelopeAddress so both ingresses agree.
func normalizeAddress(address string) (string, error) {
	norm, ok := alias.NormalizeEnvelopeAddress(address)
	if !ok {
		return "", errors.New("malformed address")
	}
	return norm, nil
}

// smtpError builds the reply. When the pipeline text begins with an enhanced
// status code ("5.7.1 Relay not permitted") that code is used; otherwise the
// default code is used and the text, or fallback when empty, is the message.
func smtpError(code int, def gosmtp.EnhancedCode, text, fallback string) *gosmtp.SMTPError {
	e := &gosmtp.SMTPError{Code: code, EnhancedCode: def, Message: fallback}
	text = strings.TrimSpace(text)
	if text == "" {
		return e
	}
	if ec, rest, ok := splitEnhanced(text); ok && ec[0] == code/100 {
		e.EnhancedCode = ec
		if rest != "" {
			e.Message = rest
		}
		return e
	}
	e.Message = text
	return e
}

// splitEnhanced parses a leading "d.d.d" enhanced status code.
func splitEnhanced(text string) (gosmtp.EnhancedCode, string, bool) {
	head, rest, _ := strings.Cut(text, " ")
	parts := strings.Split(head, ".")
	if len(parts) != 3 {
		return gosmtp.EnhancedCode{}, "", false
	}
	var ec gosmtp.EnhancedCode
	for i, p := range parts {
		if p == "" || len(p) > 3 {
			return gosmtp.EnhancedCode{}, "", false
		}
		v := 0
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return gosmtp.EnhancedCode{}, "", false
			}
			v = v*10 + int(ch-'0')
		}
		ec[i] = v
	}
	if ec[0] < 2 || ec[0] > 5 {
		return gosmtp.EnhancedCode{}, "", false
	}
	return ec, strings.TrimSpace(rest), true
}
