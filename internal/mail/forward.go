package mail

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/emersion/go-message/textproto"

	mailauth "github.com/SwathiMystery/veil/internal/mail/auth"
)

// Forwarded message construction (section 7.7). Headers are rewritten on
// the parsed header block; the body is copied byte for byte unless the
// banner is on.

// Display name modes (setting display_name_mode).
const (
	DisplayNameSenderAt = "sender_at"
	DisplayNamePlain    = "plain"
)

// ForwardInput describes one forward.
type ForwardInput struct {
	Raw []byte
	// AliasAddress is the alias the message hit (kept in To, named in
	// X-Veil-Alias and the Received line).
	AliasAddress string
	// ReverseAlias is the contact's reverse alias, the new From address.
	ReverseAlias string
	// SenderAddress and SenderName describe the original sender; SenderName
	// may be empty.
	SenderAddress string
	SenderName    string
	// DisplayNameMode is sender_at (default) or plain.
	DisplayNameMode string
	// ReplyToResolver maps an original Reply-To address to a reverse alias,
	// creating the contact when needed. nil removes Reply-To.
	ReplyToResolver func(address, name string) (reverseAlias string, err error)
	// AuthResults is the Authentication-Results value to add; "" adds none.
	AuthResults string
	// AuthservIDs are the identifiers whose pre-existing
	// Authentication-Results headers are stripped.
	AuthservIDs []string
	PublicHost  string
	InstanceID  string
	Source      string
	Banner      bool
	Now         time.Time
}

// BuildForward rewrites the headers of in.Raw and returns the message to
// hand to the outbox. Envelope MAIL FROM is the caller's VERP address.
func BuildForward(in ForwardInput) ([]byte, error) {
	if in.ReverseAlias == "" || in.AliasAddress == "" {
		return nil, errors.New("mail: forward needs alias and reverse alias")
	}
	h, body, err := ParseHeaders(in.Raw)
	if err != nil {
		return nil, err
	}
	mailauth.StripOurs(&h, in.AuthservIDs...)
	RemoveHeaders(&h, ForwardStrip, ForwardStripPrefixes)

	// From: sanitized display name plus the mode suffix, always the reverse
	// alias as the address.
	h.Set("From", ForwardFrom(in.SenderName, in.SenderAddress, in.ReverseAlias, in.DisplayNameMode))

	// Reply-To: rewrite to a reverse alias when it names another address,
	// otherwise drop.
	rewriteReplyTo(&h, in.SenderAddress, in.ReplyToResolver)

	// Added headers. Add prepends, so add in reverse display order.
	h.Set(HeaderLoop, in.InstanceID)
	h.Set(HeaderContact, in.ReverseAlias)
	h.Set(HeaderAlias, in.AliasAddress)
	if in.AuthResults != "" {
		h.Add("Authentication-Results", in.AuthResults)
	}
	h.Add("Received", receivedLine(in.Source, in.PublicHost, in.AliasAddress, in.Now))

	if in.Banner {
		body = InsertBanner(h, body, in.AliasAddress)
	}
	return Serialize(h, body)
}

// ForwardFrom formats the forwarded From header value.
func ForwardFrom(senderName, senderAddress, reverseAlias, mode string) string {
	name := SanitizeDisplayName(senderName)
	if mode != DisplayNamePlain {
		senderAddress = strings.ToLower(StripCRLF(senderAddress))
		local, domain := LocalOf(senderAddress), DomainOf(senderAddress)
		suffix := ""
		if domain != "" {
			suffix = "(" + SanitizeDisplayName(local) + " at " + SanitizeDisplayName(domain) + ")"
		} else if senderAddress != "" {
			suffix = "(" + SanitizeDisplayName(senderAddress) + ")"
		}
		if name == "" {
			if domain != "" {
				name = SanitizeDisplayName(local) + " at " + SanitizeDisplayName(domain)
			} else {
				name = SanitizeDisplayName(senderAddress)
			}
		} else if suffix != "" {
			name = name + " " + suffix
		}
	}
	addr := mail.Address{Name: name, Address: reverseAlias}
	return addr.String()
}

func rewriteReplyTo(h *textproto.Header, senderAddress string, resolve func(address, name string) (string, error)) {
	vals := h.Values("Reply-To")
	h.Del("Reply-To")
	if resolve == nil || len(vals) == 0 {
		return
	}
	sender := strings.ToLower(senderAddress)
	for _, v := range vals {
		list, err := parseAddressList(v)
		if err != nil {
			continue
		}
		for _, a := range list {
			norm := NormalizeAddress(a.Address)
			if norm == "" || norm == sender {
				continue
			}
			ra, err := resolve(norm, a.Name)
			if err != nil || ra == "" {
				continue
			}
			h.Set("Reply-To", (&mail.Address{Address: ra}).String())
			return
		}
	}
}

// receivedLine renders "from <source> by <host> (veil) for <alias>; <date>".
func receivedLine(source, host, alias string, now time.Time) string {
	if source == "" {
		source = "unknown"
	}
	if host == "" {
		host = "veil"
	}
	if now.IsZero() {
		now = time.Now()
	}
	return fmt.Sprintf("from %s by %s (veil) for <%s>; %s", StripCRLF(source), StripCRLF(host), StripCRLF(alias), now.UTC().Format(time.RFC1123Z))
}
