package mail

import (
	"regexp"
	"strings"
	"time"

	"github.com/emersion/go-message/textproto"

	"github.com/SwathiMystery/veil/internal/alias"
	mailauth "github.com/SwathiMystery/veil/internal/mail/auth"
	"github.com/SwathiMystery/veil/internal/model"
)

// Reply authorization (the five rules of section 7.8) and the reply
// rebuild.

// ReplyAuthInput carries everything the five rules look at.
type ReplyAuthInput struct {
	Contact         *model.Contact
	Alias           *model.Alias
	IdentityDeleted bool
	// FromHeaders are the values of every From header of the message.
	FromHeaders  []string
	EnvelopeFrom string
	// Recipient is the normalized envelope recipient: the reverse alias
	// (any form) or the initiation address. The message must name it in To
	// or Cc and the DKIM signature must cover that header (rule 4), so a
	// signed message the destination once sent to someone else cannot be
	// replayed to a reverse alias.
	Recipient string
	// ReverseToken is the contact's token when Recipient is a reverse
	// alias, so ra+<token>@d and ra+<token>+<sender>@d both match.
	ReverseToken string
	// ToHeaders and CcHeaders are the values of every To and Cc header.
	ToHeaders []string
	CcHeaders []string
	// Destinations are every destination row; only verified ones count.
	Destinations []model.Destination
	Auth         mailauth.Result
	// CountersAllow is rule 5; nil means allowed.
	CountersAllow func() bool
}

// ReplyAuth is the verdict.
type ReplyAuth struct {
	OK bool
	// Rule is the first rule that failed (1 to 5), 0 when OK.
	Rule   int
	Reason string
	// From is the normalized single From mailbox when rule 2 held.
	From string
	// Destination is the verified destination matched by rule 3.
	Destination *model.Destination
	// EnvelopeMatched is true when MAIL FROM equals a verified destination,
	// which decides between 550 and silent discard on failure.
	EnvelopeMatched bool
}

// AuthorizeReply applies the five rules in order and stops at the first
// failure.
func AuthorizeReply(in ReplyAuthInput) ReplyAuth {
	out := ReplyAuth{}
	env := NormalizeAddress(in.EnvelopeFrom)
	var envDest *model.Destination
	for i := range in.Destinations {
		d := &in.Destinations[i]
		if d.VerifiedAt != 0 && d.Kind == model.DestinationEmail && env != "" && NormalizeAddress(d.Address) == env {
			envDest = d
			break
		}
	}
	out.EnvelopeMatched = envDest != nil

	// Rule 1.
	switch {
	case in.Contact == nil || in.Alias == nil:
		return fail(out, 1, "unknown reverse alias")
	case in.Alias.Status != model.AliasActive:
		return fail(out, 1, "alias is "+in.Alias.Status)
	case in.IdentityDeleted:
		return fail(out, 1, "identity deleted")
	case in.Contact.Status == model.ContactBlocked:
		return fail(out, 1, "contact blocked")
	}
	// Rule 2.
	if len(in.FromHeaders) != 1 {
		return fail(out, 2, "message must have exactly one From header")
	}
	list, err := parseAddressList(in.FromHeaders[0])
	if err != nil || len(list) != 1 {
		return fail(out, 2, "From must contain exactly one mailbox")
	}
	from := NormalizeAddress(list[0].Address)
	if from == "" {
		return fail(out, 2, "From mailbox is not a valid address")
	}
	out.From = from
	// Rule 3.
	if envDest == nil {
		return fail(out, 3, "sender is not a verified destination")
	}
	if from != env {
		return fail(out, 3, "From does not match the envelope sender")
	}
	out.Destination = envDest
	// Rule 4: an aligned DKIM pass that covers the header naming this
	// recipient, so the signed message was written to this reverse alias.
	header, ok := in.recipientHeader()
	if !ok {
		return fail(out, 4, "message is not addressed to "+in.Recipient)
	}
	if !in.Auth.PassAlignedCovering(DomainOf(from), false, header) {
		return fail(out, 4, "no aligned DKIM pass covering "+header+" for "+DomainOf(from))
	}
	// Rule 5.
	if in.CountersAllow != nil && !in.CountersAllow() {
		return fail(out, 5, "outbound limit reached")
	}
	out.OK = true
	return out
}

// recipientHeader finds the header (To or Cc) that names in.Recipient:
// the exact normalized address, or any reverse alias form carrying
// in.ReverseToken on the recipient's domain.
func (in ReplyAuthInput) recipientHeader() (string, bool) {
	want := NormalizeAddress(in.Recipient)
	if want == "" {
		return "", false
	}
	wantDomain := DomainOf(want)
	matches := func(values []string) bool {
		for _, v := range values {
			list, err := parseAddressList(v)
			if err != nil {
				continue
			}
			for _, a := range list {
				addr := NormalizeAddress(a.Address)
				if addr == "" {
					continue
				}
				if addr == want {
					return true
				}
				if in.ReverseToken != "" && DomainOf(addr) == wantDomain {
					if p := alias.ParseLocalPart(LocalOf(addr)); p.Kind == alias.LocalReverse && p.Token == in.ReverseToken {
						return true
					}
				}
			}
		}
		return false
	}
	if matches(in.ToHeaders) {
		return "To", true
	}
	if matches(in.CcHeaders) {
		return "Cc", true
	}
	return "", false
}

func fail(out ReplyAuth, rule int, reason string) ReplyAuth {
	out.OK = false
	out.Rule = rule
	out.Reason = reason
	return out
}

// ReplyBuildInput is what BuildReply needs besides the raw message.
type ReplyBuildInput struct {
	Raw []byte
	// FromName is the alias display name (from_name_senc) or the local part.
	FromName     string
	AliasAddress string
	// To is the contact address.
	To string
	// TokenContacts maps every reverse token of the alias to its contact
	// address, for Cc unmasking and body replacement.
	TokenContacts map[string]string
	// Destinations are the verified destination addresses to replace by the
	// alias address in the body.
	Destinations    []string
	MessageIDDomain string
	Attachments     []Attachment // extra attachments (in-app reply); nil for relay
	Now             time.Time
	// Text and HTML override the body (in-app reply). When both are empty
	// the body comes from Raw.
	Text, HTML string
}

var reReverseAlias = regexp.MustCompile(`(?i)\bra\+([a-z2-7]{20})(\+[a-z0-9._-]*)?@([a-z0-9.-]+\.[a-z]{2,})`)

// BuildReply rebuilds an inbound reply from a destination as a fresh
// message from the alias to the contact: scrubbed headers, Subject,
// In-Reply-To and References preserved, Cc reverse aliases unmasked, banner
// removed, reverse aliases and destination addresses replaced in the text
// and HTML parts, PGP parts dropped, other attachments kept.
func BuildReply(in ReplyBuildInput) ([]byte, string, error) {
	h, _, err := ParseHeaders(in.Raw)
	if err != nil {
		return nil, "", err
	}
	parsed, err := ParseMessage(in.Raw)
	if err != nil {
		return nil, "", err
	}
	RemoveHeaders(&h, ReplyStrip, ReplyStripPrefixes)

	subject, _ := parsed.Header.Subject()
	inReplyTo := ""
	if l, err := parsed.Header.MsgIDList("In-Reply-To"); err == nil && len(l) > 0 {
		inReplyTo = l[0]
	}
	refs, _ := parsed.Header.MsgIDList("References")

	cc := unmaskCc(h, in.TokenContacts, in.To)

	text, html := in.Text, in.HTML
	if text == "" && html == "" {
		text, html = parsed.Text, parsed.HTML
	}
	text = in.rewrite(StripBannerText(text))
	html = in.rewrite(StripBannerHTML(html))

	atts := in.Attachments
	if in.Text == "" && in.HTML == "" {
		for _, p := range parsed.Parts {
			if pgpTypes[strings.ToLower(p.ContentType)] {
				continue
			}
			atts = append(atts, Attachment{Name: SafeFilename(p.Name), ContentType: SafeContentType(p.ContentType), Data: p.Data})
		}
	}
	c := Compose{
		FromName:        in.FromName,
		From:            in.AliasAddress,
		To:              []string{in.To},
		Cc:              cc,
		Subject:         subject,
		Text:            text,
		HTML:            html,
		InReplyTo:       inReplyTo,
		References:      refs,
		Attachments:     atts,
		MessageIDDomain: in.MessageIDDomain,
		Now:             in.Now,
	}
	return c.Build()
}

// rewrite replaces reverse aliases of this alias by their contact address
// and destination addresses by the alias address.
func (in ReplyBuildInput) rewrite(s string) string {
	if s == "" {
		return s
	}
	s = reReverseAlias.ReplaceAllStringFunc(s, func(m string) string {
		sub := reReverseAlias.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		if addr, ok := in.TokenContacts[strings.ToLower(sub[1])]; ok {
			return addr
		}
		return m
	})
	for _, d := range in.Destinations {
		if d == "" {
			continue
		}
		s = replaceFold(s, d, in.AliasAddress)
	}
	return s
}

// replaceFold replaces every case insensitive occurrence of old by new.
func replaceFold(s, old, new string) string {
	if old == "" {
		return s
	}
	lower := strings.ToLower(s)
	lo := strings.ToLower(old)
	var b strings.Builder
	i := 0
	for {
		j := strings.Index(lower[i:], lo)
		if j < 0 {
			b.WriteString(s[i:])
			return b.String()
		}
		b.WriteString(s[i : i+j])
		b.WriteString(new)
		i += j + len(lo)
	}
}

// unmaskCc keeps Cc entries that are reverse aliases of this alias (as the
// contact address) and drops everything else, including the main recipient.
func unmaskCc(h textproto.Header, tokens map[string]string, to string) []string {
	var out []string
	seen := map[string]bool{strings.ToLower(to): true}
	for _, v := range h.Values("Cc") {
		list, err := parseAddressList(v)
		if err != nil {
			continue
		}
		for _, a := range list {
			p := alias.ParseLocalPart(LocalOf(a.Address))
			if p.Kind != alias.LocalReverse {
				continue
			}
			addr, ok := tokens[p.Token]
			if !ok || seen[strings.ToLower(addr)] {
				continue
			}
			seen[strings.ToLower(addr)] = true
			out = append(out, addr)
		}
	}
	return out
}
