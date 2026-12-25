// Package alias holds the alias vocabulary other packages depend on: status
// and policy constants, the policy evaluation of section 7.6 step 4, reverse
// alias and VERP address helpers and the local part parser of section 7.4.
//
// The mail core step owns this package. The functions here are small and
// fully specified by the spec, so they are implemented rather than stubbed;
// the owner may rewrite the bodies but must keep the signatures.
package alias

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"strings"

	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
)

// Status is an alias status (alias.status).
type Status string

// Alias statuses.
const (
	StatusActive   Status = model.AliasActive
	StatusDisabled Status = model.AliasDisabled
	StatusDeleted  Status = model.AliasDeleted
)

// Policy is the per alias contact policy (alias.policy).
type Policy string

// Policies.
const (
	Unrestricted Policy = model.PolicyUnrestricted
	Approval     Policy = model.PolicyApproval
	Locked       Policy = model.PolicyLocked
)

// ContactStatus is a contact status (contact.status).
type ContactStatus string

// Contact statuses.
const (
	ContactPending  ContactStatus = model.ContactPending
	ContactApproved ContactStatus = model.ContactApproved
	ContactBlocked  ContactStatus = model.ContactBlocked
)

// Outcome is the policy decision for one inbound message.
type Outcome int

// Outcomes of Evaluate. Discard outcomes say which counter moves.
const (
	Deliver        Outcome = iota // store and forward when the alias forwards
	Hold                          // store as held, n_held++
	DiscardBlocked                // alias disabled, contact blocked or locked alias: n_blocked++
	DiscardDeleted                // identity deleted: no counter
)

// String names the outcome.
func (o Outcome) String() string {
	switch o {
	case Deliver:
		return "deliver"
	case Hold:
		return "hold"
	case DiscardBlocked:
		return "discard_blocked"
	case DiscardDeleted:
		return "discard_deleted"
	}
	return "unknown"
}

// Evaluate applies section 7.6 step 4 in order: alias disabled, identity
// deleted, contact blocked, approval policy with a pending contact, locked
// policy with a contact that is not approved, otherwise deliver. A deleted
// alias is treated like a disabled one (RCPT has already answered 550).
func Evaluate(policy Policy, aliasStatus Status, contact ContactStatus, identityDeleted bool) Outcome {
	if aliasStatus != StatusActive {
		return DiscardBlocked
	}
	if identityDeleted {
		return DiscardDeleted
	}
	if contact == ContactBlocked {
		return DiscardBlocked
	}
	if policy == Approval && contact == ContactPending {
		return Hold
	}
	if policy == Locked && contact != ContactApproved {
		return DiscardBlocked
	}
	return Deliver
}

// Reserved local parts the generator never emits and aliases may not claim
// (section 7.8).
var Reserved = []string{
	"ra", "b", "postmaster", "abuse", "hostmaster", "webmaster", "admin", "root",
	"noreply", "no-reply", "mailer-daemon", "dmarc", "veil",
}

// IsReserved reports whether local (case insensitive, extension stripped) is
// reserved.
func IsReserved(local string) bool {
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

// Prefixes of the special local parts.
const (
	ReversePrefix = "ra+"
	BouncePrefix  = "b+"
	// ReverseTokenLen is 20 lowercase base32 characters from 12 random bytes.
	ReverseTokenLen = 20
)

var tokenEnc = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// NewReverseToken returns a fresh 20 character reverse alias token (96 bits).
func NewReverseToken() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("alias: reverse token: %w", err)
	}
	return tokenEnc.EncodeToString(b[:]), nil
}

// ValidReverseToken reports whether s is 20 lowercase base32 characters.
func ValidReverseToken(s string) bool {
	if len(s) != ReverseTokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

// ReverseAlias builds ra+<token>@<replyDomain>.
func ReverseAlias(token, replyDomain string) string {
	return ReversePrefix + token + "@" + replyDomain
}

// ReverseAliasWithSender builds the reverse_alias_include_sender form
// ra+<token>+<sender_local>_at_<sender_domain>@<replyDomain>, replacing every
// character outside [a-z0-9._-] in the sender part by "-".
func ReverseAliasWithSender(token, senderAddress, replyDomain string) string {
	local, domain := senderAddress, ""
	if i := strings.LastIndexByte(senderAddress, '@'); i >= 0 {
		local, domain = senderAddress[:i], senderAddress[i+1:]
	}
	hint := sanitizeHint(local) + "_at_" + sanitizeHint(domain)
	return ReversePrefix + token + "+" + hint + "@" + replyDomain
}

func sanitizeHint(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

// VERPAddress builds the bounce address b+<outboxID>@<domain>.
func VERPAddress(outboxID, domain string) string {
	return BouncePrefix + outboxID + "@" + domain
}

// LocalKind classifies a parsed local part.
type LocalKind int

// Local part kinds.
const (
	LocalAlias   LocalKind = iota // base[+extension]
	LocalBounce                   // b+<26 char id>
	LocalReverse                  // ra+<20 char token>[+anything]
	LocalInvalid                  // empty or malformed
)

// Parsed is the result of ParseLocalPart.
type Parsed struct {
	Kind LocalKind
	// Base is the alias local part without extension (LocalAlias).
	Base string
	// Extension is everything after the first "+" (LocalAlias) or after the
	// second "+" (LocalReverse).
	Extension string
	// Token is the reverse alias token (LocalReverse).
	Token string
	// OutboxID is the VERP token (LocalBounce).
	OutboxID string
	// InitiateTo is someone@their.domain when the extension has the
	// <someone>=<their.domain> form of section 7.8 (LocalAlias only); the
	// caller decides whether the sender is a verified destination.
	InitiateTo string
}

// ParseLocalPart lowercases and classifies a local part in the RCPT order of
// section 7.4: bounce, reverse alias, then alias with optional extension. A
// malformed "b+" or "ra+" prefix (wrong token length or alphabet) is
// LocalInvalid so it can never fall through to an alias named "b" or "ra",
// which are reserved anyway.
func ParseLocalPart(local string) Parsed {
	local = strings.ToLower(strings.TrimSpace(local))
	if local == "" || len(local) > 64 || strings.ContainsAny(local, "@ \t\r\n") {
		return Parsed{Kind: LocalInvalid}
	}
	if strings.HasPrefix(local, BouncePrefix) {
		id := local[len(BouncePrefix):]
		if ids.Valid(id) {
			return Parsed{Kind: LocalBounce, OutboxID: id}
		}
		return Parsed{Kind: LocalInvalid}
	}
	if strings.HasPrefix(local, ReversePrefix) {
		rest := local[len(ReversePrefix):]
		token, ext := rest, ""
		if i := strings.IndexByte(rest, '+'); i >= 0 {
			token, ext = rest[:i], rest[i+1:]
		}
		if ValidReverseToken(token) {
			return Parsed{Kind: LocalReverse, Token: token, Extension: ext}
		}
		return Parsed{Kind: LocalInvalid}
	}
	p := Parsed{Kind: LocalAlias, Base: local}
	if i := strings.IndexByte(local, '+'); i >= 0 {
		p.Base, p.Extension = local[:i], local[i+1:]
		if p.Base == "" {
			return Parsed{Kind: LocalInvalid}
		}
		if eq := strings.IndexByte(p.Extension, '='); eq > 0 && eq < len(p.Extension)-1 {
			someone, their := p.Extension[:eq], p.Extension[eq+1:]
			if !strings.ContainsAny(someone, "@=") && strings.Contains(their, ".") && !strings.ContainsAny(their, "@=") {
				p.InitiateTo = someone + "@" + their
			}
		}
	}
	return p
}

// SplitAddress lowercases an address and splits it at the last "@". ok is
// false when there is no "@" or either side is empty. IDNA conversion of the
// domain is the caller's job (x/net/idna).
func SplitAddress(address string) (local, domain string, ok bool) {
	address = strings.ToLower(strings.TrimSpace(address))
	i := strings.LastIndexByte(address, '@')
	if i <= 0 || i == len(address)-1 {
		return "", "", false
	}
	return address[:i], address[i+1:], true
}

// VERPPlaceholderID is the outbox id placeholder the mail core puts in
// egress.Item.Envelope.From ("b+{outbox_id}@domain") because the row id is
// only known once the outbox inserts the row; the outbox replaces it with
// the real id. egress may import this package (it has no mail dependency).
const VERPPlaceholderID = "{outbox_id}"
