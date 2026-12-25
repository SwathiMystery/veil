// Package mail defines the inbound pipeline contract of docs/SPEC.md section
// 7.6 shared by the native SMTP listener and the Cloudflare worker ingress.
// This file is interface only; the mail core step owns the implementation in
// pipeline.go, policy.go, forward.go, reply.go, compose.go, headers.go,
// banner.go, loop.go and otpcodes.go.
package mail

import (
	"context"
	"time"

	"github.com/SwathiMystery/veil/internal/model"
)

// Limits from sections 2 (A9) and 7.4.
const (
	MaxMessageBytes = 25 << 20 // 552 5.3.4 beyond this
	MaxRecipients   = 10
	MaxHeaderLines  = 200 // 550 5.6.0 beyond this
	MaxReceived     = 30  // loop guard
	HeldFor         = 14 * 24 * time.Hour
)

// Inbound is one raw message for one recipient as the ingress received it.
type Inbound struct {
	Source       string // "smtp" | "cloudflare" | "submission"
	RemoteIP     string
	EnvelopeFrom string
	EnvelopeTo   string
	Raw          []byte
	ReceivedAt   time.Time
	// Target, when set, is EnvelopeTo as ResolveRecipient classified it at
	// RCPT time. Handle then reuses it instead of resolving again, so the
	// per alias inbound limit is charged exactly once per recipient (at
	// RCPT) and a recipient accepted at RCPT is never refused at DATA for
	// having been counted twice. Both ingresses set it.
	Target *Target
}

// Decision is the SMTP level outcome of a recipient or a message.
type Decision int

// Decisions. The pipeline returns the reply text next to the decision; the
// SMTP listener maps Reject550 to "550 5.x.x <text>" and TempFail451 to
// "451 4.3.0 <text>", the worker ingress to 550 and 500.
const (
	Accept Decision = iota
	Reject550
	TempFail451
)

// String returns accept, reject or tempfail.
func (d Decision) String() string {
	switch d {
	case Accept:
		return "accept"
	case Reject550:
		return "reject"
	case TempFail451:
		return "tempfail"
	}
	return "unknown"
}

// TargetKind classifies a recipient address exactly as RCPT does (7.4).
type TargetKind int

// Target kinds, in RCPT evaluation order.
const (
	TargetUnknown      TargetKind = iota // not ours or no such address
	TargetBounce                         // b+<outbox id>@domain
	TargetReverseAlias                   // ra+<token>[+anything]@reply_domain
	TargetAlias                          // local[+ext]@domain, an existing or auto created alias
	TargetInitiate                       // <alias local>+<someone>=<their.domain>@domain from a destination
)

// Target is the resolved recipient. Only the fields relevant to Kind are set.
type Target struct {
	Kind      TargetKind
	Address   string // lowercase, IDNA ASCII domain
	LocalPart string
	Domain    *model.Domain
	// Extension is the text after the first "+" of an alias local part, or
	// the text after the second "+" of a reverse alias.
	Extension string
	// Token is the reverse alias token (TargetReverseAlias).
	Token string
	// OutboxID is the VERP token (TargetBounce).
	OutboxID string
	// InitiateTo is someone@their.domain (TargetInitiate).
	InitiateTo string
	// Alias and Contact are loaded when the kind implies them; Destination is
	// the alias destination when forwarding is possible.
	Alias       *model.Alias
	Contact     *model.Contact
	Destination *model.Destination
	// Outbox is the delivery a bounce refers to (TargetBounce).
	Outbox *model.Outbox
	// AutoCreated is set when the catch-all created the alias during RCPT.
	AutoCreated bool
}

// Pipeline is implemented by the mail core and called by every ingress.
type Pipeline interface {
	// ResolveRecipient decides synchronously at RCPT time. The string is the
	// SMTP reply text for a non Accept decision.
	ResolveRecipient(ctx context.Context, address string) (Target, Decision, string)
	// Handle runs after DATA for one recipient: authenticate, loop guard,
	// policy, store, forward or relay. It returns Accept only after the
	// message row is committed. A non nil error with TempFail451 means
	// storage failed.
	Handle(ctx context.Context, in Inbound) (Decision, string, error)
}
