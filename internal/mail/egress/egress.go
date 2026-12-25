// Package egress defines the outbound contract of docs/SPEC.md section 7.5.
// This file is interface only; the egress step owns relay.go, direct.go (R2),
// outbox.go and bounce.go.
package egress

import (
	"context"
	"time"

	"github.com/SwathiMystery/veil/internal/store"
)

// Envelope is the SMTP envelope of one delivery. From is the VERP address
// b+<outbox id>@domain.
type Envelope struct {
	From string
	To   []string
}

// Sender delivers one built message. permanent reports a 5xx class failure
// (the outbox marks the row failed); a temporary failure is retried on the
// Backoff schedule.
type Sender interface {
	Send(ctx context.Context, env Envelope, raw []byte) (permanent bool, err error)
}

// Egress modes (setting egress_mode).
const (
	ModeNone   = "none"
	ModeRelay  = "relay"
	ModeDirect = "direct" // R2
)

// Relay TLS modes (setting relay_tls).
const (
	RelayStartTLS = "starttls"
	RelayImplicit = "implicit"
)

// Item is a message handed to the outbox by the pipeline, the reply builder
// or compose. Raw is stored S class until sent, then nulled.
type Item struct {
	Kind          string // model.OutboxForward, OutboxReply, OutboxSend, OutboxVerify, OutboxSystem
	MessageID     string // message row this delivery belongs to, may be empty for verify and system
	AliasID       string
	DestinationID string // set for forwards
	Envelope      Envelope
	Raw           []byte
	// Sign asks the outbox worker to DKIM sign at send time with the domain
	// key of the From address (skipped when relay_signs=1).
	Sign bool
}

// Queue is implemented by the outbox (egress step) and used by the pipeline
// and the HTTP handlers to enqueue deliveries.
type Queue interface {
	Enqueue(ctx context.Context, it Item) (outboxID string, err error)
}

// TxQueue is the transactional form of Queue that *Outbox also implements:
// EnqueueTx inserts the outbox row through q, so a caller can commit the
// message row, its counters and the delivery in one store.Tx (either all
// land or none). Kick wakes the worker once that transaction has committed.
type TxQueue interface {
	Queue
	EnqueueTx(ctx context.Context, q store.Querier, it Item) (outboxID string, err error)
	Kick()
}

// Backoff is the retry schedule for temporary failures; after the last entry
// the row is marked failed.
var Backoff = []time.Duration{
	1 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	1 * time.Hour,
	4 * time.Hour,
	12 * time.Hour,
	24 * time.Hour,
}

// NextAttempt returns when a row that has failed attempts times should run
// again, or ok=false when the schedule is exhausted.
func NextAttempt(attempts int, now time.Time) (at time.Time, ok bool) {
	if attempts < 1 {
		attempts = 1
	}
	if attempts > len(Backoff) {
		return time.Time{}, false
	}
	return now.Add(Backoff[attempts-1]), true
}
