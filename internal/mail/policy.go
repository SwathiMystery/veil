package mail

import (
	"time"

	"github.com/SwathiMystery/veil/internal/alias"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Policy application (section 7.6 step 4): the alias package decides the
// outcome, this file maps it to a message status and the counter to move.

// Verdict is the pipeline's view of one policy evaluation.
type Verdict struct {
	Outcome alias.Outcome
	// Store is true when a message row is written (deliver or hold).
	Store bool
	// Status is the message status to write: held or stored.
	Status string
	// Counter is the alias counter column to bump, "" for none.
	Counter string
	// Forward is true when the message should go to the destination now.
	Forward bool
	// HeldUntil is set for held messages.
	HeldUntil int64
}

// Decide evaluates the policy for an inbound message to a.
func Decide(a *model.Alias, c *model.Contact, identityDeleted bool, now time.Time) Verdict {
	contact := alias.ContactPending
	if c != nil {
		contact = alias.ContactStatus(c.Status)
	}
	out := alias.Evaluate(alias.Policy(a.Policy), alias.Status(a.Status), contact, identityDeleted)
	v := Verdict{Outcome: out}
	switch out {
	case alias.Deliver:
		v.Store = true
		v.Status = model.MessageStored
		v.Forward = a.Forward
	case alias.Hold:
		v.Store = true
		v.Status = model.MessageHeld
		v.Counter = store.AliasCounterHeld
		v.HeldUntil = now.Add(HeldFor).Unix()
	case alias.DiscardBlocked:
		v.Counter = store.AliasCounterBlocked
	case alias.DiscardDeleted:
	}
	return v
}

// CanForward reports whether a delivered message may be forwarded to d now:
// the alias forwards, the destination is verified, healthy and an email
// destination.
func CanForward(a *model.Alias, d *model.Destination) (bool, string) {
	if a == nil || !a.Forward {
		return false, "forwarding off"
	}
	if d == nil {
		return false, "no destination"
	}
	if d.Kind != model.DestinationEmail {
		return false, "destination is not an email address"
	}
	if d.VerifiedAt == 0 {
		return false, "destination not verified"
	}
	if d.UnhealthyAt != 0 {
		return false, "destination unhealthy"
	}
	return true, ""
}
