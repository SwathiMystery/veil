package alias

import (
	"errors"
	"fmt"
)

// Status transition errors.
var (
	// ErrTransition is returned for a status change the table forbids.
	ErrTransition = errors.New("alias: status transition not allowed")
	// ErrBurned is returned when a purged address would be reissued.
	ErrBurned = errors.New("alias: address was purged and cannot be reissued")
	// ErrPurged marks the terminal state: the row is gone and the address is
	// burned.
	ErrPurged = errors.New("alias: alias has been purged")
)

// Transition validates a status change of section 7.6 and the alias routes
// of section 6:
//
//	active   -> disabled (PATCH status), deleted (DELETE)
//	disabled -> active (PATCH status), deleted (DELETE)
//	deleted  -> active (POST restore)
//	purge is terminal and handled by Purgeable, not a status.
//
// A no-op transition (same status) is allowed so idempotent PATCHes work.
func Transition(from, to Status) error {
	if from == to {
		return nil
	}
	switch from {
	case StatusActive:
		if to == StatusDisabled || to == StatusDeleted {
			return nil
		}
	case StatusDisabled:
		if to == StatusActive || to == StatusDeleted {
			return nil
		}
	case StatusDeleted:
		if to == StatusActive {
			return nil
		}
	}
	return fmt.Errorf("%w: %s to %s", ErrTransition, from, to)
}

// Purgeable reports whether an alias in the given status may be purged: only
// deleted aliases are purged (by the purge job after purge_after, or by the
// identity purge). Purging burns the address.
func Purgeable(from Status) bool {
	return from == StatusDeleted
}

// Reissue reports whether an address may be claimed again. A burned address
// (one that was purged) is refused forever; a taken address is refused while
// the row exists.
func Reissue(burned, taken bool) error {
	if burned {
		return ErrBurned
	}
	if taken {
		return ErrTaken
	}
	return nil
}

// ErrTaken is returned when another alias already holds the address.
var ErrTaken = errors.New("alias: local part already taken")

// ValidPatchStatus reports whether a PATCH may set this status: only active
// and disabled (deleted goes through DELETE).
func ValidPatchStatus(s Status) bool {
	return s == StatusActive || s == StatusDisabled
}

// ValidPolicy reports whether p is one of the three policies.
func ValidPolicy(p Policy) bool {
	return p == Unrestricted || p == Approval || p == Locked
}

// ValidContactStatus reports whether s is one of the three contact statuses.
func ValidContactStatus(s ContactStatus) bool {
	return s == ContactPending || s == ContactApproved || s == ContactBlocked
}
