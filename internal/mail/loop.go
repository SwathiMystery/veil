package mail

import (
	"strings"

	"github.com/emersion/go-message/textproto"
)

// Loop guard of section 7.6 step 3.

// Header names veil adds.
const (
	HeaderLoop    = "X-Veil-Loop"
	HeaderAlias   = "X-Veil-Alias"
	HeaderContact = "X-Veil-Contact"
)

// IsLoop reports whether an inbound message must be dropped (accepted and
// logged, never bounced): it carries our own X-Veil-Loop marker, it has
// more than MaxReceived Received headers, or it is auto-submitted and
// addressed to a reverse alias. The string names the reason.
func IsLoop(h textproto.Header, instanceID string, toReverseAlias bool) (bool, string) {
	if instanceID != "" {
		for _, v := range h.Values(HeaderLoop) {
			if strings.TrimSpace(v) == instanceID {
				return true, "x-veil-loop marker"
			}
		}
	}
	if n := len(h.Values("Received")); n > MaxReceived {
		return true, "too many received headers"
	}
	if toReverseAlias {
		as := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted")))
		if as != "" && as != "no" {
			return true, "auto-submitted to reverse alias"
		}
	}
	return false, ""
}
