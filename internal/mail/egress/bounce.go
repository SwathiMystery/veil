package egress

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Bounce correlation (section 7.8, "Bounces"): a message to the VERP
// address b+<outbox id>@domain marks that outbox row bounced, its message
// bounced and, for forwards whose DSN status is 5.x.x, increments
// destination.hard_bounces; HardBounceLimit hard bounces set unhealthy_at,
// which pauses forwarding to that destination until "Mark healthy".

// BounceResult reports what HandleBounce did.
type BounceResult struct {
	OutboxID      string
	Kind          string
	AliasID       string
	MessageID     string
	DestinationID string
	// Status is the RFC 3463 code from the DSN ("5.1.1"), "" when none was
	// found.
	Status string
	// Hard is true for a 5.x.x status.
	Hard bool
	// Diagnostic is the Diagnostic-Code or remote reply text, shortened.
	Diagnostic string
	// HardBounces is the destination's count after this bounce (forwards
	// with a hard status only); Unhealthy reports whether it is now paused.
	HardBounces int64
	Unhealthy   bool
	// Duplicate is true when the row was already bounced; nothing changed.
	Duplicate bool
}

// Reason is the one line stored on the outbox row and shown in the inbox.
func (r BounceResult) Reason() string {
	var b strings.Builder
	if r.Hard {
		b.WriteString("permanent failure")
	} else if r.Status != "" {
		b.WriteString("temporary failure")
	} else {
		b.WriteString("delivery failure")
	}
	if r.Status != "" {
		b.WriteString(" ")
		b.WriteString(r.Status)
	}
	if r.Diagnostic != "" {
		b.WriteString(": ")
		b.WriteString(r.Diagnostic)
	}
	return b.String()
}

var (
	dsnStatusRe     = regexp.MustCompile(`(?mi)^Status:[ \t]*([245])\.(\d{1,3})\.(\d{1,3})`)
	dsnDiagnosticRe = regexp.MustCompile(`(?mi)^Diagnostic-Code:[ \t]*(.+)$`)
	dsnActionRe     = regexp.MustCompile(`(?mi)^Action:[ \t]*(\w+)`)
	// inlineStatusRe catches "550 5.1.1 User unknown" style lines in bounces
	// that carry no message/delivery-status part.
	inlineStatusRe = regexp.MustCompile(`\b([45])\d\d[ -]([245]\.\d{1,3}\.\d{1,3})\b`)
	inlineCodeRe   = regexp.MustCompile(`(?m)(?:said:|replied:|error:|refused:)?[ \t]*\b(5\d\d)\b[ \t]+[A-Za-z]`)
)

// ParseDSN extracts the delivery status from a bounce. It reads the first
// RFC 3464 Status field, then an inline "550 5.1.1" form, then a bare 5xx
// reply code. hard is true for a 5.x.x status. An unparseable bounce yields
// status "" and hard=false so an odd auto reply can never pause a
// destination.
func ParseDSN(raw []byte) (status string, hard bool, diagnostic string) {
	if m := dsnDiagnosticRe.FindSubmatch(raw); m != nil {
		diagnostic = cleanDiagnostic(string(m[1]))
	}
	if m := dsnStatusRe.FindSubmatch(raw); m != nil {
		status = fmt.Sprintf("%s.%s.%s", m[1], m[2], m[3])
		if diagnostic == "" {
			if a := dsnActionRe.FindSubmatch(raw); a != nil {
				diagnostic = "action " + strings.ToLower(string(a[1]))
			}
		}
		return status, status[0] == '5', diagnostic
	}
	if m := inlineStatusRe.FindSubmatch(raw); m != nil {
		status = string(m[2])
		if diagnostic == "" {
			diagnostic = cleanDiagnostic(lineAround(raw, m[0]))
		}
		return status, status[0] == '5', diagnostic
	}
	if m := inlineCodeRe.FindSubmatch(raw); m != nil {
		code := string(m[1])
		status = "5.0.0"
		if diagnostic == "" {
			diagnostic = cleanDiagnostic(lineAround(raw, []byte(code)))
		}
		return status, true, diagnostic
	}
	return "", false, diagnostic
}

// lineAround returns the line of raw that contains needle.
func lineAround(raw, needle []byte) string {
	i := bytes.Index(raw, needle)
	if i < 0 {
		return ""
	}
	start := bytes.LastIndexByte(raw[:i], '\n') + 1
	end := bytes.IndexByte(raw[i:], '\n')
	if end < 0 {
		end = len(raw)
	} else {
		end += i
	}
	return string(raw[start:end])
}

func cleanDiagnostic(s string) string {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "smtp;"))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// HandleBounce correlates a DSN that arrived at b+<outboxID>@domain. It is
// idempotent: a second DSN for the same row returns Duplicate=true and
// changes nothing. Unknown ids yield 404 not_found. A system message
// "Delivery to <recipient> bounced: <reason>" is written to the inbox with
// the raw DSN as its body.
func (o *Outbox) HandleBounce(ctx context.Context, outboxID string, raw []byte) (*BounceResult, error) {
	row, err := o.Get(ctx, outboxID)
	if err != nil {
		return nil, err
	}
	res := &BounceResult{
		OutboxID:      row.ID,
		Kind:          row.Kind,
		AliasID:       row.AliasID,
		MessageID:     row.MessageID,
		DestinationID: row.DestinationID,
	}
	res.Status, res.Hard, res.Diagnostic = ParseDSN(raw)
	if row.Status == model.OutboxBounced {
		res.Duplicate = true
		return res, nil
	}
	now := o.opts.Now().Unix()
	reason := res.Reason()
	err = o.tx(ctx, func(q store.Querier) error {
		if err := store.BounceOutbox(ctx, q, row.ID, now, reason); err != nil {
			return err
		}
		if err := store.SetMessageDelivery(ctx, q, row.MessageID, model.MessageBounced, reason, now); err != nil {
			return err
		}
		if row.Kind == model.OutboxForward && row.DestinationID != "" && res.Hard {
			count, unhealthy, err := store.RecordDestinationHardBounce(ctx, q, row.DestinationID, now, HardBounceLimit)
			if err != nil {
				if store.IsNoRows(err) {
					// Destination deleted meanwhile; the bounce still counts
					// for the outbox row.
					return nil
				}
				return err
			}
			res.HardBounces = count
			res.Unhealthy = unhealthy
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("egress: record bounce %s: %w", row.ID, err)
	}
	to := strings.Join(store.DecodeEnvelopeTo(row.EnvelopeTo), ", ")
	subject := "Delivery to " + to + " bounced: " + reason
	body := fmt.Sprintf("A %s message from veil to %s was returned.\r\n\r\n%s\r\nOutbox id: %s\r\n", row.Kind, to, reason, row.ID)
	if res.Unhealthy {
		body += "\r\nThis destination has had " + fmt.Sprint(res.HardBounces) + " hard bounces and forwarding to it is paused. Mark it healthy in Settings once the mailbox accepts mail again.\r\n"
	}
	if len(raw) > 0 {
		o.systemMessage(ctx, row.AliasID, subject, body, raw)
	} else {
		o.systemMessage(ctx, row.AliasID, subject, body, nil)
	}
	detail := "kind=" + row.Kind + " outbox=" + row.ID + " status=" + res.Status
	if res.Unhealthy {
		detail += " destination_unhealthy=" + row.DestinationID
	}
	o.audit(ctx, "bounce", detail)
	o.log.Info("bounce recorded", "outbox", row.ID, "status", res.Status, "hard", res.Hard, "unhealthy", res.Unhealthy)
	return res, nil
}

// MarkDestinationHealthy clears a destination's bounce count and
// unhealthy_at and wakes the worker so paused forwards go out.
func (o *Outbox) MarkDestinationHealthy(ctx context.Context, destID string) error {
	if err := store.MarkDestinationHealthy(ctx, o.opts.Store.DB, destID); err != nil {
		if store.IsNoRows(err) {
			return model.NotFound("destination")
		}
		return err
	}
	o.Kick()
	return nil
}
