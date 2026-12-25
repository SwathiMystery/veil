package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/SwathiMystery/veil/internal/model"
)

// Outbox queries (docs/SPEC.md section 5, table outbox, and section 7.5).
// Owned by the egress and jobs step. Names carry an Outbox, Egress or
// Delivery prefix so they never collide with the other per area files.

const outboxCols = `id, message_id, alias_id, destination_id, kind, envelope_from, envelope_to,
	raw_senc, attempts, next_attempt_at, last_error, status, created_at, done_at`

func scanOutbox(sc interface{ Scan(dest ...any) error }) (*model.Outbox, error) {
	var (
		o                                 model.Outbox
		messageID, aliasID, destinationID sql.NullString
		lastError                         sql.NullString
		doneAt                            sql.NullInt64
		raw                               []byte
	)
	err := sc.Scan(&o.ID, &messageID, &aliasID, &destinationID, &o.Kind, &o.EnvelopeFrom, &o.EnvelopeTo,
		&raw, &o.Attempts, &o.NextAttemptAt, &lastError, &o.Status, &o.CreatedAt, &doneAt)
	if err != nil {
		return nil, err
	}
	o.MessageID = Str(messageID)
	o.AliasID = Str(aliasID)
	o.DestinationID = Str(destinationID)
	o.LastError = Str(lastError)
	o.DoneAt = Int(doneAt)
	o.RawSenc = raw
	return &o, nil
}

// InsertOutbox inserts a queued row. EnvelopeTo must already be a JSON
// array; use EncodeEnvelopeTo.
func InsertOutbox(ctx context.Context, q Querier, o *model.Outbox) error {
	if o.Status == "" {
		o.Status = model.OutboxQueued
	}
	_, err := q.ExecContext(ctx, `INSERT INTO outbox (`+outboxCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		o.ID, NullString(o.MessageID), NullString(o.AliasID), NullString(o.DestinationID), o.Kind,
		o.EnvelopeFrom, o.EnvelopeTo, NullBytes(o.RawSenc), o.Attempts, o.NextAttemptAt,
		NullString(o.LastError), o.Status, o.CreatedAt, NullInt(o.DoneAt))
	if err != nil {
		return fmt.Errorf("store: insert outbox: %w", err)
	}
	return nil
}

// EncodeEnvelopeTo renders the envelope recipients as the JSON array stored
// in outbox.envelope_to.
func EncodeEnvelopeTo(to []string) string {
	if to == nil {
		to = []string{}
	}
	b, _ := json.Marshal(to)
	return string(b)
}

// DecodeEnvelopeTo parses outbox.envelope_to. A malformed value yields an
// empty slice rather than an error so a bad row can still be listed and
// deleted.
func DecodeEnvelopeTo(s string) []string {
	var to []string
	if err := json.Unmarshal([]byte(s), &to); err != nil || to == nil {
		return []string{}
	}
	return to
}

// GetOutbox returns one row or sql.ErrNoRows.
func GetOutbox(ctx context.Context, q Querier, id string) (*model.Outbox, error) {
	o, err := scanOutbox(q.QueryRowContext(ctx, `SELECT `+outboxCols+` FROM outbox WHERE id = ?`, id))
	if err != nil {
		return nil, fmt.Errorf("store: get outbox %s: %w", id, err)
	}
	return o, nil
}

// ListOutbox returns rows newest first, optionally filtered by status.
// limit <= 0 means 200.
func ListOutbox(ctx context.Context, q Querier, status string, limit int) ([]model.Outbox, error) {
	if limit <= 0 {
		limit = 200
	}
	var (
		rows *sql.Rows
		err  error
	)
	if status == "" {
		rows, err = q.QueryContext(ctx, `SELECT `+outboxCols+` FROM outbox ORDER BY created_at DESC, id LIMIT ?`, limit)
	} else {
		rows, err = q.QueryContext(ctx, `SELECT `+outboxCols+` FROM outbox WHERE status = ? ORDER BY created_at DESC, id LIMIT ?`, status, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("store: list outbox: %w", err)
	}
	defer rows.Close()
	var out []model.Outbox
	for rows.Next() {
		o, err := scanOutbox(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list outbox: %w", err)
		}
		out = append(out, *o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list outbox: %w", err)
	}
	return out, nil
}

// OutboxViews returns the GET /v1/outbox rows (newest first) with the alias
// address joined in. status "" means every status.
func OutboxViews(ctx context.Context, q Querier, status string, limit int) ([]model.OutboxView, error) {
	if limit <= 0 {
		limit = 200
	}
	const sel = `SELECT o.id, o.kind, COALESCE(a.address, ''), o.envelope_to, o.status, o.attempts,
		o.next_attempt_at, COALESCE(o.last_error, ''), o.created_at
		FROM outbox o LEFT JOIN alias a ON a.id = o.alias_id `
	var (
		rows *sql.Rows
		err  error
	)
	if status == "" {
		rows, err = q.QueryContext(ctx, sel+`ORDER BY o.created_at DESC, o.id LIMIT ?`, limit)
	} else {
		rows, err = q.QueryContext(ctx, sel+`WHERE o.status = ? ORDER BY o.created_at DESC, o.id LIMIT ?`, status, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("store: outbox views: %w", err)
	}
	defer rows.Close()
	out := []model.OutboxView{}
	for rows.Next() {
		var (
			v  model.OutboxView
			to string
		)
		if err := rows.Scan(&v.ID, &v.Kind, &v.AliasAddress, &to, &v.Status, &v.Attempts, &v.NextAttemptAt, &v.LastError, &v.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: outbox views: %w", err)
		}
		v.EnvelopeTo = DecodeEnvelopeTo(to)
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: outbox views: %w", err)
	}
	return out, nil
}

// ClaimOutbox atomically selects up to limit queued rows that are due at now,
// skipping forwards whose destination is unhealthy, and marks them sending.
// The returned rows carry their encrypted raw bytes.
func (s *Store) ClaimOutbox(ctx context.Context, now int64, limit int) ([]model.Outbox, error) {
	if limit <= 0 {
		limit = 20
	}
	var claimed []model.Outbox
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+outboxCols+` FROM outbox
			WHERE status = ? AND next_attempt_at <= ?
			  AND (destination_id IS NULL OR destination_id NOT IN
			       (SELECT id FROM destination WHERE unhealthy_at IS NOT NULL))
			ORDER BY next_attempt_at, created_at LIMIT ?`, model.OutboxQueued, now, limit)
		if err != nil {
			return fmt.Errorf("select due: %w", err)
		}
		for rows.Next() {
			o, err := scanOutbox(rows)
			if err != nil {
				rows.Close()
				return fmt.Errorf("scan due: %w", err)
			}
			claimed = append(claimed, *o)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for i := range claimed {
			if _, err := tx.ExecContext(ctx, `UPDATE outbox SET status = ? WHERE id = ?`, model.OutboxSending, claimed[i].ID); err != nil {
				return fmt.Errorf("mark sending: %w", err)
			}
			claimed[i].Status = model.OutboxSending
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: claim outbox: %w", err)
	}
	return claimed, nil
}

// ResetSendingOutbox returns rows left in sending by a crash to queued so the
// next tick picks them up. It returns how many rows it touched.
func ResetSendingOutbox(ctx context.Context, q Querier, now int64) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE outbox SET status = ?, next_attempt_at = ? WHERE status = ?`,
		model.OutboxQueued, now, model.OutboxSending)
	if err != nil {
		return 0, fmt.Errorf("store: reset sending outbox: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// MarkOutboxSent records a successful delivery: status sent, raw bytes
// dropped, done_at set, attempts incremented.
func MarkOutboxSent(ctx context.Context, q Querier, id string, now int64) error {
	_, err := q.ExecContext(ctx, `UPDATE outbox SET status = ?, raw_senc = NULL, last_error = NULL,
		attempts = attempts + 1, done_at = ? WHERE id = ?`, model.OutboxSent, now, id)
	if err != nil {
		return fmt.Errorf("store: mark outbox sent: %w", err)
	}
	return nil
}

// RescheduleOutbox records a temporary failure: back to queued with the next
// attempt time and the error text, attempts incremented.
func RescheduleOutbox(ctx context.Context, q Querier, id string, nextAt int64, lastErr string) error {
	_, err := q.ExecContext(ctx, `UPDATE outbox SET status = ?, attempts = attempts + 1, next_attempt_at = ?,
		last_error = ? WHERE id = ?`, model.OutboxQueued, nextAt, truncateErr(lastErr), id)
	if err != nil {
		return fmt.Errorf("store: reschedule outbox: %w", err)
	}
	return nil
}

// FailOutbox records a permanent failure. The raw bytes are kept so
// POST /v1/outbox/{id}/retry can resend; DeleteOutbox drops them.
func FailOutbox(ctx context.Context, q Querier, id string, now int64, lastErr string) error {
	_, err := q.ExecContext(ctx, `UPDATE outbox SET status = ?, attempts = attempts + 1, last_error = ?,
		done_at = ? WHERE id = ?`, model.OutboxFailed, truncateErr(lastErr), now, id)
	if err != nil {
		return fmt.Errorf("store: fail outbox: %w", err)
	}
	return nil
}

// BounceOutbox marks a sent row bounced after a DSN came back to its VERP
// address. It returns sql.ErrNoRows when the row does not exist.
func BounceOutbox(ctx context.Context, q Querier, id string, now int64, reason string) error {
	res, err := q.ExecContext(ctx, `UPDATE outbox SET status = ?, last_error = ?, done_at = ?, raw_senc = NULL
		WHERE id = ?`, model.OutboxBounced, truncateErr(reason), now, id)
	if err != nil {
		return fmt.Errorf("store: bounce outbox: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: bounce outbox %s: %w", id, sql.ErrNoRows)
	}
	return nil
}

// RequeueOutbox puts a failed row back on the queue for an immediate attempt
// (POST /v1/outbox/{id}/retry). The caller checks that the row still has
// its raw bytes.
func RequeueOutbox(ctx context.Context, q Querier, id string, now int64) error {
	_, err := q.ExecContext(ctx, `UPDATE outbox SET status = ?, attempts = 0, next_attempt_at = ?, last_error = NULL,
		done_at = NULL WHERE id = ?`, model.OutboxQueued, now, id)
	if err != nil {
		return fmt.Errorf("store: requeue outbox: %w", err)
	}
	return nil
}

// RequeueOutboxUntouched returns a claimed row (status sending) to queued
// without counting an attempt: attempts, last_error and next_attempt_at
// keep their values. The worker uses it when it shuts down mid batch. A
// row no longer in sending is left alone.
func RequeueOutboxUntouched(ctx context.Context, q Querier, id string) error {
	_, err := q.ExecContext(ctx, `UPDATE outbox SET status = ? WHERE id = ? AND status = ?`,
		model.OutboxQueued, id, model.OutboxSending)
	if err != nil {
		return fmt.Errorf("store: requeue outbox untouched: %w", err)
	}
	return nil
}

// MarkOutboxWaiting writes reason into last_error of every queued row that
// is due at now and does not carry it yet, without counting an attempt.
// The worker uses it while egress is not configured so the outbox view
// says why mail waits (section 7.5).
func MarkOutboxWaiting(ctx context.Context, q Querier, now int64, reason string) error {
	reason = truncateErr(reason)
	_, err := q.ExecContext(ctx, `UPDATE outbox SET last_error = ? WHERE status = ? AND next_attempt_at <= ?
		AND (last_error IS NULL OR last_error <> ?)`, reason, model.OutboxQueued, now, reason)
	if err != nil {
		return fmt.Errorf("store: mark outbox waiting: %w", err)
	}
	return nil
}

// DeleteOutbox removes a row. It returns sql.ErrNoRows when nothing matched.
func DeleteOutbox(ctx context.Context, q Querier, id string) error {
	res, err := q.ExecContext(ctx, `DELETE FROM outbox WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete outbox: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: delete outbox %s: %w", id, sql.ErrNoRows)
	}
	return nil
}

// CountOutboxBacklog returns the number of rows still queued or sending, the
// doctor's "outbox backlog" figure.
func CountOutboxBacklog(ctx context.Context, q Querier) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE status IN (?, ?)`,
		model.OutboxQueued, model.OutboxSending).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: outbox backlog: %w", err)
	}
	return n, nil
}

// SetMessageDelivery updates the message row that an outbox row belongs to
// after delivery: status (forwarded, sent, failed or bounced), the error
// text and, for forwarded, forwarded_at. A missing message is not an error
// (verify and system deliveries have none).
func SetMessageDelivery(ctx context.Context, q Querier, messageID, status, errText string, now int64) error {
	if messageID == "" {
		return nil
	}
	var err error
	if status == model.MessageForwarded {
		_, err = q.ExecContext(ctx, `UPDATE message SET status = ?, error = ?, forwarded_at = ? WHERE id = ?`,
			status, NullString(truncateErr(errText)), now, messageID)
	} else {
		_, err = q.ExecContext(ctx, `UPDATE message SET status = ?, error = ? WHERE id = ?`,
			status, NullString(truncateErr(errText)), messageID)
	}
	if err != nil {
		return fmt.Errorf("store: set message delivery: %w", err)
	}
	return nil
}

// BumpAliasOutbound increments the alias counter for a delivered outbox kind
// (forward: n_forwarded, reply: n_replied, send: n_sent) and stamps
// last_outbound_at. Other kinds and an empty alias id are no-ops.
func BumpAliasOutbound(ctx context.Context, q Querier, aliasID, kind string, now int64) error {
	if aliasID == "" {
		return nil
	}
	var col string
	switch kind {
	case model.OutboxForward:
		col = "n_forwarded"
	case model.OutboxReply:
		col = "n_replied"
	case model.OutboxSend:
		col = "n_sent"
	default:
		return nil
	}
	_, err := q.ExecContext(ctx, `UPDATE alias SET `+col+` = `+col+` + 1, last_outbound_at = ? WHERE id = ?`, now, aliasID)
	if err != nil {
		return fmt.Errorf("store: bump alias %s: %w", col, err)
	}
	return nil
}

// AliasEgressInfo is what the outbox needs to know about an alias when it
// enqueues or reports on a delivery.
type AliasEgressInfo struct {
	ID         string
	Address    string
	DomainID   string
	DomainName string
	IdentityID string
}

// AliasEgressInfoByID loads the alias address and its domain name, or
// sql.ErrNoRows.
func AliasEgressInfoByID(ctx context.Context, q Querier, aliasID string) (*AliasEgressInfo, error) {
	var a AliasEgressInfo
	err := q.QueryRowContext(ctx, `SELECT a.id, a.address, a.domain_id, d.name, a.identity_id
		FROM alias a JOIN domain d ON d.id = a.domain_id WHERE a.id = ?`, aliasID).
		Scan(&a.ID, &a.Address, &a.DomainID, &a.DomainName, &a.IdentityID)
	if err != nil {
		return nil, fmt.Errorf("store: alias egress info %s: %w", aliasID, err)
	}
	return &a, nil
}

// DomainExists reports whether name (lowercase) is a managed domain.
func DomainExists(ctx context.Context, q Querier, name string) (bool, error) {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM domain WHERE name = ?`, name).Scan(&n); err != nil {
		return false, fmt.Errorf("store: domain exists: %w", err)
	}
	return n > 0, nil
}

// FirstDomainName returns the default domain's name (setting
// default_domain_id) or, failing that, the oldest domain, or "" when there
// is none. The egress test message is sent from it.
func FirstDomainName(ctx context.Context, q Querier) (string, error) {
	var name string
	err := q.QueryRowContext(ctx, `SELECT name FROM domain WHERE id = (SELECT value FROM setting WHERE key = 'default_domain_id')`).Scan(&name)
	if err == nil {
		return name, nil
	}
	if !IsNoRows(err) {
		return "", fmt.Errorf("store: default domain: %w", err)
	}
	err = q.QueryRowContext(ctx, `SELECT name FROM domain ORDER BY created_at, id LIMIT 1`).Scan(&name)
	if err != nil {
		if IsNoRows(err) {
			return "", nil
		}
		return "", fmt.Errorf("store: first domain: %w", err)
	}
	return name, nil
}

// DKIMKeyForDomain returns the selector and the S class private key blob of
// a domain by name, or sql.ErrNoRows. Both are empty when the domain has no
// key yet.
func DKIMKeyForDomain(ctx context.Context, q Querier, name string) (id, selector string, privSenc []byte, err error) {
	var sel sql.NullString
	err = q.QueryRowContext(ctx, `SELECT id, dkim_selector, dkim_priv_senc FROM domain WHERE name = ?`, name).Scan(&id, &sel, &privSenc)
	if err != nil {
		return "", "", nil, fmt.Errorf("store: dkim key for %s: %w", name, err)
	}
	return id, Str(sel), privSenc, nil
}

// RecordDestinationHardBounce increments destination.hard_bounces and, once
// the count reaches threshold, sets unhealthy_at (idempotently). It returns
// the new count and whether the destination is now unhealthy. An unknown
// destination yields sql.ErrNoRows.
func RecordDestinationHardBounce(ctx context.Context, q Querier, destID string, now int64, threshold int) (count int64, unhealthy bool, err error) {
	if threshold <= 0 {
		threshold = 3
	}
	res, err := q.ExecContext(ctx, `UPDATE destination SET hard_bounces = hard_bounces + 1 WHERE id = ?`, destID)
	if err != nil {
		return 0, false, fmt.Errorf("store: destination bounce: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, false, fmt.Errorf("store: destination %s: %w", destID, sql.ErrNoRows)
	}
	var unhealthyAt sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT hard_bounces, unhealthy_at FROM destination WHERE id = ?`, destID).Scan(&count, &unhealthyAt); err != nil {
		return 0, false, fmt.Errorf("store: destination bounce: %w", err)
	}
	if count >= int64(threshold) && !unhealthyAt.Valid {
		if _, err := q.ExecContext(ctx, `UPDATE destination SET unhealthy_at = ? WHERE id = ?`, now, destID); err != nil {
			return 0, false, fmt.Errorf("store: destination unhealthy: %w", err)
		}
		unhealthyAt = sql.NullInt64{Int64: now, Valid: true}
	}
	return count, unhealthyAt.Valid, nil
}

// MarkDestinationHealthy clears hard_bounces and unhealthy_at ("Mark
// healthy" in the UI). Queued forwards to it flow again on the next tick.
func MarkDestinationHealthy(ctx context.Context, q Querier, destID string) error {
	res, err := q.ExecContext(ctx, `UPDATE destination SET hard_bounces = 0, unhealthy_at = NULL WHERE id = ?`, destID)
	if err != nil {
		return fmt.Errorf("store: mark destination healthy: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: destination %s: %w", destID, sql.ErrNoRows)
	}
	return nil
}

// DestinationAddress returns the address of a destination, or sql.ErrNoRows.
func DestinationAddress(ctx context.Context, q Querier, destID string) (string, error) {
	var addr string
	if err := q.QueryRowContext(ctx, `SELECT address FROM destination WHERE id = ?`, destID).Scan(&addr); err != nil {
		return "", fmt.Errorf("store: destination address %s: %w", destID, err)
	}
	return addr, nil
}

// IsVerifiedDestination reports whether address (lowercase) is a destination
// with verified_at set, the precondition of POST /v1/egress/test.
func IsVerifiedDestination(ctx context.Context, q Querier, address string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM destination WHERE address = ? AND verified_at IS NOT NULL`, address).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("store: verified destination: %w", err)
	}
	return n > 0, nil
}

// InsertEgressSystemMessage inserts a channel system, direction in, status
// stored message row (and its raw blob when rawEnc is set). The caller has
// already encrypted subject, snippet and raw.
func InsertEgressSystemMessage(ctx context.Context, q Querier, m *model.Message, rawEnc []byte) error {
	if m.Channel == "" {
		m.Channel = model.ChannelSystem
	}
	if m.Direction == "" {
		m.Direction = model.DirectionIn
	}
	if m.Status == "" {
		m.Status = model.MessageStored
	}
	if m.Source == "" {
		m.Source = model.SourceSystem
	}
	_, err := q.ExecContext(ctx, `INSERT INTO message (id, alias_id, contact_id, channel, direction, status,
		subject_enc, snippet_enc, message_id_hdr, in_reply_to, size, has_attachments, read, auth_results,
		source, provider_id, received_at, forwarded_at, held_until, error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ID, NullString(m.AliasID), NullString(m.ContactID), m.Channel, m.Direction, m.Status,
		NullBytes(m.SubjectEnc), NullBytes(m.SnippetEnc), NullString(m.MessageIDHdr), NullString(m.InReplyTo),
		m.Size, Bool(m.HasAttachments), Bool(m.Read), NullString(m.AuthResults),
		m.Source, NullString(m.ProviderID), m.ReceivedAt, NullInt(m.ForwardedAt), NullInt(m.HeldUntil),
		NullString(truncateErr(m.Error)))
	if err != nil {
		return fmt.Errorf("store: insert system message: %w", err)
	}
	if len(rawEnc) > 0 {
		if _, err := q.ExecContext(ctx, `INSERT INTO message_blob (message_id, raw_enc) VALUES (?, ?)`, m.ID, rawEnc); err != nil {
			return fmt.Errorf("store: insert system message blob: %w", err)
		}
	}
	return nil
}

// truncateErr keeps error columns short; SMTP banners can be long.
func truncateErr(s string) string {
	const max = 500
	if len(s) > max {
		return s[:max]
	}
	return s
}
