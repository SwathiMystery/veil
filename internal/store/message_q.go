package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/SwathiMystery/veil/internal/model"
)

// Message and message_blob queries (mail core step).

const messageCols = `id, alias_id, contact_id, phone_number_id, channel, direction, status, subject_enc, snippet_enc,
	message_id_hdr, in_reply_to, size, has_attachments, read, auth_results, source, provider_id,
	received_at, forwarded_at, held_until, error`

func scanMessage(r rowScanner) (*model.Message, error) {
	var m model.Message
	var aliasID, contactID, phoneID, msgID, inReplyTo, auth, provider, errText sql.NullString
	var hasAtt, read int64
	var forwardedAt, heldUntil sql.NullInt64
	err := r.Scan(&m.ID, &aliasID, &contactID, &phoneID, &m.Channel, &m.Direction, &m.Status, &m.SubjectEnc, &m.SnippetEnc,
		&msgID, &inReplyTo, &m.Size, &hasAtt, &read, &auth, &m.Source, &provider,
		&m.ReceivedAt, &forwardedAt, &heldUntil, &errText)
	if err != nil {
		return nil, err
	}
	m.AliasID, m.ContactID, m.PhoneNumberID = Str(aliasID), Str(contactID), Str(phoneID)
	m.MessageIDHdr, m.InReplyTo, m.AuthResults, m.ProviderID, m.Error = Str(msgID), Str(inReplyTo), Str(auth), Str(provider), Str(errText)
	m.HasAttachments, m.Read = hasAtt != 0, read != 0
	m.ForwardedAt, m.HeldUntil = Int(forwardedAt), Int(heldUntil)
	return &m, nil
}

// InsertMessage inserts a message row.
func InsertMessage(ctx context.Context, q Querier, m *model.Message) error {
	_, err := q.ExecContext(ctx, `INSERT INTO message (`+messageCols+`) VALUES (?,?,?,?,?,?,?,?,?, ?,?,?,?,?,?,?,?, ?,?,?,?)`,
		m.ID, NullString(m.AliasID), NullString(m.ContactID), NullString(m.PhoneNumberID), m.Channel, m.Direction, m.Status,
		NullBytes(m.SubjectEnc), NullBytes(m.SnippetEnc),
		NullString(m.MessageIDHdr), NullString(m.InReplyTo), m.Size, Bool(m.HasAttachments), Bool(m.Read), NullString(m.AuthResults),
		m.Source, NullString(m.ProviderID),
		m.ReceivedAt, NullInt(m.ForwardedAt), NullInt(m.HeldUntil), NullString(m.Error))
	if err != nil {
		return fmt.Errorf("store: insert message: %w", err)
	}
	return nil
}

// InsertMessageBlob stores the encrypted raw bytes of a message.
func InsertMessageBlob(ctx context.Context, q Querier, messageID string, rawEnc []byte) error {
	_, err := q.ExecContext(ctx, `INSERT INTO message_blob (message_id, raw_enc) VALUES (?,?)`, messageID, rawEnc)
	if err != nil {
		return fmt.Errorf("store: insert message blob: %w", err)
	}
	return nil
}

// GetMessage loads one message row.
func GetMessage(ctx context.Context, q Querier, id string) (*model.Message, error) {
	return scanMessage(q.QueryRowContext(ctx, `SELECT `+messageCols+` FROM message WHERE id=?`, id))
}

// GetMessageBlob returns the encrypted raw bytes, or sql.ErrNoRows when the
// blob was dropped (keep_copy off).
func GetMessageBlob(ctx context.Context, q Querier, messageID string) ([]byte, error) {
	var raw []byte
	if err := q.QueryRowContext(ctx, `SELECT raw_enc FROM message_blob WHERE message_id=?`, messageID).Scan(&raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// DeleteMessageBlob drops the raw bytes of a message, keeping the row.
func DeleteMessageBlob(ctx context.Context, q Querier, messageID string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM message_blob WHERE message_id=?`, messageID)
	return err
}

// DeleteMessage removes a message and, by cascade, its blob.
func DeleteMessage(ctx context.Context, q Querier, id string) error {
	res, err := q.ExecContext(ctx, `DELETE FROM message WHERE id=?`, id)
	if err != nil {
		return fmt.Errorf("store: delete message: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SetMessageRead flips the read flag.
func SetMessageRead(ctx context.Context, q Querier, id string, read bool) error {
	res, err := q.ExecContext(ctx, `UPDATE message SET read=? WHERE id=?`, Bool(read), id)
	if err != nil {
		return fmt.Errorf("store: set read: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SetMessageStatus updates status and error text; a non zero forwardedAt is
// also written.
func SetMessageStatus(ctx context.Context, q Querier, id, status, errText string, forwardedAt int64) error {
	_, err := q.ExecContext(ctx, `UPDATE message SET status=?, error=?, forwarded_at=COALESCE(?, forwarded_at), held_until=CASE WHEN ? = 'held' THEN held_until ELSE NULL END WHERE id=?`,
		status, NullString(errText), NullInt(forwardedAt), status, id)
	if err != nil {
		return fmt.Errorf("store: set message status: %w", err)
	}
	return nil
}

// MarkMessageForwarded is what the outbox worker calls when a forward is
// sent: status forwarded, forwarded_at stamped.
func MarkMessageForwarded(ctx context.Context, q Querier, id string, now int64) error {
	return SetMessageStatus(ctx, q, id, model.MessageForwarded, "", now)
}

// MessageFilter narrows ListMessages. Empty strings and false mean no
// filter. Cursor pagination uses (received_at, id) descending.
type MessageFilter struct {
	AliasIDs   []string // nil means any alias; an empty non nil slice matches nothing
	IdentityID string
	Channel    string
	Status     string
	Unread     bool
	Direction  string
	// BeforeAt and BeforeID are the cursor: rows strictly older than this
	// pair. BeforeAt 0 means from the newest.
	BeforeAt int64
	BeforeID string
	// SinceAt keeps rows received at or after this time (OTP window).
	SinceAt int64
	Limit   int
}

// ListMessages returns messages newest first according to the filter.
func ListMessages(ctx context.Context, q Querier, f MessageFilter) ([]model.Message, error) {
	where := []string{"1=1"}
	args := []any{}
	if f.AliasIDs != nil {
		if len(f.AliasIDs) == 0 {
			return nil, nil
		}
		ph := strings.Repeat("?,", len(f.AliasIDs))
		where = append(where, "m.alias_id IN ("+ph[:len(ph)-1]+")")
		for _, id := range f.AliasIDs {
			args = append(args, id)
		}
	}
	if f.IdentityID != "" {
		where = append(where, "m.alias_id IN (SELECT id FROM alias WHERE identity_id=?)")
		args = append(args, f.IdentityID)
	}
	if f.Channel != "" {
		where = append(where, "m.channel=?")
		args = append(args, f.Channel)
	}
	if f.Status != "" {
		where = append(where, "m.status=?")
		args = append(args, f.Status)
	}
	if f.Direction != "" {
		where = append(where, "m.direction=?")
		args = append(args, f.Direction)
	}
	if f.Unread {
		where = append(where, "m.read=0")
	}
	if f.BeforeAt > 0 {
		where = append(where, "(m.received_at < ? OR (m.received_at = ? AND m.id < ?))")
		args = append(args, f.BeforeAt, f.BeforeAt, f.BeforeID)
	}
	if f.SinceAt > 0 {
		where = append(where, "m.received_at >= ?")
		args = append(args, f.SinceAt)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	args = append(args, limit)
	rows, err := q.QueryContext(ctx, `SELECT `+prefixCols(messageCols, "m.")+` FROM message m WHERE `+strings.Join(where, " AND ")+
		` ORDER BY m.received_at DESC, m.id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list messages: %w", err)
	}
	defer rows.Close()
	var out []model.Message
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

func prefixCols(cols, prefix string) string {
	parts := strings.Split(cols, ",")
	for i, p := range parts {
		parts[i] = prefix + strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}

// ListHeldByContact returns the held messages of a contact, oldest first, so
// a release forwards them in arrival order.
func ListHeldByContact(ctx context.Context, q Querier, contactID string) ([]model.Message, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+messageCols+` FROM message WHERE contact_id=? AND status='held' ORDER BY received_at ASC, id ASC`, contactID)
	if err != nil {
		return nil, fmt.Errorf("store: list held: %w", err)
	}
	defer rows.Close()
	var out []model.Message
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

// DiscardHeldByContact marks every held message of a contact discarded and
// drops the blobs. It returns the number of messages affected.
func DiscardHeldByContact(ctx context.Context, q Querier, contactID string) (int64, error) {
	if _, err := q.ExecContext(ctx, `DELETE FROM message_blob WHERE message_id IN (SELECT id FROM message WHERE contact_id=? AND status='held')`, contactID); err != nil {
		return 0, fmt.Errorf("store: discard held blobs: %w", err)
	}
	res, err := q.ExecContext(ctx, `UPDATE message SET status='discarded', held_until=NULL WHERE contact_id=? AND status='held'`, contactID)
	if err != nil {
		return 0, fmt.Errorf("store: discard held: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ExpireHeld discards held messages whose held_until has passed (the
// held_expire job). It returns the number of messages affected.
func ExpireHeld(ctx context.Context, q Querier, now int64) (int64, error) {
	if _, err := q.ExecContext(ctx, `DELETE FROM message_blob WHERE message_id IN (SELECT id FROM message WHERE status='held' AND held_until IS NOT NULL AND held_until < ?)`, now); err != nil {
		return 0, fmt.Errorf("store: expire held blobs: %w", err)
	}
	res, err := q.ExecContext(ctx, `UPDATE message SET status='discarded', held_until=NULL WHERE status='held' AND held_until IS NOT NULL AND held_until < ?`, now)
	if err != nil {
		return 0, fmt.Errorf("store: expire held: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// CountUnread counts unread inbound messages, optionally for one alias.
func CountUnread(ctx context.Context, q Querier, aliasID string) (int, error) {
	var n int
	var err error
	if aliasID == "" {
		err = q.QueryRowContext(ctx, `SELECT count(*) FROM message WHERE read=0 AND direction='in'`).Scan(&n)
	} else {
		err = q.QueryRowContext(ctx, `SELECT count(*) FROM message WHERE read=0 AND direction='in' AND alias_id=?`, aliasID).Scan(&n)
	}
	return n, err
}
