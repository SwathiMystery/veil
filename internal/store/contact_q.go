package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/SwathiMystery/veil/internal/model"
)

// Contact queries (mail core step).

const contactCols = `id, alias_id, address, name_enc, reverse_token, status, n_in, n_out,
	first_seen_at, last_inbound_at, last_outbound_at`

func scanContact(r rowScanner) (*model.Contact, error) {
	var c model.Contact
	var lastIn, lastOut sql.NullInt64
	err := r.Scan(&c.ID, &c.AliasID, &c.Address, &c.NameEnc, &c.ReverseToken, &c.Status, &c.NIn, &c.NOut,
		&c.FirstSeenAt, &lastIn, &lastOut)
	if err != nil {
		return nil, err
	}
	c.LastInboundAt = Int(lastIn)
	c.LastOutboundAt = Int(lastOut)
	return &c, nil
}

// InsertContact inserts a contact. The caller supplies ID, ReverseToken and
// FirstSeenAt.
func InsertContact(ctx context.Context, q Querier, c *model.Contact) error {
	_, err := q.ExecContext(ctx, `INSERT INTO contact (`+contactCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.AliasID, strings.ToLower(c.Address), NullBytes(c.NameEnc), c.ReverseToken, c.Status, c.NIn, c.NOut,
		c.FirstSeenAt, NullInt(c.LastInboundAt), NullInt(c.LastOutboundAt))
	if err != nil {
		return fmt.Errorf("store: insert contact: %w", err)
	}
	return nil
}

// UpdateContact rewrites name_enc and status.
func UpdateContact(ctx context.Context, q Querier, c *model.Contact) error {
	res, err := q.ExecContext(ctx, `UPDATE contact SET name_enc=?, status=? WHERE id=?`, NullBytes(c.NameEnc), c.Status, c.ID)
	if err != nil {
		return fmt.Errorf("store: update contact: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// GetContact loads a contact by id.
func GetContact(ctx context.Context, q Querier, id string) (*model.Contact, error) {
	return scanContact(q.QueryRowContext(ctx, `SELECT `+contactCols+` FROM contact WHERE id=?`, id))
}

// GetContactByToken loads a contact by its reverse alias token.
func GetContactByToken(ctx context.Context, q Querier, token string) (*model.Contact, error) {
	return scanContact(q.QueryRowContext(ctx, `SELECT `+contactCols+` FROM contact WHERE reverse_token=?`, strings.ToLower(token)))
}

// GetContactByAddress loads the contact of an alias for an external address.
func GetContactByAddress(ctx context.Context, q Querier, aliasID, address string) (*model.Contact, error) {
	return scanContact(q.QueryRowContext(ctx, `SELECT `+contactCols+` FROM contact WHERE alias_id=? AND address=?`, aliasID, strings.ToLower(address)))
}

// ListContacts returns the contacts of an alias, optionally filtered by
// status, most recently active first.
func ListContacts(ctx context.Context, q Querier, aliasID, status string) ([]model.Contact, error) {
	query := `SELECT ` + contactCols + ` FROM contact WHERE alias_id=?`
	args := []any{aliasID}
	if status != "" {
		query += ` AND status=?`
		args = append(args, status)
	}
	query += ` ORDER BY COALESCE(last_inbound_at, first_seen_at) DESC, id`
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list contacts: %w", err)
	}
	defer rows.Close()
	var out []model.Contact
	for rows.Next() {
		c, err := scanContact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// ListContactsByAlias returns every contact of an alias (all statuses) in
// insertion order; the reply builder uses it to unmask Cc entries.
func ListContactsByAlias(ctx context.Context, q Querier, aliasID string) ([]model.Contact, error) {
	return ListContacts(ctx, q, aliasID, "")
}

// DeleteContact removes a contact; its messages keep contact_id NULL.
func DeleteContact(ctx context.Context, q Querier, id string) error {
	res, err := q.ExecContext(ctx, `DELETE FROM contact WHERE id=?`, id)
	if err != nil {
		return fmt.Errorf("store: delete contact: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// BumpContactIn increments n_in and stamps last_inbound_at.
func BumpContactIn(ctx context.Context, q Querier, id string, now int64) error {
	_, err := q.ExecContext(ctx, `UPDATE contact SET n_in = n_in + 1, last_inbound_at=? WHERE id=?`, now, id)
	return err
}

// BumpContactOut increments n_out and stamps last_outbound_at.
func BumpContactOut(ctx context.Context, q Querier, id string, now int64) error {
	_, err := q.ExecContext(ctx, `UPDATE contact SET n_out = n_out + 1, last_outbound_at=? WHERE id=?`, now, id)
	return err
}

// SetContactStatus updates only the status.
func SetContactStatus(ctx context.Context, q Querier, id, status string) error {
	res, err := q.ExecContext(ctx, `UPDATE contact SET status=? WHERE id=?`, status, id)
	if err != nil {
		return fmt.Errorf("store: set contact status: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// PendingRequest is one pending contact with its held message statistics.
type PendingRequest struct {
	Contact       model.Contact
	HeldCount     int
	LatestMessage string // message id of the latest held message, "" when none
	LatestAt      int64
}

// ListPendingRequests returns pending contacts of non deleted aliases that
// have at least one held message, with their held counts, latest first. A
// pending contact on an unrestricted alias is not a request.
func ListPendingRequests(ctx context.Context, q Querier) ([]PendingRequest, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+prefixCols(contactCols, "contact.")+`,
		(SELECT count(*) FROM message m WHERE m.contact_id = contact.id AND m.status='held'),
		COALESCE((SELECT m.id FROM message m WHERE m.contact_id = contact.id AND m.status='held' ORDER BY m.received_at DESC LIMIT 1), ''),
		COALESCE((SELECT m.received_at FROM message m WHERE m.contact_id = contact.id AND m.status='held' ORDER BY m.received_at DESC LIMIT 1), 0)
		FROM contact
		JOIN alias a ON a.id = contact.alias_id
		WHERE contact.status='pending' AND a.status <> 'deleted'
		  AND EXISTS (SELECT 1 FROM message m WHERE m.contact_id = contact.id AND m.status='held')
		ORDER BY COALESCE(contact.last_inbound_at, contact.first_seen_at) DESC`)
	if err != nil {
		return nil, fmt.Errorf("store: list requests: %w", err)
	}
	defer rows.Close()
	var out []PendingRequest
	for rows.Next() {
		var pr PendingRequest
		var lastIn, lastOut sql.NullInt64
		c := &pr.Contact
		if err := rows.Scan(&c.ID, &c.AliasID, &c.Address, &c.NameEnc, &c.ReverseToken, &c.Status, &c.NIn, &c.NOut,
			&c.FirstSeenAt, &lastIn, &lastOut, &pr.HeldCount, &pr.LatestMessage, &pr.LatestAt); err != nil {
			return nil, err
		}
		c.LastInboundAt = Int(lastIn)
		c.LastOutboundAt = Int(lastOut)
		out = append(out, pr)
	}
	return out, rows.Err()
}
