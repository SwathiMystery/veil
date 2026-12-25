package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/SwathiMystery/veil/internal/model"
)

// Alias queries (mail core step). Every function takes a Querier so it runs
// inside or outside a transaction.

const aliasCols = `id, identity_id, domain_id, local_part, address, format, status, policy,
	forward, keep_copy, allow_extensions, destination_id, from_name_senc, cf_rule_id,
	backend_synced_at, backend_error, n_forwarded, n_blocked, n_held, n_replied, n_sent,
	last_inbound_at, last_outbound_at, created_at, updated_at, deleted_at, purge_after`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAlias(r rowScanner) (*model.Alias, error) {
	var a model.Alias
	var forward, keep, ext int64
	var cfRule, backendErr sql.NullString
	var synced, lastIn, lastOut, deleted, purge sql.NullInt64
	var fromNameB []byte
	err := r.Scan(&a.ID, &a.IdentityID, &a.DomainID, &a.LocalPart, &a.Address, &a.Format, &a.Status, &a.Policy,
		&forward, &keep, &ext, &a.DestinationID, &fromNameB, &cfRule,
		&synced, &backendErr, &a.NForwarded, &a.NBlocked, &a.NHeld, &a.NReplied, &a.NSent,
		&lastIn, &lastOut, &a.CreatedAt, &a.UpdatedAt, &deleted, &purge)
	if err != nil {
		return nil, err
	}
	a.Forward, a.KeepCopy, a.AllowExtensions = forward != 0, keep != 0, ext != 0
	a.FromNameSenc = fromNameB
	a.CFRuleID = Str(cfRule)
	a.BackendError = Str(backendErr)
	a.BackendSyncedAt = Int(synced)
	a.LastInboundAt = Int(lastIn)
	a.LastOutboundAt = Int(lastOut)
	a.DeletedAt = Int(deleted)
	a.PurgeAfter = Int(purge)
	return &a, nil
}

// InsertAlias inserts a new alias row. The caller sets ID, timestamps and
// every field; counters start at zero.
func InsertAlias(ctx context.Context, q Querier, a *model.Alias) error {
	_, err := q.ExecContext(ctx, `INSERT INTO alias (`+aliasCols+`) VALUES
		(?,?,?,?,?,?,?,?, ?,?,?,?,?,?, ?,?,?,?,?,?,?, ?,?,?,?,?,?)`,
		a.ID, a.IdentityID, a.DomainID, a.LocalPart, a.Address, a.Format, a.Status, a.Policy,
		Bool(a.Forward), Bool(a.KeepCopy), Bool(a.AllowExtensions), a.DestinationID, NullBytes(a.FromNameSenc), NullString(a.CFRuleID),
		NullInt(a.BackendSyncedAt), NullString(a.BackendError), a.NForwarded, a.NBlocked, a.NHeld, a.NReplied, a.NSent,
		NullInt(a.LastInboundAt), NullInt(a.LastOutboundAt), a.CreatedAt, a.UpdatedAt, NullInt(a.DeletedAt), NullInt(a.PurgeAfter))
	if err != nil {
		return fmt.Errorf("store: insert alias: %w", err)
	}
	return nil
}

// UpdateAlias rewrites every mutable column of an alias row (status, policy,
// flags, destination, display name, backend state, deletion marks,
// updated_at). Counters and last_* timestamps are left to the Bump helpers.
func UpdateAlias(ctx context.Context, q Querier, a *model.Alias) error {
	res, err := q.ExecContext(ctx, `UPDATE alias SET status=?, policy=?, forward=?, keep_copy=?, allow_extensions=?,
		destination_id=?, from_name_senc=?, cf_rule_id=?, backend_synced_at=?, backend_error=?,
		updated_at=?, deleted_at=?, purge_after=? WHERE id=?`,
		a.Status, a.Policy, Bool(a.Forward), Bool(a.KeepCopy), Bool(a.AllowExtensions),
		a.DestinationID, NullBytes(a.FromNameSenc), NullString(a.CFRuleID), NullInt(a.BackendSyncedAt), NullString(a.BackendError),
		a.UpdatedAt, NullInt(a.DeletedAt), NullInt(a.PurgeAfter), a.ID)
	if err != nil {
		return fmt.Errorf("store: update alias: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// GetAlias loads one alias by id.
func GetAlias(ctx context.Context, q Querier, id string) (*model.Alias, error) {
	return scanAlias(q.QueryRowContext(ctx, `SELECT `+aliasCols+` FROM alias WHERE id=?`, id))
}

// GetAliasByAddress loads one alias by its full lowercase address.
func GetAliasByAddress(ctx context.Context, q Querier, address string) (*model.Alias, error) {
	return scanAlias(q.QueryRowContext(ctx, `SELECT `+aliasCols+` FROM alias WHERE address=?`, strings.ToLower(address)))
}

// GetAliasByIdentity loads the newest non purged alias of an identity, or
// sql.ErrNoRows.
func GetAliasByIdentity(ctx context.Context, q Querier, identityID string) (*model.Alias, error) {
	return scanAlias(q.QueryRowContext(ctx, `SELECT `+aliasCols+` FROM alias WHERE identity_id=? ORDER BY created_at DESC LIMIT 1`, identityID))
}

// ListAliases returns aliases filtered by any of identity, status and domain
// (empty means no filter), newest first.
func ListAliases(ctx context.Context, q Querier, identityID, status, domainID string) ([]model.Alias, error) {
	where := []string{"1=1"}
	args := []any{}
	if identityID != "" {
		where = append(where, "identity_id=?")
		args = append(args, identityID)
	}
	if status != "" {
		where = append(where, "status=?")
		args = append(args, status)
	}
	if domainID != "" {
		where = append(where, "domain_id=?")
		args = append(args, domainID)
	}
	rows, err := q.QueryContext(ctx, `SELECT `+aliasCols+` FROM alias WHERE `+strings.Join(where, " AND ")+` ORDER BY created_at DESC`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list aliases: %w", err)
	}
	defer rows.Close()
	var out []model.Alias
	for rows.Next() {
		a, err := scanAlias(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan alias: %w", err)
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// AliasIDsByDestination lists the ids of the non deleted aliases that
// forward to a destination, oldest first (the re-push after Cloudflare
// verifies the address).
func AliasIDsByDestination(ctx context.Context, q Querier, destinationID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM alias WHERE destination_id=? AND status<>? ORDER BY created_at, id`,
		destinationID, model.AliasDeleted)
	if err != nil {
		return nil, fmt.Errorf("store: alias ids by destination: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("store: alias ids by destination: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// CountAliasesByDomain counts non purged aliases of a domain (any status).
func CountAliasesByDomain(ctx context.Context, q Querier, domainID string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM alias WHERE domain_id=?`, domainID).Scan(&n)
	return n, err
}

// Alias counter columns accepted by BumpAliasCounter.
const (
	AliasCounterForwarded = "n_forwarded"
	AliasCounterBlocked   = "n_blocked"
	AliasCounterHeld      = "n_held"
	AliasCounterReplied   = "n_replied"
	AliasCounterSent      = "n_sent"
)

// BumpAliasCounter increments one counter column and stamps last_inbound_at
// (inbound true) or last_outbound_at. column must be one of the
// AliasCounter constants.
func BumpAliasCounter(ctx context.Context, q Querier, id, column string, inbound bool, now int64) error {
	switch column {
	case AliasCounterForwarded, AliasCounterBlocked, AliasCounterHeld, AliasCounterReplied, AliasCounterSent:
	default:
		return fmt.Errorf("store: bad alias counter %q", column)
	}
	stamp := "last_outbound_at"
	if inbound {
		stamp = "last_inbound_at"
	}
	_, err := q.ExecContext(ctx, `UPDATE alias SET `+column+` = `+column+` + 1, `+stamp+` = ? WHERE id=?`, now, id)
	if err != nil {
		return fmt.Errorf("store: bump alias counter: %w", err)
	}
	return nil
}

// TouchAliasInbound stamps last_inbound_at without moving a counter (a
// delivered message that was stored and forwarded; n_forwarded moves when
// the outbox reports sent).
func TouchAliasInbound(ctx context.Context, q Querier, id string, now int64) error {
	_, err := q.ExecContext(ctx, `UPDATE alias SET last_inbound_at=? WHERE id=?`, now, id)
	return err
}

// IsBurned reports whether an address was burned by a purge and may never be
// reissued.
func IsBurned(ctx context.Context, q Querier, address string) (bool, error) {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM burned_address WHERE address=?`, strings.ToLower(address)).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// BurnAddress records an address as burned (idempotent).
func BurnAddress(ctx context.Context, q Querier, address string, now int64) error {
	_, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO burned_address (address, burned_at) VALUES (?,?)`, strings.ToLower(address), now)
	return err
}

// PurgeAlias burns the address and deletes the row (contacts and messages
// cascade). Used by the purge job and by the identity purge.
func PurgeAlias(ctx context.Context, q Querier, a *model.Alias, now int64) error {
	if err := BurnAddress(ctx, q, a.Address, now); err != nil {
		return fmt.Errorf("store: burn: %w", err)
	}
	if _, err := q.ExecContext(ctx, `DELETE FROM alias WHERE id=?`, a.ID); err != nil {
		return fmt.Errorf("store: purge alias: %w", err)
	}
	return nil
}

// ListAliasesToPurge returns deleted aliases whose purge_after has passed.
func ListAliasesToPurge(ctx context.Context, q Querier, now int64) ([]model.Alias, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+aliasCols+` FROM alias WHERE status='deleted' AND purge_after IS NOT NULL AND purge_after < ?`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Alias
	for rows.Next() {
		a, err := scanAlias(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}
