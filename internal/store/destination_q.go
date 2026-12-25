package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/SwathiMystery/veil/internal/model"
)

// Destination queries (backends and DNS step).

const destinationCols = `id, kind, address, verified_at, verify_code_hmac, verify_expires_at, verify_attempts,
	cf_address_id, cf_verified_at, cf_poll_until, is_default, hard_bounces, unhealthy_at, created_at`

func scanDestination(row interface{ Scan(...any) error }) (*model.Destination, error) {
	var (
		d                                              model.Destination
		verifiedAt, expiresAt, cfVerifiedAt, pollUntil sql.NullInt64
		unhealthyAt                                    sql.NullInt64
		cfAddress                                      sql.NullString
		isDefault                                      int64
		codeHMAC                                       []byte
	)
	err := row.Scan(&d.ID, &d.Kind, &d.Address, &verifiedAt, &codeHMAC, &expiresAt, &d.VerifyAttempts,
		&cfAddress, &cfVerifiedAt, &pollUntil, &isDefault, &d.HardBounces, &unhealthyAt, &d.CreatedAt)
	if err != nil {
		return nil, err
	}
	d.VerifiedAt = Int(verifiedAt)
	d.VerifyCodeHMAC = codeHMAC
	d.VerifyExpiresAt = Int(expiresAt)
	d.CFAddressID = Str(cfAddress)
	d.CFVerifiedAt = Int(cfVerifiedAt)
	d.CFPollUntil = Int(pollUntil)
	d.IsDefault = isDefault != 0
	d.UnhealthyAt = Int(unhealthyAt)
	return &d, nil
}

// InsertDestination writes a new destination row. Address must already be
// lowercase (email) or E.164 (phone). A duplicate address fails with a
// constraint error (IsUnique).
func InsertDestination(ctx context.Context, q Querier, d *model.Destination) error {
	if d.CreatedAt == 0 {
		d.CreatedAt = Now()
	}
	_, err := q.ExecContext(ctx, `INSERT INTO destination (`+destinationCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.Kind, d.Address, NullInt(d.VerifiedAt), NullBytes(d.VerifyCodeHMAC), NullInt(d.VerifyExpiresAt),
		d.VerifyAttempts, NullString(d.CFAddressID), NullInt(d.CFVerifiedAt), NullInt(d.CFPollUntil),
		Bool(d.IsDefault), d.HardBounces, NullInt(d.UnhealthyAt), d.CreatedAt)
	if err != nil {
		return fmt.Errorf("store: insert destination: %w", err)
	}
	return nil
}

// GetDestination loads one destination by id (sql.ErrNoRows when missing).
func GetDestination(ctx context.Context, q Querier, id string) (*model.Destination, error) {
	d, err := scanDestination(q.QueryRowContext(ctx, `SELECT `+destinationCols+` FROM destination WHERE id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, fmt.Errorf("store: get destination: %w", err)
	}
	return d, nil
}

// GetDestinationByAddress loads one destination by its address.
func GetDestinationByAddress(ctx context.Context, q Querier, address string) (*model.Destination, error) {
	d, err := scanDestination(q.QueryRowContext(ctx, `SELECT `+destinationCols+` FROM destination WHERE address = ?`, address))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, fmt.Errorf("store: get destination by address: %w", err)
	}
	return d, nil
}

// ListDestinations returns every destination, default first, then by
// creation time.
func ListDestinations(ctx context.Context, q Querier) ([]model.Destination, error) {
	return queryDestinations(ctx, q, `SELECT `+destinationCols+` FROM destination ORDER BY is_default DESC, created_at, id`)
}

// DestinationsPendingCFPoll lists destinations with a Cloudflare address
// that is not yet verified and whose poll window has not ended.
func DestinationsPendingCFPoll(ctx context.Context, q Querier, now int64) ([]model.Destination, error) {
	return queryDestinations(ctx, q, `SELECT `+destinationCols+` FROM destination
		WHERE cf_address_id IS NOT NULL AND cf_verified_at IS NULL AND cf_poll_until IS NOT NULL AND cf_poll_until > ?
		ORDER BY created_at, id`, now)
}

func queryDestinations(ctx context.Context, q Querier, query string, args ...any) ([]model.Destination, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list destinations: %w", err)
	}
	defer rows.Close()
	var out []model.Destination
	for rows.Next() {
		d, err := scanDestination(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list destinations: %w", err)
		}
		out = append(out, *d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list destinations: %w", err)
	}
	return out, nil
}

// SetDestinationVerifyCode stores a fresh code HMAC with its expiry and
// resets the attempt counter.
func SetDestinationVerifyCode(ctx context.Context, q Querier, id string, codeHMAC []byte, expiresAt int64) error {
	res, err := q.ExecContext(ctx, `UPDATE destination SET verify_code_hmac = ?, verify_expires_at = ?, verify_attempts = 0
		WHERE id = ?`, NullBytes(codeHMAC), NullInt(expiresAt), id)
	if err != nil {
		return fmt.Errorf("store: set destination verify code: %w", err)
	}
	return oneRow(res, "destination")
}

// IncDestinationVerifyAttempts adds one failed attempt and returns the new
// count. At five the code is burned (cleared) so a new one must be issued.
func IncDestinationVerifyAttempts(ctx context.Context, q Querier, id string, burnAt int64) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE destination SET verify_attempts = verify_attempts + 1 WHERE id = ?`, id)
	if err != nil {
		return 0, fmt.Errorf("store: inc destination attempts: %w", err)
	}
	if err := oneRow(res, "destination"); err != nil {
		return 0, err
	}
	var n int64
	if err := q.QueryRowContext(ctx, `SELECT verify_attempts FROM destination WHERE id = ?`, id).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: read destination attempts: %w", err)
	}
	if burnAt > 0 && n >= burnAt {
		if _, err := q.ExecContext(ctx, `UPDATE destination SET verify_code_hmac = NULL, verify_expires_at = NULL WHERE id = ?`, id); err != nil {
			return n, fmt.Errorf("store: burn destination code: %w", err)
		}
	}
	return n, nil
}

// MarkDestinationVerified sets verified_at (veil's own proof) and clears the
// pending code. When cf is true cf_verified_at is set as well and polling
// stops.
func MarkDestinationVerified(ctx context.Context, q Querier, id string, at int64, cf bool) error {
	var res sql.Result
	var err error
	if cf {
		res, err = q.ExecContext(ctx, `UPDATE destination SET verified_at = COALESCE(verified_at, ?), cf_verified_at = ?,
			cf_poll_until = NULL, verify_code_hmac = NULL, verify_expires_at = NULL WHERE id = ?`, at, at, id)
	} else {
		res, err = q.ExecContext(ctx, `UPDATE destination SET verified_at = ?, verify_code_hmac = NULL,
			verify_expires_at = NULL WHERE id = ?`, at, id)
	}
	if err != nil {
		return fmt.Errorf("store: mark destination verified: %w", err)
	}
	return oneRow(res, "destination")
}

// SetDestinationCF stores the Cloudflare address id and the poll deadline
// (now + 24 h on create and resend). An empty id clears both.
func SetDestinationCF(ctx context.Context, q Querier, id, cfAddressID string, pollUntil int64) error {
	res, err := q.ExecContext(ctx, `UPDATE destination SET cf_address_id = ?, cf_poll_until = ?, cf_verified_at = NULL
		WHERE id = ?`, NullString(cfAddressID), NullInt(pollUntil), id)
	if err != nil {
		return fmt.Errorf("store: set destination cf: %w", err)
	}
	return oneRow(res, "destination")
}

// ClearDestinationCFPoll stops polling without touching the address id
// (the 24 h window ended; the UI shows "verification expired, resend").
func ClearDestinationCFPoll(ctx context.Context, q Querier, id string) error {
	res, err := q.ExecContext(ctx, `UPDATE destination SET cf_poll_until = NULL WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: clear destination poll: %w", err)
	}
	return oneRow(res, "destination")
}

// SetDefaultDestination marks one destination as default and clears the flag
// on every other row. Run it inside Tx.
func SetDefaultDestination(ctx context.Context, q Querier, id string) error {
	if _, err := q.ExecContext(ctx, `UPDATE destination SET is_default = 0 WHERE is_default = 1 AND id <> ?`, id); err != nil {
		return fmt.Errorf("store: clear default destination: %w", err)
	}
	res, err := q.ExecContext(ctx, `UPDATE destination SET is_default = 1 WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: set default destination: %w", err)
	}
	return oneRow(res, "destination")
}

// Bounce health (hard_bounces, unhealthy_at) is maintained by the egress
// step in outbox_q.go: RecordDestinationHardBounce and MarkDestinationHealthy.

// CountDestinationAliases counts alias rows forwarding to a destination.
// Purged aliases have no row, so any count blocks DELETE (409 in_use).
func CountDestinationAliases(ctx context.Context, q Querier, destinationID string) (int64, error) {
	var n int64
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM alias WHERE destination_id = ?`, destinationID).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count destination aliases: %w", err)
	}
	return n, nil
}

// DeleteDestination removes the row. The alias foreign key rejects the
// delete while aliases reference it.
func DeleteDestination(ctx context.Context, q Querier, id string) error {
	res, err := q.ExecContext(ctx, `DELETE FROM destination WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete destination: %w", err)
	}
	return oneRow(res, "destination")
}
