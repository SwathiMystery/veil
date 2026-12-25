package mail

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Private read helpers that have no exact store equivalent. Domain,
// destination and outbox rows are read through package store (GetDomain,
// GetDomainByHost, GetDestination, ListDestinations, GetOutbox) so there is
// one column list per table.

// verifiedDestinationAddresses returns the normalized addresses of verified
// email destinations.
func verifiedDestinationAddresses(ds []model.Destination) []string {
	var out []string
	for _, d := range ds {
		if d.VerifiedAt != 0 && d.Kind == model.DestinationEmail {
			if n := NormalizeAddress(d.Address); n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

// identityState returns whether the identity exists and whether it is soft
// deleted, plus its encrypted label.
func identityState(ctx context.Context, q store.Querier, id string) (exists, deleted bool, labelEnc []byte, err error) {
	var deletedAt sql.NullInt64
	err = q.QueryRowContext(ctx, `SELECT deleted_at, label_enc FROM identity WHERE id=?`, id).Scan(&deletedAt, &labelEnc)
	if err == sql.ErrNoRows {
		return false, false, nil, nil
	}
	if err != nil {
		return false, false, nil, err
	}
	return true, deletedAt.Valid && deletedAt.Int64 != 0, labelEnc, nil
}

// insertIdentity writes the minimal identity row the catch-all creates
// (label and empty sites, M class while locked).
func insertIdentity(ctx context.Context, q store.Querier, id string, labelEnc, sitesEnc []byte, now int64) error {
	_, err := q.ExecContext(ctx, `INSERT INTO identity (id, label_enc, sites_enc, favorite, is_default, created_at, updated_at) VALUES (?,?,?,0,0,?,?)`,
		id, labelEnc, sitesEnc, now, now)
	if err != nil {
		return fmt.Errorf("mail: insert identity: %w", err)
	}
	return nil
}

// outboxState reads the latest outbox row of a message for the detail view.
func outboxState(ctx context.Context, q store.Querier, messageID string) (*model.OutboxState, error) {
	var status string
	var lastErr sql.NullString
	err := q.QueryRowContext(ctx, `SELECT status, last_error FROM outbox WHERE message_id=? ORDER BY created_at DESC LIMIT 1`, messageID).Scan(&status, &lastErr)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &model.OutboxState{Status: status, LastError: store.Str(lastErr)}, nil
}
