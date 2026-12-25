package alias

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Defaults for alias creation when the request names no domain or
// destination. The Settings page can pin them (default_domain_id,
// default_destination_id); without those settings the fallbacks below make
// the documented setup flow work: add a domain, add and verify a
// destination, create an identity with email.

// DefaultDomain returns the domain new aliases use: the domain the
// default_domain_id setting points at, else the oldest domain. It returns
// sql.ErrNoRows (wrapped) when there is no domain at all.
func DefaultDomain(ctx context.Context, q store.Querier, settingID string) (*model.Domain, error) {
	if settingID != "" {
		d, err := store.GetDomain(ctx, q, settingID)
		if err == nil {
			return d, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	var id string
	err := q.QueryRowContext(ctx, `SELECT id FROM domain ORDER BY created_at, id LIMIT 1`).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("alias: no domain: %w", sql.ErrNoRows)
		}
		return nil, fmt.Errorf("alias: first domain: %w", err)
	}
	return store.GetDomain(ctx, q, id)
}

// DefaultDestination returns the destination new aliases forward to: the
// row the default_destination_id setting points at, else the row flagged
// is_default, else the only destination, else the only verified
// destination. It returns sql.ErrNoRows (wrapped) when nothing qualifies.
// The caller still checks verified_at, so an unverified default yields the
// precise destination_unverified error rather than "no default".
func DefaultDestination(ctx context.Context, q store.Querier, settingID string) (*model.Destination, error) {
	if settingID != "" {
		d, err := store.GetDestination(ctx, q, settingID)
		if err == nil {
			return d, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	list, err := store.ListDestinations(ctx, q)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].IsDefault {
			return &list[i], nil
		}
	}
	if len(list) == 1 {
		return &list[0], nil
	}
	var verified *model.Destination
	for i := range list {
		if list[i].VerifiedAt != 0 {
			if verified != nil {
				return nil, fmt.Errorf("alias: several verified destinations and no default: %w", sql.ErrNoRows)
			}
			verified = &list[i]
		}
	}
	if verified == nil {
		return nil, fmt.Errorf("alias: no destination: %w", sql.ErrNoRows)
	}
	return verified, nil
}
