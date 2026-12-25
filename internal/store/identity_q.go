package store

// Queries for the identity and custom_field tables (section 5), owned by
// the vault and identity step. Every function takes a Querier so it runs
// inside or outside a transaction. Encrypted columns are passed and returned
// as blobs; the identity service does the vault work.

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/SwathiMystery/veil/internal/model"
)

const identityCols = `id, label_enc, sites_enc, username_enc, password_enc, password_history_enc, totp_enc, notes_enc,
	favorite, is_default, created_at, updated_at, deleted_at, purge_after`

func scanIdentity(row interface{ Scan(...any) error }) (*model.Identity, error) {
	var (
		it                  model.Identity
		fav, def            int64
		deletedAt, purgeAft sql.NullInt64
	)
	err := row.Scan(&it.ID, &it.LabelEnc, &it.SitesEnc, &it.UsernameEnc, &it.PasswordEnc, &it.PasswordHistoryEnc,
		&it.TOTPEnc, &it.NotesEnc, &fav, &def, &it.CreatedAt, &it.UpdatedAt, &deletedAt, &purgeAft)
	if err != nil {
		return nil, err
	}
	it.Favorite, it.IsDefault = fav == 1, def == 1
	it.DeletedAt, it.PurgeAfter = Int(deletedAt), Int(purgeAft)
	return &it, nil
}

// InsertIdentity inserts a complete identity row (the id is set by the
// caller because the AAD needs it before encryption).
func InsertIdentity(ctx context.Context, q Querier, it *model.Identity) error {
	_, err := q.ExecContext(ctx, `INSERT INTO identity (`+identityCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		it.ID, it.LabelEnc, it.SitesEnc, NullBytes(it.UsernameEnc), NullBytes(it.PasswordEnc), NullBytes(it.PasswordHistoryEnc),
		NullBytes(it.TOTPEnc), NullBytes(it.NotesEnc), Bool(it.Favorite), Bool(it.IsDefault), it.CreatedAt, it.UpdatedAt,
		NullInt(it.DeletedAt), NullInt(it.PurgeAfter))
	if err != nil {
		return fmt.Errorf("store: insert identity: %w", err)
	}
	return nil
}

// GetIdentity returns one identity, deleted or not; sql.ErrNoRows when
// missing.
func GetIdentity(ctx context.Context, q Querier, id string) (*model.Identity, error) {
	it, err := scanIdentity(q.QueryRowContext(ctx, `SELECT `+identityCols+` FROM identity WHERE id = ?`, id))
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, err
		}
		return nil, fmt.Errorf("store: get identity: %w", err)
	}
	return it, nil
}

// ListIdentities returns live identities (deleted false) or the trash
// (deleted true), newest first then by id for a stable order. Filtering on
// encrypted fields happens in the service after decryption.
func ListIdentities(ctx context.Context, q Querier, deleted bool) ([]model.Identity, error) {
	where := "deleted_at IS NULL"
	if deleted {
		where = "deleted_at IS NOT NULL"
	}
	rows, err := q.QueryContext(ctx, `SELECT `+identityCols+` FROM identity WHERE `+where+` ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("store: list identities: %w", err)
	}
	defer rows.Close()
	var out []model.Identity
	for rows.Next() {
		it, err := scanIdentity(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list identities: %w", err)
		}
		out = append(out, *it)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list identities: %w", err)
	}
	return out, nil
}

// UpdateIdentity writes every mutable column of it (the encrypted blobs,
// flags and updated_at). deleted_at and purge_after are left to the soft
// delete functions.
func UpdateIdentity(ctx context.Context, q Querier, it *model.Identity) error {
	res, err := q.ExecContext(ctx, `UPDATE identity SET label_enc = ?, sites_enc = ?, username_enc = ?, password_enc = ?,
		password_history_enc = ?, totp_enc = ?, notes_enc = ?, favorite = ?, is_default = ?, updated_at = ? WHERE id = ?`,
		it.LabelEnc, it.SitesEnc, NullBytes(it.UsernameEnc), NullBytes(it.PasswordEnc), NullBytes(it.PasswordHistoryEnc),
		NullBytes(it.TOTPEnc), NullBytes(it.NotesEnc), Bool(it.Favorite), Bool(it.IsDefault), it.UpdatedAt, it.ID)
	if err != nil {
		return fmt.Errorf("store: update identity: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ClearDefaultIdentity unsets is_default everywhere so a new default can be
// set without hitting the partial unique index.
func ClearDefaultIdentity(ctx context.Context, q Querier) error {
	if _, err := q.ExecContext(ctx, `UPDATE identity SET is_default = 0 WHERE is_default = 1`); err != nil {
		return fmt.Errorf("store: clear default identity: %w", err)
	}
	return nil
}

// SoftDeleteIdentity sets deleted_at and purge_after and drops the default
// flag (a deleted identity cannot be the pinned default).
func SoftDeleteIdentity(ctx context.Context, q Querier, id string, now, purgeAfter int64) error {
	res, err := q.ExecContext(ctx, `UPDATE identity SET deleted_at = ?, purge_after = ?, is_default = 0, updated_at = ?
		WHERE id = ? AND deleted_at IS NULL`, now, purgeAfter, now, id)
	if err != nil {
		return fmt.Errorf("store: soft delete identity: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// RestoreIdentity clears deleted_at and purge_after.
func RestoreIdentity(ctx context.Context, q Querier, id string, now int64) error {
	res, err := q.ExecContext(ctx, `UPDATE identity SET deleted_at = NULL, purge_after = NULL, updated_at = ?
		WHERE id = ? AND deleted_at IS NOT NULL`, now, id)
	if err != nil {
		return fmt.Errorf("store: restore identity: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// BurnIdentityAliases records every alias address of the identity in
// burned_address so it is never reissued. Call it before DeleteIdentity.
func BurnIdentityAliases(ctx context.Context, q Querier, identityID string, now int64) error {
	_, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO burned_address (address, burned_at)
		SELECT address, ? FROM alias WHERE identity_id = ?`, now, identityID)
	if err != nil {
		return fmt.Errorf("store: burn aliases: %w", err)
	}
	return nil
}

// DeleteIdentity removes the row; custom_field and alias rows cascade.
func DeleteIdentity(ctx context.Context, q Querier, id string) error {
	res, err := q.ExecContext(ctx, `DELETE FROM identity WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete identity: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// IdentitiesDueForPurge lists soft deleted identities whose purge_after has
// passed (the purge job).
func IdentitiesDueForPurge(ctx context.Context, q Querier, now int64) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM identity WHERE deleted_at IS NOT NULL AND purge_after IS NOT NULL AND purge_after < ?`, now)
	if err != nil {
		return nil, fmt.Errorf("store: purge due: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("store: purge due: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// IdentityAliasRef returns the alias summary nested in identity views: the
// identity's alias with its domain backend, preferring a live alias over a
// deleted one. nil, nil when the identity has no alias.
func IdentityAliasRef(ctx context.Context, q Querier, identityID string) (*model.AliasRef, error) {
	var (
		ref model.AliasRef
		fwd int64
	)
	err := q.QueryRowContext(ctx, `SELECT a.id, a.address, a.status, a.policy, a.forward, d.backend
		FROM alias a JOIN domain d ON d.id = a.domain_id
		WHERE a.identity_id = ?
		ORDER BY CASE a.status WHEN 'deleted' THEN 1 ELSE 0 END, a.created_at DESC, a.id LIMIT 1`, identityID).
		Scan(&ref.ID, &ref.Address, &ref.Status, &ref.Policy, &fwd, &ref.DomainBackend)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: identity alias: %w", err)
	}
	ref.Forward = fwd == 1
	return &ref, nil
}

// IdentityAliasRefs loads the alias summaries of many identities in one
// query, keyed by identity id (the list route).
func IdentityAliasRefs(ctx context.Context, q Querier) (map[string]*model.AliasRef, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.identity_id, a.id, a.address, a.status, a.policy, a.forward, d.backend
		FROM alias a JOIN domain d ON d.id = a.domain_id
		ORDER BY a.identity_id, CASE a.status WHEN 'deleted' THEN 1 ELSE 0 END, a.created_at DESC, a.id`)
	if err != nil {
		return nil, fmt.Errorf("store: identity aliases: %w", err)
	}
	defer rows.Close()
	out := map[string]*model.AliasRef{}
	for rows.Next() {
		var (
			idID string
			ref  model.AliasRef
			fwd  int64
		)
		if err := rows.Scan(&idID, &ref.ID, &ref.Address, &ref.Status, &ref.Policy, &fwd, &ref.DomainBackend); err != nil {
			return nil, fmt.Errorf("store: identity aliases: %w", err)
		}
		if _, seen := out[idID]; seen {
			continue // the first row per identity is the preferred one
		}
		ref.Forward = fwd == 1
		r := ref
		out[idID] = &r
	}
	return out, rows.Err()
}

// Custom fields.

const fieldCols = `id, identity_id, position, kind, label_enc, value_enc, sensitive, created_at, updated_at`

func scanField(row interface{ Scan(...any) error }) (*model.CustomField, error) {
	var (
		f    model.CustomField
		sens int64
	)
	if err := row.Scan(&f.ID, &f.IdentityID, &f.Position, &f.Kind, &f.LabelEnc, &f.ValueEnc, &sens, &f.CreatedAt, &f.UpdatedAt); err != nil {
		return nil, err
	}
	f.Sensitive = sens == 1
	return &f, nil
}

// InsertField inserts a custom field row.
func InsertField(ctx context.Context, q Querier, f *model.CustomField) error {
	_, err := q.ExecContext(ctx, `INSERT INTO custom_field (`+fieldCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ID, f.IdentityID, f.Position, f.Kind, f.LabelEnc, f.ValueEnc, Bool(f.Sensitive), f.CreatedAt, f.UpdatedAt)
	if err != nil {
		return fmt.Errorf("store: insert field: %w", err)
	}
	return nil
}

// GetField returns one custom field; sql.ErrNoRows when missing.
func GetField(ctx context.Context, q Querier, id string) (*model.CustomField, error) {
	f, err := scanField(q.QueryRowContext(ctx, `SELECT `+fieldCols+` FROM custom_field WHERE id = ?`, id))
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, err
		}
		return nil, fmt.Errorf("store: get field: %w", err)
	}
	return f, nil
}

// ListFields returns the identity's fields by position then creation.
func ListFields(ctx context.Context, q Querier, identityID string) ([]model.CustomField, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+fieldCols+` FROM custom_field WHERE identity_id = ? ORDER BY position, created_at, id`, identityID)
	if err != nil {
		return nil, fmt.Errorf("store: list fields: %w", err)
	}
	defer rows.Close()
	var out []model.CustomField
	for rows.Next() {
		f, err := scanField(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list fields: %w", err)
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

// NextFieldPosition returns max(position) + 1 for the identity (0 when it
// has no fields).
func NextFieldPosition(ctx context.Context, q Querier, identityID string) (int64, error) {
	var pos sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT MAX(position) FROM custom_field WHERE identity_id = ?`, identityID).Scan(&pos); err != nil {
		return 0, fmt.Errorf("store: field position: %w", err)
	}
	if !pos.Valid {
		return 0, nil
	}
	return pos.Int64 + 1, nil
}

// UpdateField writes the mutable columns of a custom field.
func UpdateField(ctx context.Context, q Querier, f *model.CustomField) error {
	res, err := q.ExecContext(ctx, `UPDATE custom_field SET position = ?, label_enc = ?, value_enc = ?, sensitive = ?, updated_at = ? WHERE id = ?`,
		f.Position, f.LabelEnc, f.ValueEnc, Bool(f.Sensitive), f.UpdatedAt, f.ID)
	if err != nil {
		return fmt.Errorf("store: update field: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteField removes one custom field.
func DeleteField(ctx context.Context, q Querier, id string) error {
	res, err := q.ExecContext(ctx, `DELETE FROM custom_field WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete field: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}
