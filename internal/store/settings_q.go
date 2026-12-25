package store

// Queries for the setting (plaintext preferences) and secret (S class)
// tables, owned by the vault and identity step. The Settings service in
// package identity adds defaults, validation and the vault work.

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/SwathiMystery/veil/internal/model"
)

// GetSetting returns the stored value and whether the key exists.
func GetSetting(ctx context.Context, q Querier, key string) (string, bool, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM setting WHERE key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: get setting: %w", err)
	}
	return v, true, nil
}

// AllSettings returns every stored key and value (no defaults).
func AllSettings(ctx context.Context, q Querier) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT key, value FROM setting`)
	if err != nil {
		return nil, fmt.Errorf("store: all settings: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("store: all settings: %w", err)
		}
		out[k] = v
	}
	return out, rows.Err()
}

// SetSetting inserts or replaces one setting.
func SetSetting(ctx context.Context, q Querier, key, value string) error {
	_, err := q.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	if err != nil {
		return fmt.Errorf("store: set setting: %w", err)
	}
	return nil
}

// DeleteSetting removes a key so its default applies again.
func DeleteSetting(ctx context.Context, q Querier, key string) error {
	if _, err := q.ExecContext(ctx, `DELETE FROM setting WHERE key = ?`, key); err != nil {
		return fmt.Errorf("store: delete setting: %w", err)
	}
	return nil
}

// ListSecrets returns every secret row including its blob, ordered by key.
func ListSecrets(ctx context.Context, q Querier) ([]model.Secret, error) {
	rows, err := q.QueryContext(ctx, `SELECT key, value_senc, updated_at FROM secret ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("store: list secrets: %w", err)
	}
	defer rows.Close()
	var out []model.Secret
	for rows.Next() {
		var s model.Secret
		if err := rows.Scan(&s.Key, &s.ValueSenc, &s.UpdatedAt); err != nil {
			return nil, fmt.Errorf("store: list secrets: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetSecret returns one secret row; sql.ErrNoRows when unset.
func GetSecret(ctx context.Context, q Querier, key string) (*model.Secret, error) {
	var s model.Secret
	err := q.QueryRowContext(ctx, `SELECT key, value_senc, updated_at FROM secret WHERE key = ?`, key).Scan(&s.Key, &s.ValueSenc, &s.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("store: get secret: %w", err)
	}
	return &s, nil
}

// PutSecret inserts or replaces a secret blob.
func PutSecret(ctx context.Context, q Querier, key string, blob []byte, now int64) error {
	_, err := q.ExecContext(ctx, `INSERT INTO secret (key, value_senc, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value_senc = excluded.value_senc, updated_at = excluded.updated_at`, key, blob, now)
	if err != nil {
		return fmt.Errorf("store: put secret: %w", err)
	}
	return nil
}

// DeleteSecret removes a secret; deleting an unset key is not an error.
func DeleteSecret(ctx context.Context, q Querier, key string) error {
	if _, err := q.ExecContext(ctx, `DELETE FROM secret WHERE key = ?`, key); err != nil {
		return fmt.Errorf("store: delete secret: %w", err)
	}
	return nil
}
