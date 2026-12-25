package store

// Queries for the audit_log table (auth step).

import (
	"context"
	"fmt"

	"github.com/SwathiMystery/veil/internal/model"
)

// InsertAudit appends one audit row and returns its id.
func InsertAudit(ctx context.Context, q Querier, at int64, actor, event, detail string) (int64, error) {
	res, err := q.ExecContext(ctx, `INSERT INTO audit_log (at, actor, event, detail) VALUES (?, ?, ?, ?)`,
		at, actor, event, NullString(detail))
	if err != nil {
		return 0, fmt.Errorf("store: insert audit: %w", err)
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// ListAudit returns up to limit rows with id below before (0 means from the
// newest), newest first.
func ListAudit(ctx context.Context, q Querier, limit int, before int64) ([]model.AuditEntry, error) {
	if limit < 1 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	query := `SELECT id, at, actor, event, COALESCE(detail, '') FROM audit_log`
	args := []any{}
	if before > 0 {
		query += ` WHERE id < ?`
		args = append(args, before)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list audit: %w", err)
	}
	defer rows.Close()
	var out []model.AuditEntry
	for rows.Next() {
		var e model.AuditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.Event, &e.Detail); err != nil {
			return nil, fmt.Errorf("store: list audit: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list audit: %w", err)
	}
	return out, nil
}

// PruneAudit deletes rows older than before (unix seconds) and returns how
// many were removed.
func PruneAudit(ctx context.Context, q Querier, before int64) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM audit_log WHERE at < ?`, before)
	if err != nil {
		return 0, fmt.Errorf("store: prune audit: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
