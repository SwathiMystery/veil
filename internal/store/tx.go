package store

import (
	"context"
	"database/sql"
	"fmt"
)

// Querier is the subset of database/sql shared by *sql.DB, *sql.Tx and
// *sql.Conn. Query functions in the per area files take a Querier so they
// run inside or outside a transaction.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

var (
	_ Querier = (*sql.DB)(nil)
	_ Querier = (*sql.Tx)(nil)
	_ Querier = (*sql.Conn)(nil)
)

// Tx runs fn inside a write transaction opened with BEGIN IMMEDIATE (the
// pool's _txlock) and commits when fn returns nil, otherwise rolls back and
// returns fn's error. Keep transactions short: one writer at a time.
func (s *Store) Tx(ctx context.Context, fn func(tx *sql.Tx) error) (err error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	if err := fn(tx); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil && rbErr != sql.ErrTxDone {
			return fmt.Errorf("%w (rollback: %v)", err, rbErr)
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit: %w", err)
	}
	return nil
}

// ReadTx runs fn inside a deferred read only transaction (plain BEGIN, so
// it never takes the write lock) for multi statement consistent reads.
func (s *Store) ReadTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("store: begin read: %w", err)
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Null helpers for the model convention that zero means SQL NULL. Use them
// as insert arguments for nullable columns and the typed Scan helpers below
// when reading.

// NullString returns nil for "" and s otherwise.
func NullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// NullInt returns nil for 0 and v otherwise.
func NullInt(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// NullBytes returns nil for an empty slice and b otherwise.
func NullBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// Bool returns 1 or 0 for INTEGER flag columns.
func Bool(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// Str unwraps a nullable string scan.
func Str(ns sql.NullString) string {
	if ns.Valid {
		return ns.String
	}
	return ""
}

// Int unwraps a nullable integer scan.
func Int(ni sql.NullInt64) int64 {
	if ni.Valid {
		return ni.Int64
	}
	return 0
}
