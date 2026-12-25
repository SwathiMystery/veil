// Package store opens the SQLite database of docs/SPEC.md section 5 with the
// required pragmas, applies the embedded migrations and offers small
// transaction helpers. Per area query files (identity_q.go, alias_q.go and so
// on) are owned by the feature steps and live in this package as methods on
// *Store or functions taking a Querier.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"modernc.org/sqlite"
)

// DBFile is the database file name inside the data directory.
const DBFile = "veil.db"

// Store is one SQLite database. DB is a single connection pool: every write
// transaction begins with BEGIN IMMEDIATE (see Tx), reads use the pool
// directly or ReadTx.
type Store struct {
	DB   *sql.DB
	Path string
}

// DSN builds the modernc.org/sqlite data source name for path with the
// pragmas of section 5: WAL, foreign_keys, secure_delete, busy_timeout 5000,
// synchronous NORMAL, and _txlock=immediate so BeginTx takes the write lock
// up front.
func DSN(path string) string {
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(ON)")
	q.Add("_pragma", "secure_delete(ON)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Set("_txlock", "immediate")
	return path + "?" + q.Encode()
}

// Open creates the file with mode 0600 when missing (tightening it when it
// exists), opens the pool, verifies the pragmas took effect and runs pending
// migrations. The parent directory is created with mode 0700.
func Open(ctx context.Context, path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("store: empty path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("store: data dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("store: create %s: %w", path, err)
	}
	f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, fmt.Errorf("store: chmod %s: %w", path, err)
	}
	db, err := sql.Open("sqlite", DSN(path))
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	db.SetConnMaxLifetime(0)
	s := &Store{DB: db, Path: path}
	if err := s.checkPragmas(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := s.Migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// OpenDir opens <dir>/veil.db.
func OpenDir(ctx context.Context, dir string) (*Store, error) {
	return Open(ctx, filepath.Join(dir, DBFile))
}

func (s *Store) checkPragmas(ctx context.Context) error {
	var mode string
	if err := s.DB.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return fmt.Errorf("store: journal_mode: %w", err)
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("store: journal_mode is %q, want wal", mode)
	}
	var fk int
	if err := s.DB.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		return fmt.Errorf("store: foreign_keys: %w", err)
	}
	if fk != 1 {
		return errors.New("store: foreign_keys pragma did not apply")
	}
	return nil
}

// Close closes the pool.
func (s *Store) Close() error {
	if s == nil || s.DB == nil {
		return nil
	}
	return s.DB.Close()
}

// Optimize runs PRAGMA optimize (nightly job).
func (s *Store) Optimize(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, "PRAGMA optimize")
	return err
}

// Backup writes a consistent copy of the database to dest with VACUUM INTO.
func (s *Store) Backup(ctx context.Context, dest string) error {
	if _, err := os.Stat(dest); err == nil {
		return fmt.Errorf("store: backup target %s exists", dest)
	}
	if _, err := s.DB.ExecContext(ctx, "VACUUM INTO ?", dest); err != nil {
		return fmt.Errorf("store: vacuum into: %w", err)
	}
	return os.Chmod(dest, 0o600)
}

// Now returns the current unix time in seconds, the timestamp unit of every
// table.
func Now() int64 {
	return time.Now().Unix()
}

// SQLite extended result codes used by IsConstraint.
const (
	sqliteConstraintPrimaryKey = 1555
	sqliteConstraintUnique     = 2067
	sqliteConstraintCheck      = 275
	sqliteConstraintForeignKey = 787
	sqliteConstraintNotNull    = 1299
	sqliteConstraint           = 19
)

// IsConstraint reports whether err is any SQLite constraint violation.
func IsConstraint(err error) bool {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	switch se.Code() {
	case sqliteConstraint, sqliteConstraintPrimaryKey, sqliteConstraintUnique,
		sqliteConstraintCheck, sqliteConstraintForeignKey, sqliteConstraintNotNull:
		return true
	}
	return se.Code()&0xff == sqliteConstraint
}

// IsUnique reports whether err is a UNIQUE or PRIMARY KEY violation, the
// signal for 409 conflicts such as local_part_taken.
func IsUnique(err error) bool {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	return se.Code() == sqliteConstraintUnique || se.Code() == sqliteConstraintPrimaryKey
}

// IsNoRows reports whether err is sql.ErrNoRows, possibly wrapped.
func IsNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows)
}
