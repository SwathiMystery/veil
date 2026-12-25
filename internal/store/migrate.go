package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Migration is one embedded SQL file named NNNN_name.sql.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

// Migrations returns the embedded migrations sorted by version.
func Migrations() ([]Migration, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("store: read migrations: %w", err)
	}
	var out []Migration
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".sql") {
			continue
		}
		us := strings.IndexByte(name, '_')
		if us < 1 {
			return nil, fmt.Errorf("store: migration %q must be named NNNN_name.sql", name)
		}
		v, err := strconv.Atoi(name[:us])
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("store: migration %q has no numeric prefix", name)
		}
		body, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return nil, fmt.Errorf("store: read %s: %w", name, err)
		}
		out = append(out, Migration{Version: v, Name: name, SQL: string(body)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	for i := 1; i < len(out); i++ {
		if out[i].Version == out[i-1].Version {
			return nil, fmt.Errorf("store: duplicate migration version %d", out[i].Version)
		}
	}
	return out, nil
}

// Version returns PRAGMA user_version, the number of the last applied
// migration (0 for a fresh file).
func (s *Store) Version(ctx context.Context) (int, error) {
	var v int
	if err := s.DB.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return 0, fmt.Errorf("store: user_version: %w", err)
	}
	return v, nil
}

// Migrate applies every migration whose version is above user_version, each
// in its own write transaction that also bumps user_version. It returns how
// many were applied.
//
// Two processes may open one database at the same time (veil serve starting
// while an offline command runs). Both read the same stale version, so each
// transaction re-reads user_version after taking the write lock and skips
// the migration when the other process already applied it.
func (s *Store) Migrate(ctx context.Context) (int, error) {
	ms, err := Migrations()
	if err != nil {
		return 0, err
	}
	cur, err := s.Version(ctx)
	if err != nil {
		return 0, err
	}
	return s.applyFrom(ctx, ms, cur)
}

// applyFrom applies the migrations of ms above cur in order. cur may be
// stale: each transaction checks the live user_version before running DDL.
func (s *Store) applyFrom(ctx context.Context, ms []Migration, cur int) (int, error) {
	applied := 0
	for _, m := range ms {
		if m.Version <= cur {
			continue
		}
		ran := false
		err := s.Tx(ctx, func(tx *sql.Tx) error {
			var live int
			if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&live); err != nil {
				return fmt.Errorf("user_version: %w", err)
			}
			if live >= m.Version {
				// Another process applied it between our version read and
				// taking the write lock.
				return nil
			}
			if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
				return fmt.Errorf("apply: %w", err)
			}
			// PRAGMA does not accept bind parameters; the value is an int we
			// parsed ourselves.
			if _, err := tx.ExecContext(ctx, "PRAGMA user_version = "+strconv.Itoa(m.Version)); err != nil {
				return fmt.Errorf("set user_version: %w", err)
			}
			ran = true
			return nil
		})
		if err != nil {
			return applied, fmt.Errorf("store: migration %s: %w", m.Name, err)
		}
		cur = m.Version
		if ran {
			applied++
		}
	}
	return applied, nil
}
