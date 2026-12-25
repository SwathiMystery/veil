package cloudflare

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/SwathiMystery/veil/internal/store"
)

// Deduper remembers body hashes for the dedupe window.
type Deduper interface {
	// Seen records hash at now and reports whether it was already recorded
	// within ttl. A stale entry is refreshed and reported as not seen.
	Seen(ctx context.Context, hash []byte, now time.Time, ttl time.Duration) (bool, error)
	// Forget drops hash so the next identical request is processed again.
	Forget(ctx context.Context, hash []byte) error
}

// MemoryDedupe is the in process Deduper used when no store is wired. It
// sweeps expired entries on insert.
type MemoryDedupe struct {
	mu   sync.Mutex
	seen map[[32]byte]time.Time
	// expires keeps the TTL of each entry so sweeps work with a changing ttl.
	expires map[[32]byte]time.Time
}

// NewMemoryDedupe returns an empty table.
func NewMemoryDedupe() *MemoryDedupe {
	return &MemoryDedupe{seen: make(map[[32]byte]time.Time), expires: make(map[[32]byte]time.Time)}
}

// Seen implements Deduper.
func (m *MemoryDedupe) Seen(_ context.Context, hash []byte, now time.Time, ttl time.Duration) (bool, error) {
	k, err := key(hash)
	if err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if exp, ok := m.expires[k]; ok && exp.After(now) {
		return true, nil
	}
	m.seen[k] = now
	m.expires[k] = now.Add(ttl)
	if len(m.seen) > 4096 {
		for h, exp := range m.expires {
			if !exp.After(now) {
				delete(m.seen, h)
				delete(m.expires, h)
			}
		}
	}
	return false, nil
}

// Forget implements Deduper.
func (m *MemoryDedupe) Forget(_ context.Context, hash []byte) error {
	k, err := key(hash)
	if err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.seen, k)
	delete(m.expires, k)
	m.mu.Unlock()
	return nil
}

// Len is the number of remembered hashes (tests).
func (m *MemoryDedupe) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.seen)
}

// StoreDedupe is the persistent Deduper over the ingress_dedupe table of
// section 5 (hash BLOB PRIMARY KEY, seen_at INTEGER). The jobs step calls
// Sweep from its ticker to expire rows.
type StoreDedupe struct {
	st *store.Store
}

// NewStoreDedupe wraps the store.
func NewStoreDedupe(st *store.Store) *StoreDedupe { return &StoreDedupe{st: st} }

// Seen implements Deduper inside one immediate transaction so two concurrent
// deliveries of the same bytes cannot both pass.
func (d *StoreDedupe) Seen(ctx context.Context, hash []byte, now time.Time, ttl time.Duration) (bool, error) {
	if _, err := key(hash); err != nil {
		return false, err
	}
	dup := false
	err := d.st.Tx(ctx, func(tx *sql.Tx) error {
		var seenAt int64
		err := tx.QueryRowContext(ctx, `SELECT seen_at FROM ingress_dedupe WHERE hash = ?`, hash).Scan(&seenAt)
		switch {
		case err == nil:
			if seenAt > now.Add(-ttl).Unix() {
				dup = true
				return nil
			}
		case errors.Is(err, sql.ErrNoRows):
		default:
			return fmt.Errorf("select ingress_dedupe: %w", err)
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO ingress_dedupe(hash, seen_at) VALUES(?, ?)
			 ON CONFLICT(hash) DO UPDATE SET seen_at = excluded.seen_at`, hash, now.Unix())
		if err != nil {
			return fmt.Errorf("upsert ingress_dedupe: %w", err)
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("ingress/cloudflare: dedupe: %w", err)
	}
	return dup, nil
}

// Forget implements Deduper.
func (d *StoreDedupe) Forget(ctx context.Context, hash []byte) error {
	if _, err := d.st.DB.ExecContext(ctx, `DELETE FROM ingress_dedupe WHERE hash = ?`, hash); err != nil {
		return fmt.Errorf("ingress/cloudflare: forget: %w", err)
	}
	return nil
}

// Sweep deletes rows seen before cutoff and returns how many went.
func (d *StoreDedupe) Sweep(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := d.st.DB.ExecContext(ctx, `DELETE FROM ingress_dedupe WHERE seen_at < ?`, cutoff.Unix())
	if err != nil {
		return 0, fmt.Errorf("ingress/cloudflare: sweep: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func key(hash []byte) ([32]byte, error) {
	var k [32]byte
	if len(hash) != len(k) {
		return k, fmt.Errorf("ingress/cloudflare: hash must be %d bytes, got %d", len(k), len(hash))
	}
	copy(k[:], hash)
	return k, nil
}
