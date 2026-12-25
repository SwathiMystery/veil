package ratelimit

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/SwathiMystery/veil/internal/store"
)

// Persistent keeps counters in the rate_counter table so the limits that
// protect mail flow (inbound per alias, outbound per alias and global,
// catch-all auto-create per domain) survive a restart.
//
// Each limit uses two fixed buckets of the window size: the current bucket
// and the previous one, weighted by how far the current bucket has
// progressed (the usual sliding window counter). Buckets older than the
// previous one are deleted as the key is touched.
type Persistent struct {
	st  *store.Store
	now func() time.Time
}

// NewPersistent returns persistent counters on st.
func NewPersistent(st *store.Store) *Persistent {
	return &Persistent{st: st, now: time.Now}
}

// SetClock replaces the clock, for tests.
func (p *Persistent) SetClock(now func() time.Time) { p.now = now }

// Key prefixes of the persistent counters.
const (
	KeyInboundAlias  = "inbound:alias:"
	KeyOutboundAlias = "outbound:alias:"
	KeyOutboundAll   = "outbound:global"
	KeyCatchAll      = "catchall:domain:"
)

// Allow counts one event under key and reports whether it stays within
// limit per window. When refused nothing is recorded and the wait until the
// current bucket ends is returned. A database failure is returned as err
// with ok false, so callers fail closed.
func (p *Persistent) Allow(ctx context.Context, key string, limit int, window time.Duration) (ok bool, retry time.Duration, err error) {
	if limit < 1 || window <= 0 {
		return false, 0, fmt.Errorf("ratelimit: bad limit %d per %s", limit, window)
	}
	now := p.now()
	w := int64(window / time.Second)
	if w < 1 {
		w = 1
	}
	ts := now.Unix()
	cur := ts - ts%w
	prev := cur - w
	err = p.st.Tx(ctx, func(tx *sql.Tx) error {
		curN, err := store.RateCounterGet(ctx, tx, key, cur)
		if err != nil {
			return err
		}
		prevN, err := store.RateCounterGet(ctx, tx, key, prev)
		if err != nil {
			return err
		}
		if err := store.RateCounterPrune(ctx, tx, key, prev); err != nil {
			return err
		}
		elapsed := float64(ts-cur) / float64(w)
		estimate := float64(prevN)*(1-elapsed) + float64(curN)
		if estimate+1 > float64(limit) {
			retry = time.Duration(cur+w-ts) * time.Second
			if retry < time.Second {
				retry = time.Second
			}
			ok = false
			return nil
		}
		if err := store.RateCounterIncr(ctx, tx, key, cur); err != nil {
			return err
		}
		ok = true
		return nil
	})
	if err != nil {
		return false, 0, fmt.Errorf("ratelimit: %w", err)
	}
	return ok, retry, nil
}

// InboundAlias counts one inbound message for aliasID (200 per hour).
func (p *Persistent) InboundAlias(ctx context.Context, aliasID string) (bool, time.Duration, error) {
	return p.Allow(ctx, KeyInboundAlias+aliasID, InboundPerAlias, InboundWindow)
}

// OutboundAlias counts one outbound message for aliasID (50 per day).
func (p *Persistent) OutboundAlias(ctx context.Context, aliasID string) (bool, time.Duration, error) {
	return p.Allow(ctx, KeyOutboundAlias+aliasID, OutboundPerAlias, OutboundWindow)
}

// OutboundGlobal counts one outbound message process wide (500 per day).
func (p *Persistent) OutboundGlobal(ctx context.Context) (bool, time.Duration, error) {
	return p.Allow(ctx, KeyOutboundAll, OutboundGlobalLimit, OutboundWindow)
}

// CatchAll counts one catch-all auto-create for domainID (20 per hour).
func (p *Persistent) CatchAll(ctx context.Context, domainID string) (bool, time.Duration, error) {
	return p.Allow(ctx, KeyCatchAll+domainID, CatchAllPerDomain, CatchAllWindow)
}

// Sweep deletes every bucket older than two days; the jobs ticker calls it.
func (p *Persistent) Sweep(ctx context.Context) error {
	before := p.now().Add(-2 * OutboundWindow).Unix()
	if err := store.RateCounterSweep(ctx, p.st.DB, before); err != nil {
		return fmt.Errorf("ratelimit: sweep: %w", err)
	}
	return nil
}
