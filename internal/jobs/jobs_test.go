package jobs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), store.DBFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func newRunner(t *testing.T, st *store.Store, clock *fakeClock, builtins bool) *Runner {
	t.Helper()
	r, err := New(Options{Store: st, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: clock.Now,
		NoBuiltins: !builtins, Interval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func exec(t *testing.T, st *store.Store, q string, args ...any) {
	t.Helper()
	if _, err := st.DB.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("exec %s: %v", q, err)
	}
}

func count(t *testing.T, st *store.Store, q string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := st.DB.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", q, err)
	}
	return n
}

func TestEnqueueRunAndComplete(t *testing.T) {
	st := openStore(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	r := newRunner(t, st, clock, false)
	ctx := context.Background()
	var got []string
	r.Register("echo", func(_ context.Context, j model.Job) error {
		var p struct {
			Name string `json:"name"`
		}
		if err := Payload(j, &p); err != nil {
			return err
		}
		got = append(got, p.Name)
		return nil
	})
	id, err := r.Enqueue(ctx, "echo", map[string]string{"name": "one"}, 0)
	if err != nil || !ids.Valid(id) {
		t.Fatalf("Enqueue: %s %v", id, err)
	}
	// Future job is not due yet.
	later, err := r.Enqueue(ctx, "echo", `{"name":"later"}`, clock.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Enqueue(ctx, "echo", "not json", 0); !errors.Is(err, model.ErrInvalid) {
		t.Fatalf("bad payload: %v", err)
	}
	if _, err := r.Enqueue(ctx, "", nil, 0); !errors.Is(err, model.ErrInvalid) {
		t.Fatalf("empty kind: %v", err)
	}
	n, err := r.RunOnce(ctx)
	if err != nil || n != 1 || len(got) != 1 || got[0] != "one" {
		t.Fatalf("RunOnce = %d %v got=%v", n, err, got)
	}
	j, err := store.GetJob(ctx, st.DB, id)
	if err != nil || j.DoneAt == 0 || j.LastError != "" {
		t.Fatalf("job = %+v %v", j, err)
	}
	clock.Advance(time.Hour)
	if n, _ := r.RunOnce(ctx); n != 1 || got[1] != "later" {
		t.Fatalf("later job: n=%d got=%v", n, got)
	}
	j, _ = store.GetJob(ctx, st.DB, later)
	if j.DoneAt == 0 {
		t.Fatal("later job not done")
	}
	pending, err := r.Jobs(ctx, "", false, 0)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending = %v %v", pending, err)
	}
	all, _ := r.Jobs(ctx, "echo", true, 0)
	if len(all) != 2 {
		t.Fatalf("all = %d", len(all))
	}
	if err := r.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(ctx, id); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestRetryBackoffAndAbandon(t *testing.T) {
	st := openStore(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	r := newRunner(t, st, clock, false)
	ctx := context.Background()
	var calls int32
	r.Register("flaky", func(context.Context, model.Job) error {
		atomic.AddInt32(&calls, 1)
		return errors.New("provider down")
	})
	id, _ := r.Enqueue(ctx, "flaky", nil, 0)
	for i, d := range Backoff {
		if n, _ := r.RunOnce(ctx); n != 1 {
			t.Fatalf("attempt %d did not run", i+1)
		}
		j, _ := store.GetJob(ctx, st.DB, id)
		if j.DoneAt != 0 || int(j.Attempts) != i+1 || j.RunAt != clock.Now().Add(d).Unix() || !strings.Contains(j.LastError, "provider down") {
			t.Fatalf("attempt %d: job = %+v", i+1, j)
		}
		if n, _ := r.RunOnce(ctx); n != 0 {
			t.Fatal("ran before run_at")
		}
		clock.Advance(d)
	}
	if n, _ := r.RunOnce(ctx); n != 1 {
		t.Fatal("final attempt did not run")
	}
	j, _ := store.GetJob(ctx, st.DB, id)
	if j.DoneAt == 0 || !strings.Contains(j.LastError, "provider down") {
		t.Fatalf("job not abandoned: %+v", j)
	}
	if atomic.LoadInt32(&calls) != int32(DefaultMaxAttempts) {
		t.Fatalf("calls = %d", calls)
	}
}

func TestBackoffMatchesSpec(t *testing.T) {
	// docs/SPEC.md section 7.1: 1m, 5m, 15m, 1h, 6h, then abandon.
	want := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour}
	if len(Backoff) != len(want) {
		t.Fatalf("Backoff = %v", Backoff)
	}
	for i := range want {
		if Backoff[i] != want[i] {
			t.Fatalf("Backoff[%d] = %v want %v", i, Backoff[i], want[i])
		}
	}
	if DefaultMaxAttempts != len(want)+1 {
		t.Fatalf("DefaultMaxAttempts = %d", DefaultMaxAttempts)
	}
}

func TestPermanentRetryInAndNoHandler(t *testing.T) {
	st := openStore(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	r := newRunner(t, st, clock, false)
	ctx := context.Background()
	r.Register("perm", func(context.Context, model.Job) error { return Permanent(errors.New("bad payload")) })
	r.Register("slow", func(context.Context, model.Job) error { return RetryIn(7*time.Minute, errors.New("429")) })
	r.Register("boom", func(context.Context, model.Job) error { panic("oops") })
	permID, _ := r.Enqueue(ctx, "perm", nil, 0)
	slowID, _ := r.Enqueue(ctx, "slow", nil, 0)
	boomID, _ := r.Enqueue(ctx, "boom", nil, 0)
	orphanID, _ := r.Enqueue(ctx, "unknown_kind", nil, 0)
	if n, err := r.RunOnce(ctx); err != nil || n != 4 {
		t.Fatalf("RunOnce = %d %v", n, err)
	}
	j, _ := store.GetJob(ctx, st.DB, permID)
	if j.DoneAt == 0 || !strings.Contains(j.LastError, "bad payload") {
		t.Fatalf("permanent: %+v", j)
	}
	j, _ = store.GetJob(ctx, st.DB, slowID)
	if j.DoneAt != 0 || j.RunAt != clock.Now().Add(7*time.Minute).Unix() || j.Attempts != 1 {
		t.Fatalf("retry in: %+v", j)
	}
	j, _ = store.GetJob(ctx, st.DB, boomID)
	if j.DoneAt != 0 || !strings.Contains(j.LastError, "panic") || j.RunAt != clock.Now().Add(Backoff[0]).Unix() {
		t.Fatalf("panic: %+v", j)
	}
	j, _ = store.GetJob(ctx, st.DB, orphanID)
	if j.DoneAt != 0 || !strings.Contains(j.LastError, ErrNoHandler.Error()) {
		t.Fatalf("no handler: %+v", j)
	}
	// A handler registered later picks the orphan up.
	var ran bool
	r.Register("unknown_kind", func(context.Context, model.Job) error { ran = true; return nil })
	clock.Advance(Backoff[0])
	r.RunOnce(ctx)
	if !ran {
		t.Fatal("orphan not run after registration")
	}
	if hs := r.Handlers(); len(hs) != 4 || hs[0] != "boom" {
		t.Fatalf("handlers = %v", hs)
	}
}

func TestEnqueueUnique(t *testing.T) {
	st := openStore(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	r := newRunner(t, st, clock, false)
	ctx := context.Background()
	id, created, err := r.EnqueueUnique(ctx, "k", map[string]string{"a": "1"}, 0)
	if err != nil || !created || id == "" {
		t.Fatalf("first: %s %v %v", id, created, err)
	}
	id2, created, err := r.EnqueueUnique(ctx, "k", map[string]string{"a": "1"}, 0)
	if err != nil || created || id2 != "" {
		t.Fatalf("duplicate: %s %v %v", id2, created, err)
	}
	if _, created, _ := r.EnqueueUnique(ctx, "k", map[string]string{"a": "2"}, 0); !created {
		t.Fatal("different payload must be created")
	}
	if count(t, st, `SELECT COUNT(*) FROM job WHERE done_at IS NULL`) != 2 {
		t.Fatal("expected two pending jobs")
	}
}

func TestPeriodicSchedulePersistsLastRun(t *testing.T) {
	st := openStore(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	r := newRunner(t, st, clock, false)
	ctx := context.Background()
	var runs int32
	r.Periodic("daily", 24*time.Hour, func(context.Context) error { atomic.AddInt32(&runs, 1); return nil })
	var failing int32
	r.Periodic("failing", time.Minute, func(context.Context) error { atomic.AddInt32(&failing, 1); return errors.New("nope") })
	r.RunOnce(ctx)
	r.RunOnce(ctx)
	if atomic.LoadInt32(&runs) != 1 || atomic.LoadInt32(&failing) != 1 {
		t.Fatalf("runs=%d failing=%d", runs, failing)
	}
	clock.Advance(time.Minute)
	r.RunOnce(ctx)
	if atomic.LoadInt32(&runs) != 1 || atomic.LoadInt32(&failing) != 2 {
		t.Fatalf("after a minute: runs=%d failing=%d", runs, failing)
	}
	// A new runner on the same store (a restart) sees the persisted last run.
	r2 := newRunner(t, st, clock, false)
	r2.Periodic("daily", 24*time.Hour, func(context.Context) error { atomic.AddInt32(&runs, 1); return nil })
	r2.RunOnce(ctx)
	if atomic.LoadInt32(&runs) != 1 {
		t.Fatal("daily task ran again after restart")
	}
	clock.Advance(24 * time.Hour)
	r2.RunOnce(ctx)
	if atomic.LoadInt32(&runs) != 2 {
		t.Fatal("daily task did not run after a day")
	}
	if err := r2.RunPeriodic(ctx, "daily"); err != nil || atomic.LoadInt32(&runs) != 3 {
		t.Fatalf("RunPeriodic: %v runs=%d", err, runs)
	}
	if err := r2.RunPeriodic(ctx, "missing"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("missing periodic: %v", err)
	}
	if ps := r2.Periodics(); len(ps) != 1 || ps[0] != "daily" {
		t.Fatalf("periodics = %v", ps)
	}
}

func TestPeriodicBookkeepingStaysInMemory(t *testing.T) {
	st := openStore(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	r := newRunner(t, st, clock, false) // Interval is one hour in tests
	ctx := context.Background()
	var everyTick, hourly int32
	r.Periodic("tick", time.Hour, func(context.Context) error { atomic.AddInt32(&everyTick, 1); return nil })
	r.Periodic("slow", 2*time.Hour, func(context.Context) error { atomic.AddInt32(&hourly, 1); return nil })
	r.RunOnce(ctx)
	if everyTick != 1 || hourly != 1 {
		t.Fatalf("first tick: tick=%d slow=%d", everyTick, hourly)
	}
	// A task due on every tick writes no stamp; a slower task does.
	if v, err := store.MetaGet(ctx, st.DB, metaPrefix+"tick"); err != nil || v != "" {
		t.Fatalf("every-tick task persisted a stamp: %q %v", v, err)
	}
	if v, err := store.MetaGet(ctx, st.DB, metaPrefix+"slow"); err != nil || v != "1700000000" {
		t.Fatalf("slow task stamp = %q %v", v, err)
	}
	// The schedule is decided from memory: deleting the stored stamp does
	// not make the slow task run early.
	exec(t, st, "DELETE FROM meta WHERE key = ?", metaPrefix+"slow")
	clock.Advance(time.Hour)
	r.RunOnce(ctx)
	if everyTick != 2 || hourly != 1 {
		t.Fatalf("second tick: tick=%d slow=%d", everyTick, hourly)
	}
	clock.Advance(time.Hour)
	r.RunOnce(ctx)
	if everyTick != 3 || hourly != 2 {
		t.Fatalf("third tick: tick=%d slow=%d", everyTick, hourly)
	}
	// A manual run always persists, so it survives a restart.
	if err := r.RunPeriodic(ctx, "tick"); err != nil {
		t.Fatal(err)
	}
	if v, _ := store.MetaGet(ctx, st.DB, metaPrefix+"tick"); v == "" {
		t.Fatal("RunPeriodic did not persist the stamp")
	}
}

func TestRunLoopKick(t *testing.T) {
	st := openStore(t)
	clock := &fakeClock{t: time.Now()}
	r := newRunner(t, st, clock, false)
	var ran int32
	r.Register("k", func(context.Context, model.Job) error { atomic.AddInt32(&ran, 1); return nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	if _, err := r.Enqueue(ctx, "k", nil, 0); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for atomic.LoadInt32(&ran) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if atomic.LoadInt32(&ran) != 1 {
		t.Fatal("job did not run on kick")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
}

// seed inserts a domain, destination, identity, alias and returns their ids.
func seed(t *testing.T, st *store.Store, now int64) (domID, destID, identID, aliasID string) {
	t.Helper()
	domID, destID, identID, aliasID = ids.New(), ids.New(), ids.New(), ids.New()
	exec(t, st, `INSERT INTO domain (id, name, reply_domain, backend, created_at) VALUES (?, 'alias.test', 'alias.test', 'cloudflare_rules', ?)`, domID, now)
	exec(t, st, `INSERT INTO destination (id, kind, address, verified_at, created_at) VALUES (?, 'email', 'owner@inbox.test', ?, ?)`, destID, now, now)
	exec(t, st, `INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at) VALUES (?, X'00', X'00', ?, ?)`, identID, now, now)
	exec(t, st, `INSERT INTO alias (id, identity_id, domain_id, local_part, address, format, destination_id, cf_rule_id, created_at, updated_at)
		VALUES (?, ?, ?, 'shop', 'shop@alias.test', 'custom', ?, 'rule1', ?, ?)`, aliasID, identID, domID, destID, now, now)
	return
}

func TestBuiltinsRegisteredAndHeldExpire(t *testing.T) {
	st := openStore(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	r := newRunner(t, st, clock, true)
	ctx := context.Background()
	want := []string{TaskHeldExpire, TaskPurge, TaskExpire, TaskDedupeSweep, TaskCFVerifyPoll, TaskDNSCheck, TaskOptimize}
	if got := r.Periodics(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("periodics = %v", got)
	}
	now := clock.Now().Unix()
	_, _, _, aliasID := seed(t, st, now)
	expired, fresh := ids.New(), ids.New()
	exec(t, st, `INSERT INTO message (id, alias_id, channel, direction, status, source, received_at, held_until) VALUES (?, ?, 'email', 'in', 'held', 'smtp', ?, ?)`, expired, aliasID, now-100, now-1)
	exec(t, st, `INSERT INTO message_blob (message_id, raw_enc) VALUES (?, X'00')`, expired)
	exec(t, st, `INSERT INTO message (id, alias_id, channel, direction, status, source, received_at, held_until) VALUES (?, ?, 'email', 'in', 'held', 'smtp', ?, ?)`, fresh, aliasID, now, now+1000)
	exec(t, st, `INSERT INTO message_blob (message_id, raw_enc) VALUES (?, X'00')`, fresh)
	if err := r.RunPeriodic(ctx, TaskHeldExpire); err != nil {
		t.Fatal(err)
	}
	if count(t, st, `SELECT COUNT(*) FROM message WHERE id = ? AND status = 'discarded'`, expired) != 1 {
		t.Fatal("expired message not discarded")
	}
	if count(t, st, `SELECT COUNT(*) FROM message_blob WHERE message_id = ?`, expired) != 0 {
		t.Fatal("expired blob kept")
	}
	if count(t, st, `SELECT COUNT(*) FROM message WHERE id = ? AND status = 'held'`, fresh) != 1 {
		t.Fatal("fresh held message touched")
	}
	if count(t, st, `SELECT COUNT(*) FROM message_blob WHERE message_id = ?`, fresh) != 1 {
		t.Fatal("fresh blob removed")
	}
	// The whole tick runs every builtin without error on a small database.
	if _, err := r.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestPurgeBurnsAddressesAndHonoursHook(t *testing.T) {
	st := openStore(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	ctx := context.Background()
	now := clock.Now().Unix()
	domID, destID, identID, aliasID := seed(t, st, now)
	// Second identity with its own due alias, plus a third identity not due.
	ident2, alias2 := ids.New(), ids.New()
	exec(t, st, `INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at, deleted_at, purge_after) VALUES (?, X'00', X'00', ?, ?, ?, ?)`, ident2, now, now, now-10, now-1)
	exec(t, st, `INSERT INTO alias (id, identity_id, domain_id, local_part, address, format, destination_id, created_at, updated_at, deleted_at, purge_after)
		VALUES (?, ?, ?, 'two', 'two@alias.test', 'custom', ?, ?, ?, ?, ?)`, alias2, ident2, domID, destID, now, now, now-10, now-1)
	ident3 := ids.New()
	exec(t, st, `INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at, deleted_at, purge_after) VALUES (?, X'00', X'00', ?, ?, ?, ?)`, ident3, now, now, now-10, now+1000)
	// Alias one is due through a message and contact that must cascade.
	exec(t, st, `UPDATE alias SET deleted_at = ?, purge_after = ? WHERE id = ?`, now-10, now-1, aliasID)
	exec(t, st, `INSERT INTO contact (id, alias_id, address, reverse_token, first_seen_at) VALUES (?, ?, 'c@shop.test', 'abcdefghijklmnopqrst', ?)`, ids.New(), aliasID, now)
	msgID := ids.New()
	exec(t, st, `INSERT INTO message (id, alias_id, channel, direction, status, source, received_at) VALUES (?, ?, 'email', 'in', 'stored', 'smtp', ?)`, msgID, aliasID, now)
	exec(t, st, `INSERT INTO message_blob (message_id, raw_enc) VALUES (?, X'00')`, msgID)

	var hooked []string
	hookErr := errors.New("cloudflare 429")
	r, err := New(Options{Store: st, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: clock.Now,
		OnAliasPurge: func(_ context.Context, a model.Alias) error {
			hooked = append(hooked, a.Address)
			if a.Address == "two@alias.test" {
				return hookErr
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RunPeriodic(ctx, TaskPurge); err != nil {
		t.Fatal(err)
	}
	if len(hooked) != 2 {
		t.Fatalf("hook calls = %v", hooked)
	}
	if count(t, st, `SELECT COUNT(*) FROM alias WHERE id = ?`, aliasID) != 0 {
		t.Fatal("alias one not purged")
	}
	if count(t, st, `SELECT COUNT(*) FROM burned_address WHERE address = 'shop@alias.test'`) != 1 {
		t.Fatal("address not burned")
	}
	if count(t, st, `SELECT COUNT(*) FROM message WHERE id = ?`, msgID) != 0 || count(t, st, `SELECT COUNT(*) FROM contact`) != 0 {
		t.Fatal("messages and contacts did not cascade")
	}
	// Identity one was not due itself and stays (alias only purge).
	if count(t, st, `SELECT COUNT(*) FROM identity WHERE id = ?`, identID) != 1 {
		t.Fatal("identity one removed although not due")
	}
	// Alias two was blocked by the hook, so it and its identity remain.
	if count(t, st, `SELECT COUNT(*) FROM alias WHERE id = ?`, alias2) != 1 || count(t, st, `SELECT COUNT(*) FROM identity WHERE id = ?`, ident2) != 1 {
		t.Fatal("hook failure did not defer the purge")
	}
	if count(t, st, `SELECT COUNT(*) FROM burned_address`) != 1 {
		t.Fatal("blocked alias burned early")
	}
	if count(t, st, `SELECT COUNT(*) FROM identity WHERE id = ?`, ident3) != 1 {
		t.Fatal("identity three purged before its time")
	}
	// Hook recovers: second run finishes identity two.
	hookErr = nil
	if err := r.RunPeriodic(ctx, TaskPurge); err != nil {
		t.Fatal(err)
	}
	if count(t, st, `SELECT COUNT(*) FROM alias WHERE id = ?`, alias2) != 0 || count(t, st, `SELECT COUNT(*) FROM identity WHERE id = ?`, ident2) != 0 {
		t.Fatal("identity two not purged on the second run")
	}
	if count(t, st, `SELECT COUNT(*) FROM burned_address`) != 2 {
		t.Fatal("second address not burned")
	}
}

func TestExpireAndDedupeSweep(t *testing.T) {
	st := openStore(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	r := newRunner(t, st, clock, true)
	ctx := context.Background()
	now := clock.Now().Unix()
	exec(t, st, `INSERT INTO session (id, token_hash, created_at, last_seen_at, expires_at) VALUES ('old', X'01', ?, ?, ?)`, now-100, now-100, now-1)
	exec(t, st, `INSERT INTO session (id, token_hash, created_at, last_seen_at, expires_at) VALUES ('new', X'02', ?, ?, ?)`, now, now, now+100)
	exec(t, st, `INSERT INTO pairing_code (id, code_hmac, created_at, expires_at) VALUES ('p1', X'01', ?, ?)`, now-100, now-1)
	exec(t, st, `INSERT INTO pairing_code (id, code_hmac, created_at, expires_at, used_at) VALUES ('p2', X'02', ?, ?, ?)`, now, now+100, now)
	exec(t, st, `INSERT INTO pairing_code (id, code_hmac, created_at, expires_at) VALUES ('p3', X'03', ?, ?)`, now, now+100)
	exec(t, st, `INSERT INTO destination (id, kind, address, verify_code_hmac, verify_expires_at, verify_attempts, created_at) VALUES ('d1', 'email', 'a@b.test', X'01', ?, 2, ?)`, now-1, now)
	exec(t, st, `INSERT INTO destination (id, kind, address, verify_code_hmac, verify_expires_at, created_at) VALUES ('d2', 'email', 'c@b.test', X'01', ?, ?)`, now+100, now)
	exec(t, st, `INSERT INTO import_upload (id, data_enc, created_at) VALUES ('u1', X'01', ?)`, now-int64(UploadRetention/time.Second)-1)
	exec(t, st, `INSERT INTO import_upload (id, data_enc, created_at) VALUES ('u2', X'01', ?)`, now)
	exec(t, st, `INSERT INTO job (id, kind, payload, run_at, done_at) VALUES ('j1', 'k', '{}', ?, ?)`, now, now-int64(DoneRetention/time.Second)-1)
	exec(t, st, `INSERT INTO job (id, kind, payload, run_at, done_at) VALUES ('j2', 'k', '{}', ?, ?)`, now, now)
	exec(t, st, `INSERT INTO ingress_dedupe (hash, seen_at) VALUES (X'01', ?)`, now-int64(DedupeRetention/time.Second)-1)
	exec(t, st, `INSERT INTO ingress_dedupe (hash, seen_at) VALUES (X'02', ?)`, now)

	if err := r.RunPeriodic(ctx, TaskExpire); err != nil {
		t.Fatal(err)
	}
	if err := r.RunPeriodic(ctx, TaskDedupeSweep); err != nil {
		t.Fatal(err)
	}
	checks := map[string]int64{
		`SELECT COUNT(*) FROM session`:                      1,
		`SELECT COUNT(*) FROM session WHERE id = 'new'`:     1,
		`SELECT COUNT(*) FROM pairing_code`:                 1,
		`SELECT COUNT(*) FROM pairing_code WHERE id = 'p3'`: 1,
		`SELECT COUNT(*) FROM destination WHERE id = 'd1' AND verify_code_hmac IS NULL AND verify_attempts = 0`: 1,
		`SELECT COUNT(*) FROM destination WHERE id = 'd2' AND verify_code_hmac IS NOT NULL`:                     1,
		`SELECT COUNT(*) FROM import_upload`:  1,
		`SELECT COUNT(*) FROM job`:            1,
		`SELECT COUNT(*) FROM ingress_dedupe`: 1,
	}
	for q, want := range checks {
		if got := count(t, st, q); got != want {
			t.Errorf("%s = %d want %d", q, got, want)
		}
	}
}

func TestSchedulersEnqueueOnlyWithHandlers(t *testing.T) {
	st := openStore(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	r := newRunner(t, st, clock, true)
	ctx := context.Background()
	now := clock.Now().Unix()
	domID, _, _, _ := seed(t, st, now)
	exec(t, st, `INSERT INTO destination (id, kind, address, cf_address_id, cf_poll_until, created_at) VALUES ('pend', 'email', 'p@b.test', 'cf1', ?, ?)`, now+3600, now)
	exec(t, st, `INSERT INTO destination (id, kind, address, cf_address_id, cf_poll_until, created_at) VALUES ('late', 'email', 'l@b.test', 'cf2', ?, ?)`, now-1, now)
	exec(t, st, `INSERT INTO destination (id, kind, address, cf_address_id, cf_verified_at, cf_poll_until, created_at) VALUES ('done', 'email', 'd@b.test', 'cf3', ?, ?, ?)`, now, now+3600, now)

	// No handlers yet: nothing queued.
	if err := r.RunPeriodic(ctx, TaskCFVerifyPoll); err != nil {
		t.Fatal(err)
	}
	if err := r.RunPeriodic(ctx, TaskDNSCheck); err != nil {
		t.Fatal(err)
	}
	if count(t, st, `SELECT COUNT(*) FROM job`) != 0 {
		t.Fatal("jobs queued without handlers")
	}
	r.Register(model.JobCFVerifyPoll, func(context.Context, model.Job) error { return nil })
	r.Register(model.JobDNSCheck, func(context.Context, model.Job) error { return nil })
	for i := 0; i < 2; i++ { // twice: unique scheduling
		if err := r.RunPeriodic(ctx, TaskCFVerifyPoll); err != nil {
			t.Fatal(err)
		}
		if err := r.RunPeriodic(ctx, TaskDNSCheck); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, st, `SELECT COUNT(*) FROM job WHERE kind = ? AND payload = '{"destination_id":"pend"}'`, model.JobCFVerifyPoll); n != 1 {
		t.Fatalf("verify poll jobs for pend = %d", n)
	}
	if n := count(t, st, `SELECT COUNT(*) FROM job WHERE kind = ?`, model.JobCFVerifyPoll); n != 1 {
		t.Fatalf("verify poll jobs = %d (late and verified must be skipped)", n)
	}
	if n := count(t, st, `SELECT COUNT(*) FROM job WHERE kind = ? AND payload = ?`, model.JobDNSCheck, `{"domain_id":"`+domID+`"}`); n != 1 {
		t.Fatalf("dns check jobs = %d", n)
	}
	// Running the queue completes them and the next schedule queues again.
	if n, _ := r.RunOnce(ctx); n != 2 {
		t.Fatalf("ran %d jobs", n)
	}
	if err := r.RunPeriodic(ctx, TaskCFVerifyPoll); err != nil {
		t.Fatal(err)
	}
	if n := count(t, st, `SELECT COUNT(*) FROM job WHERE kind = ?`, model.JobCFVerifyPoll); n != 2 {
		t.Fatalf("verify poll jobs after completion = %d", n)
	}
}
