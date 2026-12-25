package ratelimit

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/store"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *clock                   { return &clock{t: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)} }
func mustAllow(t *testing.T, l *Limiter, k string) {
	t.Helper()
	if ok, _ := l.Allow(k); !ok {
		t.Fatalf("Allow(%q) refused", k)
	}
}

func TestLimiterSlidingWindow(t *testing.T) {
	c := newClock()
	l := New(3, time.Minute)
	l.SetClock(c.now)
	for i := 0; i < 3; i++ {
		mustAllow(t, l, "a")
		c.advance(10 * time.Second)
	}
	ok, retry := l.Allow("a")
	if ok {
		t.Fatal("4th allowed")
	}
	// Oldest event at t0, now t0+30s, window 60s: retry 30s.
	if retry != 30*time.Second {
		t.Fatalf("retry = %s", retry)
	}
	if ok, _ := l.Peek("a"); ok {
		t.Fatal("Peek allowed")
	}
	if l.Count("a") != 3 {
		t.Fatalf("Count = %d", l.Count("a"))
	}
	// Other keys are independent.
	mustAllow(t, l, "b")
	c.advance(31 * time.Second)
	mustAllow(t, l, "a")
	if l.Count("a") != 3 {
		t.Fatalf("Count after slide = %d", l.Count("a"))
	}
	l.Reset("a")
	if l.Count("a") != 0 {
		t.Fatal("Reset")
	}
	// gc drops idle keys.
	c.advance(2 * time.Minute)
	l.Allow("c")
	l.mu.Lock()
	_, hasB := l.events["b"]
	l.mu.Unlock()
	if hasB {
		t.Fatal("idle key b not collected")
	}
}

func TestBackoff(t *testing.T) {
	c := newClock()
	b := NewBackoff(5, 300*time.Second)
	b.SetClock(c.now)
	for i := 0; i < 4; i++ {
		b.Fail("ip")
	}
	if b.Wait("ip") != 0 {
		t.Fatal("wait before threshold")
	}
	b.Fail("ip") // 5th: 2^0 = 1 s
	if w := b.Wait("ip"); w != time.Second {
		t.Fatalf("wait after 5 = %s", w)
	}
	c.advance(time.Second)
	if b.Wait("ip") != 0 {
		t.Fatal("wait did not elapse")
	}
	b.Fail("ip") // 6th: 2 s
	b.Fail("ip") // 7th: 4 s
	if w := b.Wait("ip"); w != 4*time.Second {
		t.Fatalf("wait after 7 = %s", w)
	}
	for i := 0; i < 20; i++ {
		b.Fail("ip")
	}
	if w := b.Wait("ip"); w != 300*time.Second {
		t.Fatalf("cap = %s", w)
	}
	if b.Delay(100) != 300*time.Second || b.Delay(0) != 0 {
		t.Fatal("Delay")
	}
	b.Reset("ip")
	if b.Wait("ip") != 0 || b.Failures("ip") != 0 {
		t.Fatal("Reset")
	}
}

func TestConcurrent(t *testing.T) {
	g := NewConcurrent(2)
	if !g.Acquire("ip") || !g.Acquire("ip") {
		t.Fatal("acquire")
	}
	if g.Acquire("ip") {
		t.Fatal("third acquire")
	}
	if !g.Acquire("other") {
		t.Fatal("other key")
	}
	g.Release("ip")
	if !g.Acquire("ip") {
		t.Fatal("after release")
	}
	g.Release("ip")
	g.Release("ip")
	g.Release("ip") // extra release is harmless
	if g.Active("ip") != 0 {
		t.Fatal("Active")
	}
}

func TestHelpers(t *testing.T) {
	if Seconds(0) != 1 || Seconds(1500*time.Millisecond) != 2 || Seconds(-5) != 1 {
		t.Fatal("Seconds")
	}
	e := Err(90 * time.Second)
	if e.Status != 429 || e.Code != "rate_limited" || e.RetryAfter != 90 {
		t.Fatalf("Err = %+v", e)
	}
	d := Default()
	if d.LoginIP == nil || d.SMTPConnections == nil || d.LoginBackoff == nil {
		t.Fatal("Default incomplete")
	}
}

func TestPersistentAcrossReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), store.DBFile)
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	c := newClock()
	p := NewPersistent(st)
	p.SetClock(c.now)
	for i := 0; i < 3; i++ {
		ok, _, err := p.Allow(ctx, "k", 3, time.Hour)
		if err != nil || !ok {
			t.Fatalf("allow %d: %v %v", i, ok, err)
		}
	}
	ok, retry, err := p.Allow(ctx, "k", 3, time.Hour)
	if err != nil || ok {
		t.Fatalf("4th: ok=%v err=%v", ok, err)
	}
	if retry <= 0 || retry > time.Hour {
		t.Fatalf("retry = %s", retry)
	}
	st.Close()

	st2, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	p2 := NewPersistent(st2)
	p2.SetClock(c.now)
	if ok, _, err := p2.Allow(ctx, "k", 3, time.Hour); err != nil || ok {
		t.Fatalf("after reopen: ok=%v err=%v", ok, err)
	}
	// Another key is unaffected; the named helpers run.
	if ok, _, err := p2.InboundAlias(ctx, "alias1"); err != nil || !ok {
		t.Fatalf("InboundAlias: %v %v", ok, err)
	}
	if ok, _, err := p2.OutboundGlobal(ctx); err != nil || !ok {
		t.Fatalf("OutboundGlobal: %v %v", ok, err)
	}
	// After the window the previous bucket decays and the key is free again.
	c.advance(2 * time.Hour)
	if ok, _, err := p2.Allow(ctx, "k", 3, time.Hour); err != nil || !ok {
		t.Fatalf("after window: ok=%v err=%v", ok, err)
	}
	// Sliding: at the start of a new bucket the previous full bucket still
	// counts almost entirely.
	c.advance(time.Hour - time.Minute)
	for i := 0; i < 2; i++ {
		if ok, _, _ := p2.Allow(ctx, "k", 3, time.Hour); !ok {
			t.Fatalf("fill %d", i)
		}
	}
	c.advance(2 * time.Minute) // 1 minute into the next bucket
	if ok, _, _ := p2.Allow(ctx, "k", 3, time.Hour); ok {
		t.Fatal("previous bucket ignored")
	}
	if err := p2.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p2.Allow(ctx, "k", 0, time.Hour); err == nil {
		t.Fatal("bad limit accepted")
	}
}
