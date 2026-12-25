// Package ratelimit implements the limits of docs/SPEC.md section 4.7: in
// memory sliding windows keyed by string (Limiter), an exponential failure
// backoff (Backoff), a concurrency gauge for SMTP connections (Concurrent),
// persistent counters in the rate_counter table for limits that must survive
// a restart (Persistent), and Retry-After helpers.
//
// Limits bundles every named limiter of the section 4.7 table so callers
// share one set per process: auth uses LoginIP, LoginGlobal, LoginBackoff,
// RecoverGlobal, PairIP and BearerFailIP; destinations use DestCodeSend; the
// SMTP ingress uses SMTPConnections and SMTPPerMinute; the mail pipeline uses
// the Persistent methods.
//
// Exceeding a limit is reported as a *model.Error with status 429, code
// rate_limited and RetryAfter filled in (see Err), which httpapi.WriteError
// renders with the Retry-After header. SMTP callers translate the same
// result to 450 4.7.1 or 421 themselves.
package ratelimit

import (
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/SwathiMystery/veil/internal/model"
)

// Section 4.7 limits.
const (
	LoginPerIP          = 10
	LoginWindow         = 15 * time.Minute
	LoginGlobalLimit    = 30
	LoginFailThreshold  = 5
	LoginDelayCap       = 300 * time.Second
	RecoverLimit        = 5
	RecoverWindow       = time.Hour
	SetupAttempts       = 10
	PairPerIP           = 10
	PairWindow          = time.Hour
	PairCodeAttempts    = 5
	BearerFailPerIP     = 20
	BearerFailWindow    = time.Minute
	DestCodeSends       = 3
	DestCodeWindow      = time.Hour
	DestCodeAttempts    = 5
	SMTPConcurrentPerIP = 10
	SMTPPerMinutePerIP  = 60
	InboundPerAlias     = 200
	InboundWindow       = time.Hour
	OutboundPerAlias    = 50
	OutboundGlobalLimit = 500
	OutboundWindow      = 24 * time.Hour
	CatchAllPerDomain   = 20
	CatchAllWindow      = time.Hour
)

// Seconds converts a wait into the integer seconds of a Retry-After header,
// rounding up and never below 1.
func Seconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	s := int(math.Ceil(d.Seconds()))
	if s < 1 {
		s = 1
	}
	return s
}

// Err returns the 429 rate_limited error for a wait of d.
func Err(d time.Duration) *model.Error {
	e := *model.ErrRateLimited
	e.RetryAfter = Seconds(d)
	return &e
}

// SetRetryAfter writes the Retry-After header for d.
func SetRetryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(Seconds(d)))
}

// Limiter is a sliding window log: at most limit events per key within any
// window. It is safe for concurrent use. Keys that have been idle for a
// whole window are dropped during Allow, so memory stays bounded by the
// number of active keys.
type Limiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	events  map[string][]time.Time
	now     func() time.Time
	lastGC  time.Time
	gcEvery time.Duration
}

// New returns a Limiter allowing limit events per window per key.
func New(limit int, window time.Duration) *Limiter {
	if limit < 1 {
		limit = 1
	}
	if window <= 0 {
		window = time.Minute
	}
	return &Limiter{
		limit:   limit,
		window:  window,
		events:  map[string][]time.Time{},
		now:     time.Now,
		gcEvery: window,
	}
}

// SetClock replaces the clock, for tests.
func (l *Limiter) SetClock(now func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = now
}

func (l *Limiter) prune(key string, now time.Time) []time.Time {
	ev := l.events[key]
	cut := now.Add(-l.window)
	i := 0
	for i < len(ev) && !ev[i].After(cut) {
		i++
	}
	if i > 0 {
		ev = append(ev[:0], ev[i:]...)
	}
	if len(ev) == 0 {
		delete(l.events, key)
		return nil
	}
	l.events[key] = ev
	return ev
}

func (l *Limiter) gc(now time.Time) {
	if now.Sub(l.lastGC) < l.gcEvery {
		return
	}
	l.lastGC = now
	for k := range l.events {
		l.prune(k, now)
	}
}

// Allow records one event for key and reports whether it is within the
// limit. When it is not, the event is not recorded and the wait until the
// oldest event leaves the window is returned.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.gc(now)
	ev := l.prune(key, now)
	if len(ev) >= l.limit {
		return false, ev[0].Add(l.window).Sub(now)
	}
	l.events[key] = append(ev, now)
	return true, 0
}

// Peek reports whether the next Allow for key would succeed, without
// recording anything.
func (l *Limiter) Peek(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	ev := l.prune(key, now)
	if len(ev) >= l.limit {
		return false, ev[0].Add(l.window).Sub(now)
	}
	return true, 0
}

// Count returns the events recorded for key inside the current window.
func (l *Limiter) Count(key string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, l.now()))
}

// Reset forgets key.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.events, key)
}

// Backoff adds an exponential delay after repeated failures (threat model
// A13): once a key has threshold consecutive failures, the next attempt is
// refused until 2^(n-threshold) seconds have passed since the last failure,
// capped at cap. Reset clears the key on success. Idle keys are forgotten
// after cap plus one hour.
type Backoff struct {
	mu        sync.Mutex
	threshold int
	cap       time.Duration
	fails     map[string]*failState
	now       func() time.Time
	lastGC    time.Time
}

type failState struct {
	n    int
	last time.Time
}

// NewBackoff returns a Backoff with the given failure threshold and delay cap.
func NewBackoff(threshold int, cap time.Duration) *Backoff {
	if threshold < 1 {
		threshold = 1
	}
	if cap <= 0 {
		cap = LoginDelayCap
	}
	return &Backoff{threshold: threshold, cap: cap, fails: map[string]*failState{}, now: time.Now}
}

// SetClock replaces the clock, for tests.
func (b *Backoff) SetClock(now func() time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.now = now
}

// Fail records one failure for key.
func (b *Backoff) Fail(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.gc(now)
	st := b.fails[key]
	if st == nil {
		st = &failState{}
		b.fails[key] = st
	}
	st.n++
	st.last = now
}

// Reset clears the failures for key.
func (b *Backoff) Reset(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.fails, key)
}

// Failures returns the consecutive failures recorded for key.
func (b *Backoff) Failures(key string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if st := b.fails[key]; st != nil {
		return st.n
	}
	return 0
}

// Delay returns the delay in force after n failures: 0 below the threshold,
// otherwise 2^(n-threshold) seconds capped.
func (b *Backoff) Delay(n int) time.Duration {
	if n < b.threshold {
		return 0
	}
	exp := n - b.threshold
	if exp > 30 {
		return b.cap
	}
	d := time.Duration(1<<uint(exp)) * time.Second
	if d > b.cap {
		d = b.cap
	}
	return d
}

// Wait returns how much longer key must wait before its next attempt, or 0.
func (b *Backoff) Wait(key string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.fails[key]
	if st == nil {
		return 0
	}
	d := b.Delay(st.n)
	if d == 0 {
		return 0
	}
	rem := st.last.Add(d).Sub(b.now())
	if rem < 0 {
		return 0
	}
	return rem
}

func (b *Backoff) gc(now time.Time) {
	if now.Sub(b.lastGC) < time.Hour {
		return
	}
	b.lastGC = now
	idle := b.cap + time.Hour
	for k, st := range b.fails {
		if now.Sub(st.last) > idle {
			delete(b.fails, k)
		}
	}
}

// Concurrent is a per key concurrency gauge (SMTP connections per IP).
type Concurrent struct {
	mu     sync.Mutex
	max    int
	active map[string]int
}

// NewConcurrent returns a gauge allowing max simultaneous holders per key.
func NewConcurrent(max int) *Concurrent {
	if max < 1 {
		max = 1
	}
	return &Concurrent{max: max, active: map[string]int{}}
}

// Acquire takes one slot for key and reports whether one was free. Every
// successful Acquire must be paired with Release.
func (c *Concurrent) Acquire(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active[key] >= c.max {
		return false
	}
	c.active[key]++
	return true
}

// Release frees one slot for key.
func (c *Concurrent) Release(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active[key] <= 1 {
		delete(c.active, key)
		return
	}
	c.active[key]--
}

// Active returns the slots held for key.
func (c *Concurrent) Active(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active[key]
}

// Limits is the process wide set of named in memory limiters from the
// section 4.7 table. Build one with Default and share it.
type Limits struct {
	// LoginIP: login and unlock attempts per client IP, 10 per 15 minutes.
	LoginIP *Limiter
	// LoginGlobal: login and unlock attempts across all clients, 30 per 15 minutes.
	LoginGlobal *Limiter
	// LoginBackoff: exponential delay per IP after 5 failed passwords.
	LoginBackoff *Backoff
	// RecoverGlobal: recovery attempts, 5 per hour process wide.
	RecoverGlobal *Limiter
	// PairIP: POST /v1/pair attempts per IP, 10 per hour.
	PairIP *Limiter
	// BearerFailIP: failed bearer authentications per IP, 20 per minute.
	BearerFailIP *Limiter
	// DestCodeSend: destination verification code sends per address, 3 per hour.
	DestCodeSend *Limiter
	// SMTPConnections: concurrent SMTP connections per IP, 10.
	SMTPConnections *Concurrent
	// SMTPPerMinute: SMTP connections per IP, 60 per minute.
	SMTPPerMinute *Limiter
}

// SetClock replaces the clock of every limiter and the backoff, for tests.
func (l *Limits) SetClock(now func() time.Time) {
	for _, lim := range []*Limiter{l.LoginIP, l.LoginGlobal, l.RecoverGlobal, l.PairIP, l.BearerFailIP, l.DestCodeSend, l.SMTPPerMinute} {
		if lim != nil {
			lim.SetClock(now)
		}
	}
	if l.LoginBackoff != nil {
		l.LoginBackoff.SetClock(now)
	}
}

// Default returns the limiters with the section 4.7 values.
func Default() *Limits {
	return &Limits{
		LoginIP:         New(LoginPerIP, LoginWindow),
		LoginGlobal:     New(LoginGlobalLimit, LoginWindow),
		LoginBackoff:    NewBackoff(LoginFailThreshold, LoginDelayCap),
		RecoverGlobal:   New(RecoverLimit, RecoverWindow),
		PairIP:          New(PairPerIP, PairWindow),
		BearerFailIP:    New(BearerFailPerIP, BearerFailWindow),
		DestCodeSend:    New(DestCodeSends, DestCodeWindow),
		SMTPConnections: NewConcurrent(SMTPConcurrentPerIP),
		SMTPPerMinute:   New(SMTPPerMinutePerIP, time.Minute),
	}
}
