// Package jobs is the 30 second ticker of docs/SPEC.md section 3: it drains
// the durable job table (cf_sync_alias, cf_verify_poll, cf_reconcile,
// dns_check and whatever else other packages register by name) and runs the
// built in housekeeping (held expiry, purge, session and code expiry, dedupe
// sweep, daily dns_check scheduling, nightly PRAGMA optimize). The outbox
// sender is a separate goroutine in internal/mail/egress.
//
// Other packages register handlers at startup:
//
//	r.Register(model.JobCFSyncAlias, func(ctx context.Context, j model.Job) error {
//	    var p struct{ AliasID string `json:"alias_id"` }
//	    if err := jobs.Payload(j, &p); err != nil { return jobs.Permanent(err) }
//	    ...
//	    return jobs.RetryIn(time.Minute, err) // on a 429
//	})
//
// and enqueue work with Enqueue, which also satisfies httpapi.Jobs.
package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Handler runs one job. Returning nil completes the job; any other error
// reschedules it on the backoff schedule unless it is wrapped by Permanent
// (give up now) or RetryIn (specific delay).
type Handler func(ctx context.Context, job model.Job) error

// ErrNoHandler is the error recorded on a job whose kind has no handler. The
// job is retried on the backoff schedule so a handler registered after a
// restart still gets it.
var ErrNoHandler = errors.New("jobs: no handler registered for kind")

// Defaults.
const (
	DefaultInterval = 30 * time.Second
	DefaultBatch    = 50
	// DoneRetention is how long finished job rows are kept.
	DoneRetention = 7 * 24 * time.Hour
	metaPrefix    = "job_last_run:"
)

// Backoff is the retry schedule for a failed provider job (docs/SPEC.md
// section 7.1: 1m, 5m, 15m, 1h, 6h). Attempt n that fails is rescheduled
// after Backoff[n-1]; a failure after the last entry abandons the job. It is
// deliberately separate from the outbox schedule in internal/mail/egress.
var Backoff = []time.Duration{
	1 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	1 * time.Hour,
	6 * time.Hour,
}

// DefaultMaxAttempts is one first run plus one retry per entry of Backoff;
// the job is abandoned after that.
var DefaultMaxAttempts = 1 + len(Backoff)

type permanentError struct{ err error }

func (e *permanentError) Error() string { return "permanent: " + e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// Permanent wraps err so the runner abandons the job instead of retrying.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &permanentError{err: err}
}

// IsPermanent reports whether err was wrapped by Permanent.
func IsPermanent(err error) bool {
	var pe *permanentError
	return errors.As(err, &pe)
}

type retryError struct {
	after time.Duration
	err   error
}

func (e *retryError) Error() string {
	if e.err == nil {
		return "retry in " + e.after.String()
	}
	return "retry in " + e.after.String() + ": " + e.err.Error()
}
func (e *retryError) Unwrap() error { return e.err }

// RetryIn asks the runner to run the job again after d (a provider 429, a
// destination not yet verified). err may be nil. The attempt still counts
// towards the maximum.
func RetryIn(d time.Duration, err error) error {
	if d < time.Second {
		d = time.Second
	}
	return &retryError{after: d, err: err}
}

// Payload decodes a job's JSON payload into dst.
func Payload(job model.Job, dst any) error {
	if job.Payload == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(job.Payload), dst); err != nil {
		return fmt.Errorf("jobs: payload of %s: %w", job.Kind, err)
	}
	return nil
}

// Options configure the runner.
type Options struct {
	Store  *store.Store
	Logger *slog.Logger
	// Interval between ticks; 0 means DefaultInterval.
	Interval time.Duration
	// Batch is the number of due jobs run per tick; 0 means DefaultBatch.
	Batch int
	// MaxAttempts before a failing job is abandoned; 0 means
	// DefaultMaxAttempts.
	MaxAttempts int
	// Now is the clock, for tests.
	Now func() time.Time
	// OnAliasPurge runs before each alias row is deleted by the purge task
	// so the backend can drop its rule. An error skips that alias (and its
	// identity) until the next purge run.
	OnAliasPurge func(ctx context.Context, a model.Alias) error
	// Audit, when set, receives audit events with actor "system".
	Audit func(ctx context.Context, actor, event, detail string)
	// NoBuiltins skips the housekeeping tasks (tests of the queue alone).
	NoBuiltins bool
}

type periodic struct {
	name  string
	every time.Duration
	fn    func(ctx context.Context) error
}

// Runner is the ticker goroutine plus the registry.
type Runner struct {
	opts Options
	log  *slog.Logger
	kick chan struct{}

	mu        sync.RWMutex
	handlers  map[string]Handler
	periodics []periodic
	inFlight  bool
	// lastRun caches each periodic task's last run so an idle tick does not
	// read the meta table. A task missing from the map has not been looked
	// up since this runner started; the first tick loads it from meta.
	lastRun map[string]time.Time
}

// New builds a runner with the built in housekeeping registered. It does
// not start the goroutine; call Run.
func New(opts Options) (*Runner, error) {
	if opts.Store == nil {
		return nil, errors.New("jobs: Options.Store is required")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Interval <= 0 {
		opts.Interval = DefaultInterval
	}
	if opts.Batch <= 0 {
		opts.Batch = DefaultBatch
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = DefaultMaxAttempts
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	r := &Runner{
		opts:     opts,
		log:      opts.Logger.With("component", "jobs"),
		kick:     make(chan struct{}, 1),
		handlers: map[string]Handler{},
		lastRun:  map[string]time.Time{},
	}
	if !opts.NoBuiltins {
		r.registerBuiltins()
	}
	return r, nil
}

// Register installs the handler for a job kind, replacing any previous one.
func (r *Runner) Register(kind string, h Handler) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handlers[kind] = h
}

// Handlers lists the registered kinds, sorted.
func (r *Runner) Handlers() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.handlers))
	for k := range r.handlers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (r *Runner) handler(kind string) (Handler, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	h, ok := r.handlers[kind]
	return h, ok
}

// Periodic registers a task that runs every "every" on the tick after it is
// due. The last run is kept in the meta table so a daily task does not run
// on every restart. A task is identified by name; registering a name again
// replaces it.
func (r *Runner) Periodic(name string, every time.Duration, fn func(ctx context.Context) error) {
	if every < time.Second {
		every = time.Second
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.periodics {
		if r.periodics[i].name == name {
			r.periodics[i] = periodic{name: name, every: every, fn: fn}
			return
		}
	}
	r.periodics = append(r.periodics, periodic{name: name, every: every, fn: fn})
}

// Periodics lists the registered periodic task names in registration order.
func (r *Runner) Periodics() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, len(r.periodics))
	for i, p := range r.periodics {
		out[i] = p.name
	}
	return out
}

// Enqueue inserts a job (httpapi.Jobs). payload is marshalled to JSON and
// must never hold secrets; nil becomes {}. runAt 0 means now.
func (r *Runner) Enqueue(ctx context.Context, kind string, payload any, runAt int64) (string, error) {
	id, _, err := r.enqueue(ctx, kind, payload, runAt, false)
	return id, err
}

// EnqueueUnique inserts a job unless a pending job of the same kind with an
// identical payload exists; created reports which happened. Schedulers use
// it so a polling job is never queued twice.
func (r *Runner) EnqueueUnique(ctx context.Context, kind string, payload any, runAt int64) (id string, created bool, err error) {
	return r.enqueue(ctx, kind, payload, runAt, true)
}

func (r *Runner) enqueue(ctx context.Context, kind string, payload any, runAt int64, unique bool) (string, bool, error) {
	if kind == "" {
		return "", false, model.Invalid(map[string]string{"kind": "job kind is required"})
	}
	body, err := encodePayload(payload)
	if err != nil {
		return "", false, err
	}
	if runAt <= 0 {
		runAt = r.opts.Now().Unix()
	}
	j := &model.Job{ID: ids.New(), Kind: kind, Payload: body, RunAt: runAt}
	created := true
	err = r.opts.Store.Tx(ctx, func(tx *sql.Tx) error {
		if unique {
			exists, err := store.PendingJobExists(ctx, tx, kind, body)
			if err != nil {
				return err
			}
			if exists {
				created = false
				return nil
			}
		}
		return store.InsertJob(ctx, tx, j)
	})
	if err != nil {
		return "", false, err
	}
	if !created {
		return "", false, nil
	}
	if runAt <= r.opts.Now().Unix() {
		r.Kick()
	}
	return j.ID, true, nil
}

func encodePayload(payload any) (string, error) {
	if payload == nil {
		return "{}", nil
	}
	if s, ok := payload.(string); ok {
		if !json.Valid([]byte(s)) {
			return "", model.Invalid(map[string]string{"payload": "not valid JSON"})
		}
		return s, nil
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("jobs: encode payload: %w", err)
	}
	return string(b), nil
}

// Kick asks the running goroutine to tick now.
func (r *Runner) Kick() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// Run is the ticker goroutine. It returns when ctx ends.
func (r *Runner) Run(ctx context.Context) error {
	t := time.NewTicker(r.opts.Interval)
	defer t.Stop()
	r.tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			r.tick(ctx)
		case <-r.kick:
			r.tick(ctx)
		}
	}
}

func (r *Runner) tick(ctx context.Context) {
	if _, err := r.RunOnce(ctx); err != nil && ctx.Err() == nil {
		r.log.Error("tick", "err", err)
	}
}

// RunOnce runs every due periodic task and one batch of due jobs. It
// returns the number of jobs run. Concurrent calls are serialized; the
// second returns 0 at once.
func (r *Runner) RunOnce(ctx context.Context) (int, error) {
	r.mu.Lock()
	if r.inFlight {
		r.mu.Unlock()
		return 0, nil
	}
	r.inFlight = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.inFlight = false
		r.mu.Unlock()
	}()

	r.runDuePeriodics(ctx)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	return r.runDueJobs(ctx)
}

func (r *Runner) runDuePeriodics(ctx context.Context) {
	r.mu.RLock()
	list := append([]periodic(nil), r.periodics...)
	r.mu.RUnlock()
	now := r.opts.Now()
	for _, p := range list {
		if ctx.Err() != nil {
			return
		}
		last, err := r.lastRunOf(ctx, p.name)
		if err != nil {
			if ctx.Err() != nil {
				return // shutting down; a cancelled read is not an error
			}
			r.log.Error("periodic last run", "task", p.name, "err", err)
			continue
		}
		if !last.IsZero() && now.Sub(last) < p.every {
			continue
		}
		r.runPeriodic(ctx, p, now)
	}
}

// lastRunOf returns the cached last run of a periodic task, loading it from
// the meta table the first time it is asked for after start. The zero time
// means the task has never run.
func (r *Runner) lastRunOf(ctx context.Context, name string) (time.Time, error) {
	r.mu.RLock()
	last, ok := r.lastRun[name]
	r.mu.RUnlock()
	if ok {
		return last, nil
	}
	v, err := store.MetaGet(ctx, r.opts.Store.DB, metaPrefix+name)
	if err != nil {
		return time.Time{}, err
	}
	if v != "" {
		if ts, err := strconv.ParseInt(v, 10, 64); err == nil {
			last = time.Unix(ts, 0)
		}
	}
	r.mu.Lock()
	if cached, ok := r.lastRun[name]; ok {
		// A concurrent RunPeriodic recorded a newer run while we read.
		last = cached
	} else {
		r.lastRun[name] = last
	}
	r.mu.Unlock()
	return last, nil
}

// recordRun remembers that task name ran at t. The stamp is persisted only
// when the task runs less often than the ticker; a task due on every tick
// (held_expire) gains nothing from a stored stamp, and skipping it keeps an
// idle instance from writing to the database every tick. RunPeriodic (the
// CLI and tests) always persists so a manual run is visible after restart.
func (r *Runner) recordRun(ctx context.Context, name string, every time.Duration, t time.Time, force bool) error {
	r.mu.Lock()
	r.lastRun[name] = t
	r.mu.Unlock()
	if !force && every <= r.opts.Interval {
		return nil
	}
	return store.MetaSet(ctx, r.opts.Store.DB, metaPrefix+name, strconv.FormatInt(t.Unix(), 10))
}

func (r *Runner) runPeriodic(ctx context.Context, p periodic, now time.Time) {
	err := r.safely(func() error { return p.fn(ctx) })
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		r.log.Error("periodic task failed", "task", p.name, "err", err)
	} else {
		r.log.Debug("periodic task ran", "task", p.name)
	}
	// Record the run either way so a failing daily task is not retried
	// every 30 seconds.
	if err := r.recordRun(ctx, p.name, p.every, now, false); err != nil {
		if ctx.Err() != nil {
			return // shutting down mid-write; the task reruns next boot
		}
		r.log.Error("periodic last run", "task", p.name, "err", err)
	}
}

// RunPeriodic runs one periodic task by name now, regardless of schedule
// (CLI and tests). Unknown names yield 404 not_found.
func (r *Runner) RunPeriodic(ctx context.Context, name string) error {
	r.mu.RLock()
	var found *periodic
	for i := range r.periodics {
		if r.periodics[i].name == name {
			p := r.periodics[i]
			found = &p
			break
		}
	}
	r.mu.RUnlock()
	if found == nil {
		return model.NotFound("periodic task " + name)
	}
	err := r.safely(func() error { return found.fn(ctx) })
	if err != nil {
		return err
	}
	return r.recordRun(ctx, name, found.every, r.opts.Now(), true)
}

func (r *Runner) runDueJobs(ctx context.Context) (int, error) {
	now := r.opts.Now().Unix()
	jobs, err := store.DueJobs(ctx, r.opts.Store.DB, now, r.opts.Batch)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range jobs {
		if ctx.Err() != nil {
			return n, ctx.Err()
		}
		r.runJob(ctx, jobs[i])
		n++
	}
	return n, nil
}

// runJob executes one job and records the outcome.
func (r *Runner) runJob(ctx context.Context, job model.Job) {
	h, ok := r.handler(job.Kind)
	var err error
	if !ok {
		err = fmt.Errorf("%w %q", ErrNoHandler, job.Kind)
	} else {
		err = r.safely(func() error { return h(ctx, job) })
	}
	now := r.opts.Now()
	if err == nil {
		if cerr := store.CompleteJob(ctx, r.opts.Store.DB, job.ID, now.Unix(), ""); cerr != nil {
			r.log.Error("complete job", "job", job.ID, "kind", job.Kind, "err", cerr)
		}
		r.log.Debug("job done", "job", job.ID, "kind", job.Kind, "attempts", job.Attempts+1)
		return
	}
	if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		// Shutting down: leave the row due so the next start retries it.
		return
	}
	attempts := int(job.Attempts) + 1
	var re *retryError
	switch {
	case IsPermanent(err):
		r.abandon(ctx, job, now, err)
	case errors.As(err, &re):
		if attempts >= r.opts.MaxAttempts {
			r.abandon(ctx, job, now, err)
			return
		}
		r.retry(ctx, job, now.Add(re.after), attempts, err)
	default:
		if attempts >= r.opts.MaxAttempts {
			r.abandon(ctx, job, now, err)
			return
		}
		delay := Backoff[len(Backoff)-1]
		if attempts-1 < len(Backoff) {
			delay = Backoff[attempts-1]
		}
		r.retry(ctx, job, now.Add(delay), attempts, err)
	}
}

func (r *Runner) retry(ctx context.Context, job model.Job, at time.Time, attempts int, cause error) {
	if err := store.RetryJob(ctx, r.opts.Store.DB, job.ID, at.Unix(), cause.Error()); err != nil {
		r.log.Error("retry job", "job", job.ID, "err", err)
		return
	}
	r.log.Warn("job deferred", "job", job.ID, "kind", job.Kind, "attempt", attempts, "next", at.Unix(), "err", cause)
}

func (r *Runner) abandon(ctx context.Context, job model.Job, now time.Time, cause error) {
	if err := store.CompleteJob(ctx, r.opts.Store.DB, job.ID, now.Unix(), cause.Error()); err != nil {
		r.log.Error("abandon job", "job", job.ID, "err", err)
		return
	}
	r.log.Error("job abandoned", "job", job.ID, "kind", job.Kind, "attempts", job.Attempts+1, "err", cause)
	if r.opts.Audit != nil {
		r.opts.Audit(ctx, "system", "job_failed", "kind="+job.Kind+" job="+job.ID+" err="+cause.Error())
	}
}

// safely runs fn and converts a panic into an error.
func (r *Runner) safely(fn func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("jobs: panic: %v\n%s", p, debug.Stack())
		}
	}()
	return fn()
}

// Jobs lists job rows (pending only unless includeDone) for the CLI and
// doctor.
func (r *Runner) Jobs(ctx context.Context, kind string, includeDone bool, limit int) ([]model.Job, error) {
	return store.ListJobs(ctx, r.opts.Store.DB, kind, includeDone, limit)
}

// Delete removes a job row (404 when missing).
func (r *Runner) Delete(ctx context.Context, id string) error {
	if err := store.DeleteJob(ctx, r.opts.Store.DB, id); err != nil {
		if store.IsNoRows(err) {
			return model.NotFound("job")
		}
		return err
	}
	return nil
}
