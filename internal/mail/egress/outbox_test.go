package egress

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-sasl"

	"github.com/SwathiMystery/veil/internal/alias"
	"github.com/SwathiMystery/veil/internal/model"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newOutbox(t *testing.T, f *fixture, sender Sender, clock *fakeClock) *Outbox {
	t.Helper()
	opts := Options{Store: f.st, Crypto: f.cr, Sender: sender, Logger: quietLogger(), Batch: 5}
	if clock != nil {
		opts.Now = clock.Now
	}
	o, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestEnqueueDerivesVERPAndValidates(t *testing.T) {
	f := newFixture(t)
	o := newOutbox(t, f, &fakeSender{}, nil)
	ctx := context.Background()
	id, err := o.Enqueue(ctx, Item{Kind: model.OutboxForward, AliasID: f.aliasID, DestinationID: f.destID,
		Envelope: Envelope{To: []string{f.destAdr}}, Raw: []byte(testRaw)})
	if err != nil {
		t.Fatal(err)
	}
	row, err := o.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if row.EnvelopeFrom != alias.VERPAddress(id, f.domain) {
		t.Fatalf("from = %s", row.EnvelopeFrom)
	}
	if row.Status != model.OutboxQueued || len(row.RawSenc) == 0 || row.RawSenc[0] == 'F' {
		t.Fatalf("row = %+v", row)
	}
	pt, err := f.cr.DecS("outbox", id, "raw_senc", row.RawSenc)
	if err != nil || string(pt) != testRaw {
		t.Fatalf("raw round trip: %v %q", err, pt)
	}

	bad := []Item{
		{Kind: "nope", AliasID: f.aliasID, Envelope: Envelope{To: []string{"x@y.test"}}, Raw: []byte("x")},
		{Kind: model.OutboxReply, AliasID: f.aliasID, Envelope: Envelope{To: []string{"x@y.test"}}},
		{Kind: model.OutboxReply, AliasID: f.aliasID, Raw: []byte("x")},
		{Kind: model.OutboxReply, Envelope: Envelope{To: []string{"x@y.test"}}, Raw: []byte("x")},
		{Kind: model.OutboxReply, Envelope: Envelope{From: "b+x@other.test", To: []string{"x@y.test"}}, Raw: []byte("x")},
		{Kind: model.OutboxReply, Envelope: Envelope{From: "b+x@alias.test", To: []string{"not an address"}}, Raw: []byte("x")},
	}
	for i, it := range bad {
		if _, err := o.Enqueue(ctx, it); !errors.Is(err, model.ErrInvalid) {
			t.Fatalf("case %d: err = %v", i, err)
		}
	}
	if _, err := o.Enqueue(ctx, Item{Kind: model.OutboxReply, AliasID: "nope", Envelope: Envelope{To: []string{"x@y.test"}}, Raw: []byte("x")}); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("unknown alias: %v", err)
	}
	// Explicit From on a managed domain is accepted for verify mail.
	if _, err := o.Enqueue(ctx, Item{Kind: model.OutboxVerify, Envelope: Envelope{From: "noreply@ALIAS.test", To: []string{"x@y.test"}}, Raw: []byte("x")}); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestOutboxDeliversAndUpdatesCounters(t *testing.T) {
	f := newFixture(t)
	fs := &fakeSender{}
	o := newOutbox(t, f, fs, nil)
	ctx := context.Background()
	msgID := f.insertMessage(t, model.MessageStored)
	id, err := o.Enqueue(ctx, Item{Kind: model.OutboxForward, MessageID: msgID, AliasID: f.aliasID, DestinationID: f.destID,
		Envelope: Envelope{To: []string{f.destAdr}}, Raw: []byte(testRaw)})
	if err != nil {
		t.Fatal(err)
	}
	n, err := o.RunOnce(ctx)
	if err != nil || n != 1 {
		t.Fatalf("RunOnce = %d, %v", n, err)
	}
	if fs.count() != 1 || fs.sent[0].To[0] != f.destAdr || string(fs.raws[0]) != testRaw {
		t.Fatalf("sent = %+v", fs.sent)
	}
	row, _ := o.Get(ctx, id)
	if row.Status != model.OutboxSent || row.RawSenc != nil || row.DoneAt == 0 || row.Attempts != 1 {
		t.Fatalf("row = %+v", row)
	}
	if s := f.str(t, `SELECT status FROM message WHERE id = ?`, msgID); s != model.MessageForwarded {
		t.Fatalf("message status = %s", s)
	}
	if f.int(t, `SELECT forwarded_at FROM message WHERE id = ?`, msgID) == 0 {
		t.Fatal("forwarded_at not set")
	}
	if f.int(t, `SELECT n_forwarded FROM alias WHERE id = ?`, f.aliasID) != 1 {
		t.Fatal("n_forwarded not bumped")
	}
	// Nothing left to do.
	if n, _ := o.RunOnce(ctx); n != 0 {
		t.Fatalf("second run claimed %d", n)
	}
	views, err := o.List(ctx, "")
	if err != nil || len(views) != 1 || views[0].AliasAddress != f.aliasAd || views[0].EnvelopeTo[0] != f.destAdr {
		t.Fatalf("views = %+v err=%v", views, err)
	}
	if _, err := o.List(ctx, "weird"); !errors.Is(err, model.ErrInvalid) {
		t.Fatal("bad status filter must be 422")
	}
}

func TestOutboxTemporaryBackoffThenFailed(t *testing.T) {
	f := newFixture(t)
	fs := &fakeSender{fail: errors.New("451 try later")}
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	o := newOutbox(t, f, fs, clock)
	ctx := context.Background()
	msgID := f.insertMessage(t, model.MessageQueued)
	id, err := o.Enqueue(ctx, Item{Kind: model.OutboxReply, MessageID: msgID, AliasID: f.aliasID,
		Envelope: Envelope{To: []string{"contact@shop.test"}}, Raw: []byte(testRaw)})
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range Backoff {
		n, err := o.RunOnce(ctx)
		if err != nil || n != 1 {
			t.Fatalf("attempt %d: RunOnce = %d, %v", i+1, n, err)
		}
		row, _ := o.Get(ctx, id)
		if row.Status != model.OutboxQueued || int(row.Attempts) != i+1 {
			t.Fatalf("attempt %d: row = %+v", i+1, row)
		}
		if row.NextAttemptAt != clock.Now().Add(d).Unix() {
			t.Fatalf("attempt %d: next = %d want +%v", i+1, row.NextAttemptAt-clock.Now().Unix(), d)
		}
		if !strings.Contains(row.LastError, "try later") {
			t.Fatalf("last_error = %q", row.LastError)
		}
		// Not due yet.
		if n, _ := o.RunOnce(ctx); n != 0 {
			t.Fatal("row ran before its next_attempt_at")
		}
		clock.Advance(d)
	}
	// Eighth attempt exhausts the schedule.
	if n, _ := o.RunOnce(ctx); n != 1 {
		t.Fatal("final attempt did not run")
	}
	row, _ := o.Get(ctx, id)
	if row.Status != model.OutboxFailed || row.Attempts != int64(len(Backoff)+1) || row.DoneAt == 0 {
		t.Fatalf("row = %+v", row)
	}
	if len(row.RawSenc) == 0 {
		t.Fatal("failed rows keep their bytes for retry")
	}
	if s := f.str(t, `SELECT status FROM message WHERE id = ?`, msgID); s != model.MessageFailed {
		t.Fatalf("message status = %s", s)
	}
	// A system message landed in the inbox for the alias.
	if f.int(t, `SELECT COUNT(*) FROM message WHERE channel = 'system' AND alias_id = ?`, f.aliasID) != 1 {
		t.Fatal("system message missing")
	}
	var subj []byte
	sysID := f.str(t, `SELECT id FROM message WHERE channel = 'system'`)
	subj = []byte(f.str(t, `SELECT subject_enc FROM message WHERE id = ?`, sysID))
	pt, err := f.cr.Dec("message", sysID, "subject_enc", subj)
	if err != nil || !strings.HasPrefix(string(pt), "Could not deliver to contact@shop.test") {
		t.Fatalf("subject = %q err=%v", pt, err)
	}

	// Retry succeeds once the sender recovers.
	fs.mu.Lock()
	fs.fail = nil
	fs.mu.Unlock()
	if err := o.Retry(ctx, id); err != nil {
		t.Fatalf("Retry: %v", err)
	}
	row, _ = o.Get(ctx, id)
	if row.Status != model.OutboxQueued || row.Attempts != 0 {
		t.Fatalf("after retry: %+v", row)
	}
	if s := f.str(t, `SELECT status FROM message WHERE id = ?`, msgID); s != model.MessageQueued {
		t.Fatalf("message status after retry = %s", s)
	}
	if n, _ := o.RunOnce(ctx); n != 1 {
		t.Fatal("retry did not run")
	}
	row, _ = o.Get(ctx, id)
	if row.Status != model.OutboxSent {
		t.Fatalf("after retry run: %+v", row)
	}
	if f.int(t, `SELECT n_replied FROM alias WHERE id = ?`, f.aliasID) != 1 {
		t.Fatal("n_replied not bumped")
	}
	if err := o.Retry(ctx, id); !errors.Is(err, model.ErrConflict) && (err == nil || !strings.Contains(err.Error(), "not_retryable")) {
		t.Fatalf("retry of sent row: %v", err)
	}
}

func TestOutboxPermanentFailure(t *testing.T) {
	f := newFixture(t)
	fs := &fakeSender{fail: errors.New("550 no such user"), perm: true}
	o := newOutbox(t, f, fs, nil)
	ctx := context.Background()
	msgID := f.insertMessage(t, model.MessageQueued)
	id, err := o.Enqueue(ctx, Item{Kind: model.OutboxSend, MessageID: msgID, AliasID: f.aliasID,
		Envelope: Envelope{To: []string{"nobody@shop.test"}}, Raw: []byte(testRaw)})
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := o.RunOnce(ctx); n != 1 {
		t.Fatal("not run")
	}
	row, _ := o.Get(ctx, id)
	if row.Status != model.OutboxFailed || row.Attempts != 1 || !strings.Contains(row.LastError, "no such user") {
		t.Fatalf("row = %+v", row)
	}
	if s := f.str(t, `SELECT error FROM message WHERE id = ?`, msgID); !strings.Contains(s, "no such user") {
		t.Fatalf("message error = %q", s)
	}
	if f.int(t, `SELECT COUNT(*) FROM message WHERE channel = 'system'`) != 1 {
		t.Fatal("system message missing")
	}
	// Delete marks the waiting message failed and removes the row.
	if err := o.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Get(ctx, id); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if err := o.Delete(ctx, id); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestOutboxSkipsUnhealthyDestination(t *testing.T) {
	f := newFixture(t)
	fs := &fakeSender{}
	o := newOutbox(t, f, fs, nil)
	ctx := context.Background()
	mustExec(t, f.st, `UPDATE destination SET unhealthy_at = ?, hard_bounces = 3 WHERE id = ?`, time.Now().Unix(), f.destID)
	if _, err := o.Enqueue(ctx, Item{Kind: model.OutboxForward, AliasID: f.aliasID, DestinationID: f.destID,
		Envelope: Envelope{To: []string{f.destAdr}}, Raw: []byte(testRaw)}); err != nil {
		t.Fatal(err)
	}
	// A reply with no destination still flows.
	if _, err := o.Enqueue(ctx, Item{Kind: model.OutboxReply, AliasID: f.aliasID,
		Envelope: Envelope{To: []string{"c@shop.test"}}, Raw: []byte(testRaw)}); err != nil {
		t.Fatal(err)
	}
	if n, _ := o.RunOnce(ctx); n != 1 || fs.count() != 1 {
		t.Fatalf("claimed %d sent %d", n, fs.count())
	}
	if n, err := o.Backlog(ctx); err != nil || n != 1 {
		t.Fatalf("backlog = %d %v", n, err)
	}
	if err := o.MarkDestinationHealthy(ctx, f.destID); err != nil {
		t.Fatal(err)
	}
	if n, _ := o.RunOnce(ctx); n != 1 || fs.count() != 2 {
		t.Fatalf("after healthy: claimed %d sent %d", n, fs.count())
	}
	if err := o.MarkDestinationHealthy(ctx, "missing"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("missing destination: %v", err)
	}
}

func TestOutboxNoEgressParksQueue(t *testing.T) {
	f := newFixture(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	configured := false
	fs := &fakeSender{}
	o, err := New(Options{Store: f.st, Crypto: f.cr, Logger: quietLogger(), Now: clock.Now,
		SenderFunc: func(context.Context) (Sender, error) {
			if !configured {
				return nil, fmt.Errorf("settings: %w", ErrNoEgress)
			}
			return fs, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := o.Enqueue(ctx, Item{Kind: model.OutboxReply, AliasID: f.aliasID, Envelope: Envelope{To: []string{"c@shop.test"}}, Raw: []byte(testRaw)})
	if err != nil {
		t.Fatal(err)
	}
	// Scans while unconfigured claim nothing and never touch the row, even
	// well past the whole backoff schedule.
	for i := 0; i < 10; i++ {
		if n, err := o.RunOnce(ctx); n != 0 || err != nil {
			t.Fatalf("scan %d claimed %d, %v", i, n, err)
		}
		clock.Advance(24 * time.Hour)
	}
	row, _ := o.Get(ctx, id)
	if row.Status != model.OutboxQueued || row.Attempts != 0 || !strings.Contains(row.LastError, "not configured") {
		t.Fatalf("row = %+v", row)
	}
	// Once egress exists the waiting row goes out on the first scan.
	configured = true
	if n, _ := o.RunOnce(ctx); n != 1 || fs.count() != 1 {
		t.Fatalf("after configuration: claimed %d sent %d", n, fs.count())
	}
	if row, _ = o.Get(ctx, id); row.Status != model.OutboxSent {
		t.Fatalf("row = %+v", row)
	}
	// Default SenderFunc reads the settings table: unset means ErrNoEgress.
	o2, _ := New(Options{Store: f.st, Crypto: f.cr, Logger: quietLogger()})
	if _, err := o2.Sender(ctx); !errors.Is(err, ErrNoEgress) {
		t.Fatalf("default sender: %v", err)
	}
}

// panicSender panics on the first Send and delivers afterwards.
type panicSender struct {
	fakeSender
	panicked bool
}

func (s *panicSender) Send(ctx context.Context, env Envelope, raw []byte) (bool, error) {
	if !s.panicked {
		s.panicked = true
		var m map[string]int
		m["boom"] = 1 // nil map write
	}
	return s.fakeSender.Send(ctx, env, raw)
}

func TestOutboxRecoversFromPanic(t *testing.T) {
	f := newFixture(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	ps := &panicSender{}
	o := newOutbox(t, f, ps, clock)
	ctx := context.Background()
	id, err := o.Enqueue(ctx, Item{Kind: model.OutboxReply, AliasID: f.aliasID, Envelope: Envelope{To: []string{"c@shop.test"}}, Raw: []byte(testRaw)})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := o.RunOnce(ctx); n != 1 || err != nil {
		t.Fatalf("RunOnce = %d, %v", n, err)
	}
	row, _ := o.Get(ctx, id)
	if row.Status != model.OutboxQueued || row.Attempts != 1 || !strings.Contains(row.LastError, "panicked") {
		t.Fatalf("row after panic = %+v", row)
	}
	clock.Advance(2 * time.Minute)
	if n, _ := o.RunOnce(ctx); n != 1 || ps.count() != 1 {
		t.Fatalf("retry: claimed %d sent %d", n, ps.count())
	}
}

// cancelSender cancels the worker context during its first Send.
type cancelSender struct {
	fakeSender
	cancel context.CancelFunc
}

func (s *cancelSender) Send(ctx context.Context, env Envelope, raw []byte) (bool, error) {
	s.cancel()
	return s.fakeSender.Send(ctx, env, raw)
}

func TestOutboxShutdownPutsRowsBackUntouched(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cs := &cancelSender{cancel: cancel}
	o := newOutbox(t, f, cs, nil)
	var ids []string
	for i := 0; i < 3; i++ {
		id, err := o.Enqueue(context.Background(), Item{Kind: model.OutboxReply, AliasID: f.aliasID, Envelope: Envelope{To: []string{"c@shop.test"}}, Raw: []byte(testRaw)})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if n, err := o.RunOnce(ctx); n != 3 || err != nil {
		t.Fatalf("RunOnce = %d, %v", n, err)
	}
	// The first row was sent; the other two are back in queued with no
	// attempt counted and nothing left in sending.
	sent, queued := 0, 0
	for _, id := range ids {
		row, err := o.Get(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		switch row.Status {
		case model.OutboxSent:
			sent++
		case model.OutboxQueued:
			queued++
			if row.Attempts != 0 || row.LastError != "" {
				t.Errorf("put back row = %+v", row)
			}
		default:
			t.Errorf("row %s left in %s", id, row.Status)
		}
	}
	if sent != 1 || queued != 2 {
		t.Errorf("sent=%d queued=%d", sent, queued)
	}
}

func TestEnqueueTxRollsBackWithCaller(t *testing.T) {
	f := newFixture(t)
	o := newOutbox(t, f, &fakeSender{}, nil)
	ctx := context.Background()
	boom := errors.New("caller failed")
	err := f.st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := o.EnqueueTx(ctx, tx, Item{Kind: model.OutboxReply, AliasID: f.aliasID, Envelope: Envelope{To: []string{"c@shop.test"}}, Raw: []byte(testRaw)}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("tx err = %v", err)
	}
	if n, _ := o.Backlog(ctx); n != 0 {
		t.Fatalf("outbox row survived the rollback: backlog %d", n)
	}
}

type recordingSigner struct {
	domains []string
}

func (s *recordingSigner) Sign(_ context.Context, domain string, raw []byte) ([]byte, error) {
	s.domains = append(s.domains, domain)
	return append([]byte("DKIM-Signature: v=1; d="+domain+"\r\n"), raw...), nil
}

func TestOutboxSignsUnlessRelaySigns(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for _, relaySigns := range []bool{false, true} {
		fs := &fakeSender{signs: relaySigns}
		sg := &recordingSigner{}
		o, err := New(Options{Store: f.st, Crypto: f.cr, Sender: fs, Signer: sg, Logger: quietLogger()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := o.Enqueue(ctx, Item{Kind: model.OutboxReply, AliasID: f.aliasID, Envelope: Envelope{To: []string{"c@shop.test"}}, Raw: []byte(testRaw)}); err != nil {
			t.Fatal(err)
		}
		if n, _ := o.RunOnce(ctx); n != 1 || fs.count() != 1 {
			t.Fatal("not delivered")
		}
		signed := strings.HasPrefix(string(fs.raws[0]), "DKIM-Signature:")
		if relaySigns && (signed || len(sg.domains) != 0) {
			t.Fatal("relay_signs=1 must skip signing")
		}
		if !relaySigns && (!signed || len(sg.domains) != 1 || sg.domains[0] != f.domain) {
			t.Fatalf("expected signature for %s: signed=%v domains=%v", f.domain, signed, sg.domains)
		}
	}
}

func TestOutboxRunLoopAndKick(t *testing.T) {
	f := newFixture(t)
	fs := &fakeSender{}
	o, err := New(Options{Store: f.st, Crypto: f.cr, Sender: fs, Logger: quietLogger(), Interval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// A row stuck in sending from a crash is requeued at start.
	stuck, _ := o.Enqueue(ctx, Item{Kind: model.OutboxReply, AliasID: f.aliasID, Envelope: Envelope{To: []string{"c@shop.test"}}, Raw: []byte(testRaw)})
	mustExec(t, f.st, `UPDATE outbox SET status = 'sending' WHERE id = ?`, stuck)
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()
	waitFor(t, func() bool { return fs.count() == 1 })
	// Enqueue kicks the loop without waiting for the ticker.
	if _, err := o.Enqueue(ctx, Item{Kind: model.OutboxReply, AliasID: f.aliasID, Envelope: Envelope{To: []string{"d@shop.test"}}, Raw: []byte(testRaw)}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return fs.count() == 2 })
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

func TestOutboxTest(t *testing.T) {
	f := newFixture(t)
	rs := startServer(t, false, []string{sasl.Plain})
	r := rs.relay(t, false, "relayuser", "s3cret")
	o := newOutbox(t, f, r, nil)
	ctx := context.Background()

	if _, _, err := o.Test(ctx, "stranger@else.test"); !errors.Is(err, model.ErrInvalid) {
		t.Fatalf("unverified destination: %v", err)
	}
	ok, detail, err := o.Test(ctx, f.destAdr)
	if err != nil || !ok {
		t.Fatalf("Test: ok=%v detail=%q err=%v", ok, detail, err)
	}
	msgs := rs.messages()
	if len(msgs) != 1 || msgs[0].To[0] != f.destAdr || !strings.HasPrefix(msgs[0].From, "b+") || !strings.HasSuffix(msgs[0].From, "@"+f.domain) {
		t.Fatalf("relay got %+v", msgs)
	}
	if !strings.Contains(string(msgs[0].Data), "Subject: veil egress test") {
		t.Fatalf("data = %q", msgs[0].Data)
	}
	// A relay failure is ok=false with detail, not an error.
	_ = rs.srv.Close()
	ok, detail, err = o.Test(ctx, f.destAdr)
	if err != nil || ok || !strings.Contains(detail, "temporary failure") {
		t.Fatalf("after close: ok=%v detail=%q err=%v", ok, detail, err)
	}
	// Without a domain: 409 no_domain.
	mustExec(t, f.st, `DELETE FROM alias`)
	mustExec(t, f.st, `DELETE FROM domain`)
	if _, _, err := o.Test(ctx, f.destAdr); !errors.Is(err, model.ErrConflict) && (err == nil || !strings.Contains(err.Error(), "no_domain")) {
		t.Fatalf("no domain: %v", err)
	}
}

func TestOutboxEndToEndThroughRelay(t *testing.T) {
	f := newFixture(t)
	rs := startServer(t, false, []string{sasl.Plain})
	r := rs.relay(t, false, "relayuser", "s3cret")
	o := newOutbox(t, f, r, nil)
	ctx := context.Background()
	msgID := f.insertMessage(t, model.MessageStored)
	id, err := o.Enqueue(ctx, Item{Kind: model.OutboxForward, MessageID: msgID, AliasID: f.aliasID, DestinationID: f.destID,
		Envelope: Envelope{To: []string{f.destAdr}}, Raw: []byte(testRaw)})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := o.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("RunOnce = %d %v", n, err)
	}
	msgs := rs.messages()
	if len(msgs) != 1 || msgs[0].From != alias.VERPAddress(id, f.domain) || msgs[0].To[0] != f.destAdr {
		t.Fatalf("relay got %+v", msgs)
	}
	row, _ := o.Get(ctx, id)
	if row.Status != model.OutboxSent {
		t.Fatalf("row = %+v", row)
	}
}
