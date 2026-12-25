package store

import (
	"context"
	"testing"

	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
)

func seedOutboxFixture(t *testing.T, s *Store) (destID, aliasID string) {
	t.Helper()
	ctx := context.Background()
	domID, identID := ids.New(), ids.New()
	destID, aliasID = ids.New(), ids.New()
	stmts := []struct {
		q    string
		args []any
	}{
		{`INSERT INTO domain (id, name, reply_domain, backend, created_at) VALUES (?, 'd.test', 'd.test', 'native_smtp', 1)`, []any{domID}},
		{`INSERT INTO destination (id, kind, address, verified_at, created_at) VALUES (?, 'email', 'o@i.test', 1, 1)`, []any{destID}},
		{`INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at) VALUES (?, X'00', X'00', 1, 1)`, []any{identID}},
		{`INSERT INTO alias (id, identity_id, domain_id, local_part, address, format, destination_id, created_at, updated_at) VALUES (?, ?, ?, 'a', 'a@d.test', 'custom', ?, 1, 1)`, []any{aliasID, identID, domID, destID}},
	}
	for _, st := range stmts {
		if _, err := s.DB.ExecContext(ctx, st.q, st.args...); err != nil {
			t.Fatalf("%s: %v", st.q, err)
		}
	}
	return destID, aliasID
}

func TestOutboxClaimAndTransitions(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	destID, aliasID := seedOutboxFixture(t, s)
	mk := func(due int64, dest string) string {
		o := &model.Outbox{ID: ids.New(), AliasID: aliasID, DestinationID: dest, Kind: model.OutboxForward,
			EnvelopeFrom: "b+x@d.test", EnvelopeTo: EncodeEnvelopeTo([]string{"o@i.test"}), RawSenc: []byte{1, 2},
			NextAttemptAt: due, CreatedAt: 1}
		if err := InsertOutbox(ctx, s.DB, o); err != nil {
			t.Fatal(err)
		}
		return o.ID
	}
	due := mk(100, destID)
	later := mk(200, destID)
	noDest := mk(100, "")

	rows, err := s.ClaimOutbox(ctx, 150, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("claimed %d", len(rows))
	}
	for _, r := range rows {
		if r.Status != model.OutboxSending || (r.ID != due && r.ID != noDest) {
			t.Fatalf("row %+v", r)
		}
	}
	if rows, _ := s.ClaimOutbox(ctx, 150, 10); len(rows) != 0 {
		t.Fatal("sending rows claimed twice")
	}
	// Unhealthy destination parks the later row even once due.
	if _, err := s.DB.ExecContext(ctx, `UPDATE destination SET unhealthy_at = 1 WHERE id = ?`, destID); err != nil {
		t.Fatal(err)
	}
	if rows, _ := s.ClaimOutbox(ctx, 500, 10); len(rows) != 0 {
		t.Fatal("unhealthy destination row claimed")
	}
	if err := MarkDestinationHealthy(ctx, s.DB, destID); err != nil {
		t.Fatal(err)
	}
	if rows, _ := s.ClaimOutbox(ctx, 500, 10); len(rows) != 1 || rows[0].ID != later {
		t.Fatalf("after healthy: %+v", rows)
	}

	if err := MarkOutboxSent(ctx, s.DB, due, 160); err != nil {
		t.Fatal(err)
	}
	o, _ := GetOutbox(ctx, s.DB, due)
	if o.Status != model.OutboxSent || o.RawSenc != nil || o.Attempts != 1 || o.DoneAt != 160 {
		t.Fatalf("sent row = %+v", o)
	}
	if err := RescheduleOutbox(ctx, s.DB, noDest, 400, "451 later"); err != nil {
		t.Fatal(err)
	}
	o, _ = GetOutbox(ctx, s.DB, noDest)
	if o.Status != model.OutboxQueued || o.NextAttemptAt != 400 || o.Attempts != 1 || o.LastError != "451 later" {
		t.Fatalf("rescheduled row = %+v", o)
	}
	if err := FailOutbox(ctx, s.DB, noDest, 500, "550 no"); err != nil {
		t.Fatal(err)
	}
	o, _ = GetOutbox(ctx, s.DB, noDest)
	if o.Status != model.OutboxFailed || len(o.RawSenc) == 0 || o.Attempts != 2 {
		t.Fatalf("failed row = %+v", o)
	}
	if err := RequeueOutbox(ctx, s.DB, noDest, 600); err != nil {
		t.Fatal(err)
	}
	o, _ = GetOutbox(ctx, s.DB, noDest)
	if o.Status != model.OutboxQueued || o.Attempts != 0 || o.DoneAt != 0 || o.LastError != "" {
		t.Fatalf("requeued row = %+v", o)
	}
	if n, err := ResetSendingOutbox(ctx, s.DB, 700); err != nil || n != 1 {
		t.Fatalf("reset = %d %v", n, err)
	}
	if n, _ := CountOutboxBacklog(ctx, s.DB); n != 2 {
		t.Fatalf("backlog = %d", n)
	}
	views, err := OutboxViews(ctx, s.DB, model.OutboxQueued, 0)
	if err != nil || len(views) != 2 || views[0].AliasAddress != "a@d.test" || views[0].EnvelopeTo[0] != "o@i.test" {
		t.Fatalf("views = %+v %v", views, err)
	}
	if err := BounceOutbox(ctx, s.DB, due, 800, "5.1.1"); err != nil {
		t.Fatal(err)
	}
	if err := BounceOutbox(ctx, s.DB, "missing", 800, "x"); !IsNoRows(err) {
		t.Fatalf("bounce missing: %v", err)
	}
	if err := DeleteOutbox(ctx, s.DB, due); err != nil {
		t.Fatal(err)
	}
	if err := DeleteOutbox(ctx, s.DB, due); !IsNoRows(err) {
		t.Fatalf("delete missing: %v", err)
	}
	if DecodeEnvelopeTo("garbage")[0:0] == nil || len(DecodeEnvelopeTo("garbage")) != 0 {
		t.Fatal("malformed envelope_to must decode to an empty slice")
	}
}

func TestDestinationHardBounces(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	destID, _ := seedOutboxFixture(t, s)
	for i := 1; i <= 3; i++ {
		n, unhealthy, err := RecordDestinationHardBounce(ctx, s.DB, destID, int64(100+i), 3)
		if err != nil || n != int64(i) || unhealthy != (i == 3) {
			t.Fatalf("bounce %d: n=%d unhealthy=%v err=%v", i, n, unhealthy, err)
		}
	}
	var at int64
	if err := s.DB.QueryRowContext(ctx, `SELECT unhealthy_at FROM destination WHERE id = ?`, destID).Scan(&at); err != nil || at != 103 {
		t.Fatalf("unhealthy_at = %d %v", at, err)
	}
	// A fourth bounce keeps the first unhealthy_at.
	if _, unhealthy, _ := RecordDestinationHardBounce(ctx, s.DB, destID, 200, 3); !unhealthy {
		t.Fatal("still unhealthy")
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT unhealthy_at FROM destination WHERE id = ?`, destID).Scan(&at); err != nil || at != 103 {
		t.Fatalf("unhealthy_at changed to %d", at)
	}
	if _, _, err := RecordDestinationHardBounce(ctx, s.DB, "missing", 1, 3); !IsNoRows(err) {
		t.Fatalf("missing destination: %v", err)
	}
}

func TestJobQueries(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	a := &model.Job{ID: ids.New(), Kind: "k", Payload: `{"x":1}`, RunAt: 10}
	b := &model.Job{ID: ids.New(), Kind: "k", Payload: `{"x":2}`, RunAt: 30}
	for _, j := range []*model.Job{a, b} {
		if err := InsertJob(ctx, s.DB, j); err != nil {
			t.Fatal(err)
		}
	}
	due, err := DueJobs(ctx, s.DB, 20, 10)
	if err != nil || len(due) != 1 || due[0].ID != a.ID {
		t.Fatalf("due = %+v %v", due, err)
	}
	if ok, _ := PendingJobExists(ctx, s.DB, "k", `{"x":2}`); !ok {
		t.Fatal("pending b not found")
	}
	if ok, _ := PendingJobExists(ctx, s.DB, "k", `{"x":3}`); ok {
		t.Fatal("phantom pending job")
	}
	if err := RetryJob(ctx, s.DB, a.ID, 50, "boom"); err != nil {
		t.Fatal(err)
	}
	j, _ := GetJob(ctx, s.DB, a.ID)
	if j.Attempts != 1 || j.RunAt != 50 || j.LastError != "boom" || j.DoneAt != 0 {
		t.Fatalf("retried = %+v", j)
	}
	if err := CompleteJob(ctx, s.DB, a.ID, 60, ""); err != nil {
		t.Fatal(err)
	}
	if ok, _ := PendingJobExists(ctx, s.DB, "k", `{"x":1}`); ok {
		t.Fatal("done job still pending")
	}
	pending, _ := ListJobs(ctx, s.DB, "k", false, 0)
	all, _ := ListJobs(ctx, s.DB, "", true, 0)
	if len(pending) != 1 || len(all) != 2 {
		t.Fatalf("pending=%d all=%d", len(pending), len(all))
	}
	if n, _ := DeleteDoneJobs(ctx, s.DB, 100); n != 1 {
		t.Fatalf("deleted %d", n)
	}
	if err := DeleteJob(ctx, s.DB, b.ID); err != nil {
		t.Fatal(err)
	}
	if err := DeleteJob(ctx, s.DB, b.ID); !IsNoRows(err) {
		t.Fatalf("delete missing: %v", err)
	}
	if v, _ := MetaGet(ctx, s.DB, "nothing"); v != "" {
		t.Fatal("missing meta must be empty")
	}
	if err := MetaSet(ctx, s.DB, "k", "1"); err != nil {
		t.Fatal(err)
	}
	if err := MetaSet(ctx, s.DB, "k", "2"); err != nil {
		t.Fatal(err)
	}
	if v, _ := MetaGet(ctx, s.DB, "k"); v != "2" {
		t.Fatalf("meta = %q", v)
	}
}
