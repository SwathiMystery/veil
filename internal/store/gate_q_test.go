package store

import (
	"context"
	"testing"

	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
)

// TestGetDomainByHost: a name match wins over a reply_domain match, a
// worker mode domain wins among several sharing a reply_domain, and an
// unknown host is sql.ErrNoRows.
func TestGetDomainByHost(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	rows := []*model.Domain{
		{ID: "a", Name: "a.test", ReplyDomain: "reply.test", Backend: model.BackendNativeSMTP, CreatedAt: 1},
		{ID: "b", Name: "b.test", ReplyDomain: "reply.test", Backend: model.BackendCloudflareWorker, CreatedAt: 2},
		{ID: "c", Name: "reply.test", ReplyDomain: "other.test", Backend: model.BackendCloudflareRules, CreatedAt: 3},
	}
	for _, d := range rows {
		if err := InsertDomain(ctx, s.DB, d); err != nil {
			t.Fatal(err)
		}
	}
	got, err := GetDomainByHost(ctx, s.DB, "reply.test")
	if err != nil || got.ID != "c" {
		t.Fatalf("name must win: %v %+v", err, got)
	}
	got, err = GetDomainByHost(ctx, s.DB, "other.test")
	if err != nil || got.ID != "c" {
		t.Fatalf("reply_domain match: %v %+v", err, got)
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM domain WHERE id = 'c'`); err != nil {
		t.Fatal(err)
	}
	got, err = GetDomainByHost(ctx, s.DB, "reply.test")
	if err != nil || got.ID != "b" {
		t.Fatalf("worker mode must win among reply_domain matches: %v %+v", err, got)
	}
	if _, err := GetDomainByHost(ctx, s.DB, "nope.test"); !IsNoRows(err) {
		t.Fatalf("unknown host: %v", err)
	}
}

// TestRevokeAllTokens cuts every live token once and leaves revoked_at of
// already revoked rows alone.
func TestRevokeAllTokens(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	for i, scope := range []string{"cli", "ext", "smtp"} {
		tok := &model.APIToken{ID: ids.New(), Name: scope, Prefix: "p" + string(rune('a'+i)), TokenHash: []byte{byte(i), 1}, Scope: scope, CreatedAt: 1}
		if err := InsertToken(ctx, s.DB, tok); err != nil {
			t.Fatal(err)
		}
		if scope == "smtp" {
			if _, err := RevokeToken(ctx, s.DB, tok.ID, 5); err != nil {
				t.Fatal(err)
			}
		}
	}
	n, err := RevokeAllTokens(ctx, s.DB, 10)
	if err != nil || n != 2 {
		t.Fatalf("revoke all: %d %v", n, err)
	}
	live, err := ListTokens(ctx, s.DB, false)
	if err != nil || len(live) != 0 {
		t.Fatalf("live tokens after revoke all: %d %v", len(live), err)
	}
	all, err := ListTokens(ctx, s.DB, true)
	if err != nil || len(all) != 3 {
		t.Fatalf("all tokens: %d %v", len(all), err)
	}
	for _, tok := range all {
		want := int64(10)
		if tok.Scope == "smtp" {
			want = 5
		}
		if tok.RevokedAt != want {
			t.Fatalf("%s revoked_at %d want %d", tok.Scope, tok.RevokedAt, want)
		}
	}
	n, err = RevokeAllTokens(ctx, s.DB, 11)
	if err != nil || n != 0 {
		t.Fatalf("second revoke all: %d %v", n, err)
	}
}

// TestOutboxWaitingAndUntouched: MarkOutboxWaiting stamps due queued rows
// once without counting an attempt; RequeueOutboxUntouched returns only a
// sending row to queued and keeps attempts and next_attempt_at.
func TestOutboxWaitingAndUntouched(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	destID, aliasID := seedOutboxFixture(t, s)
	mk := func(due int64) string {
		o := &model.Outbox{ID: ids.New(), AliasID: aliasID, DestinationID: destID, Kind: model.OutboxForward,
			EnvelopeFrom: "b+x@d.test", EnvelopeTo: EncodeEnvelopeTo([]string{"o@i.test"}), RawSenc: []byte{1, 2},
			NextAttemptAt: due, CreatedAt: 1}
		if err := InsertOutbox(ctx, s.DB, o); err != nil {
			t.Fatal(err)
		}
		return o.ID
	}
	due, later := mk(100), mk(1000)
	if err := MarkOutboxWaiting(ctx, s.DB, 500, "egress: not configured"); err != nil {
		t.Fatal(err)
	}
	d, _ := GetOutbox(ctx, s.DB, due)
	l, _ := GetOutbox(ctx, s.DB, later)
	if d.LastError != "egress: not configured" || d.Attempts != 0 || d.Status != model.OutboxQueued {
		t.Fatalf("due row: %+v", d)
	}
	if l.LastError != "" {
		t.Fatalf("row not yet due was stamped: %+v", l)
	}

	rows, err := s.ClaimOutbox(ctx, 500, 10)
	if err != nil || len(rows) != 1 || rows[0].ID != due || rows[0].Status != model.OutboxSending {
		t.Fatalf("claim: %v %+v", err, rows)
	}
	if err := RequeueOutboxUntouched(ctx, s.DB, due); err != nil {
		t.Fatal(err)
	}
	d, _ = GetOutbox(ctx, s.DB, due)
	if d.Status != model.OutboxQueued || d.Attempts != 0 || d.NextAttemptAt != 100 || d.LastError != "egress: not configured" {
		t.Fatalf("after put back: %+v", d)
	}
	// A row that is not sending is left alone.
	if err := FailOutbox(ctx, s.DB, due, 600, "boom"); err != nil {
		t.Fatal(err)
	}
	if err := RequeueOutboxUntouched(ctx, s.DB, due); err != nil {
		t.Fatal(err)
	}
	d, _ = GetOutbox(ctx, s.DB, due)
	if d.Status != model.OutboxFailed {
		t.Fatalf("failed row was requeued: %+v", d)
	}
}
