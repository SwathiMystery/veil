package egress

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/SwathiMystery/veil/internal/model"
)

const dsnHard = "From: MAILER-DAEMON@mx.inbox.test\r\n" +
	"To: b+x@alias.test\r\n" +
	"Subject: Undelivered Mail Returned to Sender\r\n" +
	"Content-Type: multipart/report; report-type=delivery-status; boundary=\"B\"\r\n\r\n" +
	"--B\r\nContent-Type: text/plain\r\n\r\nThis is the mail system.\r\n" +
	"--B\r\nContent-Type: message/delivery-status\r\n\r\n" +
	"Reporting-MTA: dns; mx.inbox.test\r\n\r\n" +
	"Final-Recipient: rfc822; owner@inbox.test\r\n" +
	"Action: failed\r\n" +
	"Status: 5.1.1\r\n" +
	"Diagnostic-Code: smtp; 550 5.1.1 The email account does not exist\r\n" +
	"--B--\r\n"

const dsnSoft = "Subject: Delayed Mail\r\n\r\nFinal-Recipient: rfc822; owner@inbox.test\r\nAction: delayed\r\nStatus: 4.4.1\r\n"

func TestParseDSN(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		status string
		hard   bool
		diag   string
	}{
		{"rfc3464 hard", dsnHard, "5.1.1", true, "550 5.1.1 The email account does not exist"},
		{"rfc3464 soft", dsnSoft, "4.4.1", false, "action delayed"},
		{"inline", "Subject: failure\r\n\r\nThe remote server said: 550 5.7.1 Message rejected as spam\r\n", "5.7.1", true, "The remote server said: 550 5.7.1 Message rejected as spam"},
		{"bare code", "Subject: failure\r\n\r\nhost mx.example said: 554 Relay access denied\r\n", "5.0.0", true, "host mx.example said: 554 Relay access denied"},
		{"auto reply", "Subject: Out of office\r\n\r\nI am away until Monday.\r\n", "", false, ""},
	}
	for _, c := range cases {
		status, hard, diag := ParseDSN([]byte(c.raw))
		if status != c.status || hard != c.hard || diag != c.diag {
			t.Errorf("%s: got (%q, %v, %q) want (%q, %v, %q)", c.name, status, hard, diag, c.status, c.hard, c.diag)
		}
	}
}

func TestHandleBounceThreeHardBouncesPauseDestination(t *testing.T) {
	f := newFixture(t)
	fs := &fakeSender{}
	o := newOutbox(t, f, fs, nil)
	ctx := context.Background()

	var ids []string
	for i := 0; i < 3; i++ {
		msgID := f.insertMessage(t, model.MessageStored)
		id, err := o.Enqueue(ctx, Item{Kind: model.OutboxForward, MessageID: msgID, AliasID: f.aliasID, DestinationID: f.destID,
			Envelope: Envelope{To: []string{f.destAdr}}, Raw: []byte(testRaw)})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if n, _ := o.RunOnce(ctx); n != 3 {
		t.Fatalf("delivered %d", n)
	}

	// Soft bounce: outbox and message bounced, destination untouched.
	res, err := o.HandleBounce(ctx, ids[0], []byte(dsnSoft))
	if err != nil {
		t.Fatal(err)
	}
	if res.Hard || res.Status != "4.4.1" || res.Unhealthy || res.HardBounces != 0 {
		t.Fatalf("soft result = %+v", res)
	}
	row, _ := o.Get(ctx, ids[0])
	if row.Status != model.OutboxBounced || !strings.Contains(row.LastError, "temporary failure 4.4.1") {
		t.Fatalf("row = %+v", row)
	}
	if s := f.str(t, `SELECT status FROM message WHERE id = ?`, row.MessageID); s != model.MessageBounced {
		t.Fatalf("message status = %s", s)
	}
	if f.int(t, `SELECT hard_bounces FROM destination WHERE id = ?`, f.destID) != 0 {
		t.Fatal("soft bounce counted as hard")
	}

	// Duplicate DSN changes nothing.
	res, err = o.HandleBounce(ctx, ids[0], []byte(dsnHard))
	if err != nil || !res.Duplicate {
		t.Fatalf("duplicate: %+v %v", res, err)
	}
	if f.int(t, `SELECT hard_bounces FROM destination WHERE id = ?`, f.destID) != 0 {
		t.Fatal("duplicate counted")
	}

	// Two hard bounces: counted, still healthy.
	res, err = o.HandleBounce(ctx, ids[1], []byte(dsnHard))
	if err != nil || !res.Hard || res.HardBounces != 1 || res.Unhealthy {
		t.Fatalf("first hard: %+v %v", res, err)
	}
	// Third hard bounce needs another forward; reuse a fresh row.
	msgID := f.insertMessage(t, model.MessageStored)
	id4, _ := o.Enqueue(ctx, Item{Kind: model.OutboxForward, MessageID: msgID, AliasID: f.aliasID, DestinationID: f.destID,
		Envelope: Envelope{To: []string{f.destAdr}}, Raw: []byte(testRaw)})
	o.RunOnce(ctx)
	res, err = o.HandleBounce(ctx, ids[2], []byte(dsnHard))
	if err != nil || res.HardBounces != 2 || res.Unhealthy {
		t.Fatalf("second hard: %+v %v", res, err)
	}
	res, err = o.HandleBounce(ctx, id4, []byte(dsnHard))
	if err != nil || res.HardBounces != 3 || !res.Unhealthy {
		t.Fatalf("third hard: %+v %v", res, err)
	}
	if f.int(t, `SELECT unhealthy_at FROM destination WHERE id = ?`, f.destID) == 0 {
		t.Fatal("unhealthy_at not set")
	}
	// Forwarding to the destination is paused.
	before := fs.count()
	if _, err := o.Enqueue(ctx, Item{Kind: model.OutboxForward, AliasID: f.aliasID, DestinationID: f.destID,
		Envelope: Envelope{To: []string{f.destAdr}}, Raw: []byte(testRaw)}); err != nil {
		t.Fatal(err)
	}
	if n, _ := o.RunOnce(ctx); n != 0 || fs.count() != before {
		t.Fatal("paused destination still received mail")
	}
	// Bounces are stored as system messages with the DSN as body.
	n := f.int(t, `SELECT COUNT(*) FROM message m JOIN message_blob b ON b.message_id = m.id WHERE m.channel = 'system' AND m.alias_id = ?`, f.aliasID)
	if n != 4 {
		t.Fatalf("system messages = %d", n)
	}
	rows, err := f.st.DB.QueryContext(ctx, `SELECT m.id, b.raw_enc FROM message m JOIN message_blob b ON b.message_id = m.id WHERE m.channel = 'system'`)
	if err != nil {
		t.Fatal(err)
	}
	hardSeen := 0
	for rows.Next() {
		var sysID string
		var blob []byte
		if err := rows.Scan(&sysID, &blob); err != nil {
			t.Fatal(err)
		}
		pt, err := f.cr.Dec("message_blob", sysID, "raw_enc", blob)
		if err != nil {
			t.Fatalf("decrypt system raw: %v", err)
		}
		if strings.Contains(string(pt), "Status: 5.1.1") {
			hardSeen++
		}
	}
	rows.Close()
	if hardSeen != 3 {
		t.Fatalf("hard DSN bodies stored = %d", hardSeen)
	}

	// Mark healthy resumes delivery.
	if err := o.MarkDestinationHealthy(ctx, f.destID); err != nil {
		t.Fatal(err)
	}
	if f.int(t, `SELECT hard_bounces FROM destination WHERE id = ?`, f.destID) != 0 {
		t.Fatal("hard_bounces not reset")
	}
	if n, _ := o.RunOnce(ctx); n != 1 || fs.count() != before+1 {
		t.Fatal("delivery did not resume")
	}
}

func TestHandleBounceReplyDoesNotTouchDestination(t *testing.T) {
	f := newFixture(t)
	o := newOutbox(t, f, &fakeSender{}, nil)
	ctx := context.Background()
	id, err := o.Enqueue(ctx, Item{Kind: model.OutboxReply, AliasID: f.aliasID, Envelope: Envelope{To: []string{"c@shop.test"}}, Raw: []byte(testRaw)})
	if err != nil {
		t.Fatal(err)
	}
	o.RunOnce(ctx)
	res, err := o.HandleBounce(ctx, id, []byte(dsnHard))
	if err != nil || !res.Hard || res.HardBounces != 0 || res.Unhealthy {
		t.Fatalf("reply bounce: %+v %v", res, err)
	}
	if f.int(t, `SELECT hard_bounces FROM destination WHERE id = ?`, f.destID) != 0 {
		t.Fatal("reply bounce counted against destination")
	}
	if _, err := o.HandleBounce(ctx, "nope", []byte(dsnHard)); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("unknown id: %v", err)
	}
}
