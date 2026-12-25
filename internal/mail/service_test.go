package mail

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/mail/egress"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

func seedInbound(t *testing.T, w *world, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		w.now = fixedNow.Add(time.Duration(i) * time.Minute)
		from := "s" + string(rune('a'+i)) + "@store.example"
		raw := msg([]string{"From: Sender <" + from + ">", "To: shop.k7q2@alias.example", "Subject: Topic " + string(rune('a'+i)), "Message-ID: <m" + string(rune('a'+i)) + "@store.example>"}, "Body "+string(rune('a'+i))+" with code 11"+string(rune('0'+i))+"22"+string(rune('0'+i))+"\n")
		if dec, text, err := w.eng.Handle(context.Background(), inbound(from, "shop.k7q2@alias.example", raw)); err != nil || dec != Accept {
			t.Fatalf("seed %d: %v %q %v", i, dec, text, err)
		}
	}
}

func TestMessagesListSearchCursor(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	seedInbound(t, w, 5)
	items, next, err := w.eng.Messages(ctx, model.MessageQuery{Limit: 2})
	if err != nil || len(items) != 2 || next == "" {
		t.Fatalf("page 1: %d %q %v", len(items), next, err)
	}
	if items[0].Subject != "Topic e" || items[1].Subject != "Topic d" || items[0].IdentityLabel != "Shop" || items[0].AliasAddress != "shop.k7q2@alias.example" {
		t.Errorf("page 1 = %+v", items)
	}
	if items[0].Contact == nil || items[0].Contact.Address != "se@store.example" || items[0].Contact.Name != "Sender" || !strings.HasPrefix(items[0].Contact.ReverseAlias, "ra+") {
		t.Errorf("contact = %+v", items[0].Contact)
	}
	items2, next2, err := w.eng.Messages(ctx, model.MessageQuery{Limit: 2, Cursor: next})
	if err != nil || len(items2) != 2 || items2[0].Subject != "Topic c" || next2 == "" {
		t.Fatalf("page 2: %+v %q %v", items2, next2, err)
	}
	items3, next3, _ := w.eng.Messages(ctx, model.MessageQuery{Limit: 2, Cursor: next2})
	if len(items3) != 1 || next3 != "" {
		t.Errorf("page 3: %d %q", len(items3), next3)
	}
	// Search by subject and by contact address.
	found, _, _ := w.eng.Messages(ctx, model.MessageQuery{Q: "topic B"})
	if len(found) != 1 || found[0].Subject != "Topic b" {
		t.Errorf("search subject = %+v", found)
	}
	found, _, _ = w.eng.Messages(ctx, model.MessageQuery{Q: "sc@store"})
	if len(found) != 1 || found[0].Subject != "Topic c" {
		t.Errorf("search contact = %+v", found)
	}
	// Filters.
	found, _, _ = w.eng.Messages(ctx, model.MessageQuery{IdentityID: w.identity, Unread: true})
	if len(found) != 5 {
		t.Errorf("identity filter = %d", len(found))
	}
	found, _, _ = w.eng.Messages(ctx, model.MessageQuery{AliasID: "nope"})
	if len(found) != 0 {
		t.Error("alias filter")
	}
	if _, _, err := w.eng.Messages(ctx, model.MessageQuery{Cursor: "garbage!"}); !errors.Is(err, model.ErrBadRequest) {
		t.Errorf("bad cursor: %v", err)
	}
	// Locked: subjects blank, addresses still searchable, detail 423.
	w.crypto.setLocked(true)
	found, _, _ = w.eng.Messages(ctx, model.MessageQuery{Q: "sc@store"})
	if len(found) != 1 || found[0].Subject != "" || found[0].IdentityLabel != "" {
		t.Errorf("locked list = %+v", found)
	}
	if _, err := w.eng.Message(ctx, found[0].ID); !errors.Is(err, vault.ErrLocked) {
		t.Errorf("locked detail: %v", err)
	}
	w.crypto.setLocked(false)
}

func TestMessageDetailBodyRawReadDelete(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	raw := fixture(t, "multipart.eml")
	w.eng.Handle(ctx, inbound("news@cafe.example", "shop.k7q2@alias.example", raw))
	ms := w.messages(t, store.MessageFilter{})
	id := ms[0].ID
	d, err := w.eng.Message(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if d.Subject != "Menü der Woche" || !d.HasHTML || !strings.Contains(d.Text, "Bestätigungscode lautet 482913") || len(d.Attachments) != 1 || d.Attachments[0].Name != "menu.pdf" {
		t.Errorf("detail = %+v", d)
	}
	if d.Headers.From == "" || d.Headers.MessageID != "<weekly-12@cafe.example>" || d.ReverseAlias == "" || d.Outbox != nil {
		t.Errorf("headers = %+v reverse=%q outbox=%v", d.Headers, d.ReverseAlias, d.Outbox)
	}
	body, err := w.eng.Body(ctx, id, model.PartRef{})
	if err != nil || !strings.Contains(string(body.HTML), "<title>Menu</title>") || len(body.Parts) != 1 || body.Parts[0].ContentType != "application/pdf" {
		t.Errorf("body = %v %v", err, body)
	}
	htmlOnly, err := w.eng.Body(ctx, id, model.PartRef{HTMLOnly: true})
	if err != nil || string(htmlOnly.HTML) != string(body.HTML) || len(htmlOnly.Parts) != 0 {
		t.Errorf("html only body = %v %v", err, htmlOnly)
	}
	onePart, err := w.eng.Body(ctx, id, model.PartRef{N: 1})
	if err != nil || len(onePart.Parts) != 1 || string(onePart.Parts[0].Data) != string(body.Parts[0].Data) {
		t.Errorf("one part body = %v %v", err, onePart)
	}
	if nothing, err := w.eng.Body(ctx, id, model.PartRef{N: 7}); err != nil || len(nothing.Parts) != 0 {
		t.Errorf("no such part = %v %v", err, nothing)
	}
	got, err := w.eng.Raw(ctx, id)
	if err != nil || string(got) != string(raw) {
		t.Error("raw differs")
	}
	if err := w.eng.MarkRead(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	if m, _ := store.GetMessage(ctx, w.st.DB, id); !m.Read {
		t.Error("not marked read")
	}
	if err := w.eng.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := w.eng.Message(ctx, id); !errors.Is(err, model.ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
	if err := w.eng.MarkRead(ctx, "missing", true); !errors.Is(err, model.ErrNotFound) {
		t.Errorf("mark missing: %v", err)
	}
}

func TestReleaseAndHeldFlows(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.exec(t, `UPDATE alias SET policy='approval' WHERE id=?`, w.alias.ID)
	for i := 0; i < 2; i++ {
		w.eng.Handle(ctx, inbound("p@x.example", "shop.k7q2@alias.example", msg([]string{"From: p@x.example", "Subject: held " + string(rune('1'+i))}, "b")))
	}
	w.eng.Handle(ctx, inbound("q@x.example", "shop.k7q2@alias.example", msg([]string{"From: q@x.example", "Subject: other"}, "b")))
	held := w.messages(t, store.MessageFilter{Status: model.MessageHeld})
	if len(held) != 3 || len(w.queue.items) != 0 {
		t.Fatalf("held = %d queued = %d", len(held), len(w.queue.items))
	}
	p := w.contact(t, "p@x.example")
	// Release one with approve: both of p's messages go out, q stays held.
	var first model.Message
	for _, m := range held {
		if m.ContactID == p.ID {
			first = m
			break
		}
	}
	if err := w.eng.Release(ctx, first.ID, true); err != nil {
		t.Fatal(err)
	}
	if len(w.queue.items) != 2 {
		t.Errorf("queued after approve = %d", len(w.queue.items))
	}
	if c := w.contact(t, "p@x.example"); c.Status != model.ContactApproved {
		t.Error("contact not approved")
	}
	if left := w.messages(t, store.MessageFilter{Status: model.MessageHeld}); len(left) != 1 || left[0].ContactID == p.ID {
		t.Errorf("held left = %+v", left)
	}
	if m, _ := store.GetMessage(ctx, w.st.DB, first.ID); m.Status != model.MessageStored || m.HeldUntil != 0 {
		t.Errorf("released message = %+v", m)
	}
	// Block q: discarded, blob dropped.
	q := w.contact(t, "q@x.example")
	if err := w.eng.DiscardHeld(ctx, q.ID); err != nil {
		t.Fatal(err)
	}
	disc := w.messages(t, store.MessageFilter{Status: model.MessageDiscarded})
	if len(disc) != 1 {
		t.Fatalf("discarded = %d", len(disc))
	}
	if _, err := store.GetMessageBlob(ctx, w.st.DB, disc[0].ID); err == nil {
		t.Error("discarded blob kept")
	}
	// Release of a stored message with forwarding off still forwards.
	w.exec(t, `UPDATE alias SET forward=0, policy='unrestricted' WHERE id=?`, w.alias.ID)
	w.eng.Handle(ctx, inbound("r@x.example", "shop.k7q2@alias.example", msg([]string{"From: r@x.example", "Subject: stored only"}, "b")))
	stored := w.messages(t, store.MessageFilter{Status: model.MessageStored, Limit: 1})
	n := len(w.queue.items)
	if err := w.eng.Release(ctx, stored[0].ID, false); err != nil || len(w.queue.items) != n+1 {
		t.Errorf("release stored: %v queued=%d", err, len(w.queue.items))
	}
	if err := w.eng.Release(ctx, disc[0].ID, false); err == nil {
		t.Error("discarded must not release")
	}
	// Approving when the destination is unverified leaves messages stored,
	// not held, and reports nothing fatal.
	w.exec(t, `UPDATE destination SET verified_at=NULL WHERE id=?`, w.dest.ID)
	w.exec(t, `UPDATE alias SET policy='approval' WHERE id=?`, w.alias.ID)
	w.eng.Handle(ctx, inbound("s@x.example", "shop.k7q2@alias.example", msg([]string{"From: s@x.example", "Subject: h"}, "b")))
	s := w.contact(t, "s@x.example")
	if err := w.eng.ReleaseHeld(ctx, s.ID); err != nil {
		t.Errorf("ReleaseHeld unverified: %v", err)
	}
	if left := w.messages(t, store.MessageFilter{Status: model.MessageHeld}); len(left) != 0 {
		t.Error("message should leave held state")
	}
	// Expiry job.
	w.exec(t, `UPDATE destination SET verified_at=1 WHERE id=?`, w.dest.ID)
	w.eng.Handle(ctx, inbound("t@x.example", "shop.k7q2@alias.example", msg([]string{"From: t@x.example", "Subject: h"}, "b")))
	w.now = fixedNow.Add(HeldFor + time.Hour)
	if n, err := w.eng.ExpireHeld(ctx); err != nil || n != 1 {
		t.Errorf("ExpireHeld = %d %v", n, err)
	}
}

func TestReplyAndSendAPI(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.eng.Handle(ctx, inbound("jane@store.example", "shop.k7q2@alias.example", fixture(t, "simple.eml")))
	in := w.messages(t, store.MessageFilter{Direction: model.DirectionIn})[0]
	res, err := w.eng.Reply(ctx, in.ID, model.ReplyRequest{Text: "Thanks!\r\nBcc: x", Attachments: []model.ComposeAttachment{{Name: "a.txt", ContentType: "text/plain", Base64: base64.StdEncoding.EncodeToString([]byte("hi"))}}})
	if err != nil {
		t.Fatal(err)
	}
	it := w.queue.last(t)
	if it.Kind != model.OutboxReply || it.Envelope.To[0] != "jane@store.example" || it.MessageID != res.MessageID {
		t.Errorf("item = %+v res=%+v", it, res)
	}
	h, _ := parse(t, it.Raw)
	if h.Get("Subject") != "Re: Your order 4711 has shipped" || h.Get("In-Reply-To") != "<order-4711@store.example>" || h.Get("References") != "<order-4711@store.example>" || h.Has("Bcc") {
		t.Errorf("reply headers Subject=%q IRT=%q Refs=%q", h.Get("Subject"), h.Get("In-Reply-To"), h.Get("References"))
	}
	d, err := w.eng.Message(ctx, res.MessageID)
	if err != nil || d.Direction != model.DirectionOut || d.Status != model.MessageQueued || !d.HasAttachments {
		t.Errorf("out detail = %+v %v", d, err)
	}
	// Send with new recipients creates approved contacts.
	res, err = w.eng.Send(ctx, model.SendRequest{AliasID: w.alias.ID, To: []string{"New Person <new@x.example>"}, Cc: []string{"cc@x.example"}, Subject: "Hi", Text: "hello"})
	if err != nil {
		t.Fatal(err)
	}
	it = w.queue.last(t)
	if it.Kind != model.OutboxSend || len(it.Envelope.To) != 2 || it.Envelope.From != "b+{outbox_id}@alias.example" {
		t.Errorf("send item = %+v", it)
	}
	if c := w.contact(t, "new@x.example"); c.Status != model.ContactApproved || c.NOut != 1 {
		t.Errorf("new contact = %+v", c)
	}
	// Validation and gates.
	if _, err := w.eng.Send(ctx, model.SendRequest{AliasID: w.alias.ID, Subject: "x", Text: "y"}); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("no recipients: %v", err)
	}
	var many []string
	for i := 0; i < 11; i++ {
		many = append(many, "u"+string(rune('a'+i))+"@x.example")
	}
	if _, err := w.eng.Send(ctx, model.SendRequest{AliasID: w.alias.ID, To: many, Text: "y"}); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("11 recipients: %v", err)
	}
	if _, err := w.eng.Send(ctx, model.SendRequest{AliasID: "nope", To: []string{"a@b.example"}, Text: "y"}); !errors.Is(err, model.ErrNotFound) {
		t.Errorf("unknown alias: %v", err)
	}
	w.limiter.deny["out:global"] = true
	if _, err := w.eng.Send(ctx, model.SendRequest{AliasID: w.alias.ID, To: []string{"a@b.example"}, Text: "y"}); !errors.Is(err, model.ErrRateLimited) {
		t.Errorf("rate limited: %v", err)
	}
	w.limiter.deny["out:global"] = false
	w.exec(t, `UPDATE alias SET status='disabled' WHERE id=?`, w.alias.ID)
	if _, err := w.eng.Reply(ctx, in.ID, model.ReplyRequest{Text: "x"}); !errors.Is(err, model.ErrConflict) && err.Error() == "" {
		t.Errorf("disabled alias reply: %v", err)
	}
	w.exec(t, `UPDATE alias SET status='active' WHERE id=?`, w.alias.ID)
	w.settings[model.SettingEgressMode] = "none"
	if _, err := w.eng.Send(ctx, model.SendRequest{AliasID: w.alias.ID, To: []string{"a@b.example"}, Text: "y"}); err == nil || !strings.Contains(err.Error(), "egress_not_configured") {
		t.Errorf("egress none: %v", err)
	}
	w.settings[model.SettingEgressMode] = "relay"
	w.eng.d.Outbox = nil
	if _, err := w.eng.Send(ctx, model.SendRequest{AliasID: w.alias.ID, To: []string{"a@b.example"}, Text: "y"}); !errors.Is(err, model.ErrNotImplemented) {
		t.Errorf("no outbox: %v", err)
	}
	if _, err := w.eng.Outbox(ctx, ""); !errors.Is(err, model.ErrNotImplemented) {
		t.Errorf("outbox delegation: %v", err)
	}
}

func TestOTPCodesService(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.now = fixedNow.Add(-20 * time.Minute)
	w.eng.Handle(ctx, inbound("old@x.example", "shop.k7q2@alias.example", msg([]string{"From: old@x.example", "Subject: Your code is 999111"}, "old")))
	w.now = fixedNow.Add(-time.Minute)
	w.eng.Handle(ctx, inbound("github@x.example", "shop.k7q2@alias.example", fixture(t, "otp_en.eml")))
	w.now = fixedNow
	w.eng.Handle(ctx, inbound("app@x.example", "shop.k7q2@alias.example", fixture(t, "otp_html_subject.eml")))
	codes, err := w.eng.OTPCodes(ctx, w.identity)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 2 || codes[0].Code != "315790" || codes[1].Code != "739201" || codes[0].From != "hello@app.example" {
		t.Errorf("codes = %+v", codes)
	}
	if codes, _ := w.eng.OTPCodes(ctx, "no-such-identity"); len(codes) != 0 {
		t.Error("unknown identity should give an empty list")
	}
	w.crypto.setLocked(true)
	if _, err := w.eng.OTPCodes(ctx, w.identity); !errors.Is(err, vault.ErrLocked) {
		t.Errorf("locked: %v", err)
	}
}

func TestApproveWhileLockedReleasesAfterUnlock(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.exec(t, `UPDATE alias SET policy='approval' WHERE id=?`, w.alias.ID)
	w.eng.Handle(ctx, inbound("p@x.example", "shop.k7q2@alias.example", msg([]string{"From: p@x.example", "Subject: held"}, "b")))
	held := w.messages(t, store.MessageFilter{Status: model.MessageHeld})
	if len(held) != 1 {
		t.Fatalf("held = %d", len(held))
	}
	p := w.contact(t, "p@x.example")
	w.crypto.setLocked(true)
	// Release with approve while locked: the body cannot be read, so the
	// error is ErrLocked and the contact is not flipped behind the user's back.
	if err := w.eng.Release(ctx, held[0].ID, true); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("release while locked: %v", err)
	}
	if c := w.contact(t, "p@x.example"); c.Status != model.ContactPending {
		t.Errorf("contact flipped to %s by a failed release", c.Status)
	}
	// The requests route approves the contact (works while locked, section
	// 4.3); ReleaseHeld reports the lock and leaves the message held.
	if err := store.SetContactStatus(ctx, w.st.DB, p.ID, model.ContactApproved); err != nil {
		t.Fatal(err)
	}
	if err := w.eng.ReleaseHeld(ctx, p.ID); !errors.Is(err, vault.ErrLocked) {
		t.Errorf("ReleaseHeld while locked: %v", err)
	}
	if n, err := w.eng.ReleaseApproved(ctx); n != 0 || err != nil {
		t.Errorf("ReleaseApproved while locked = %d %v", n, err)
	}
	if left := w.messages(t, store.MessageFilter{Status: model.MessageHeld}); len(left) != 1 || len(w.queue.items) != 0 {
		t.Fatalf("held=%d queued=%d while locked", len(left), len(w.queue.items))
	}
	// After the unlock the sweep forwards it.
	w.crypto.setLocked(false)
	if n, err := w.eng.ReleaseApproved(ctx); n != 1 || err != nil {
		t.Fatalf("ReleaseApproved = %d %v", n, err)
	}
	if left := w.messages(t, store.MessageFilter{Status: model.MessageHeld}); len(left) != 0 || len(w.queue.items) != 1 {
		t.Errorf("held=%d queued=%d after unlock", len(left), len(w.queue.items))
	}
	if n, _ := w.eng.ReleaseApproved(ctx); n != 0 {
		t.Errorf("second sweep released %d", n)
	}
}

func TestReplyRelayUsesTransactionalOutbox(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	ob, err := egress.New(egress.Options{Store: w.st, Crypto: w.crypto, Sender: nopSender{}, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	w.eng.d.Outbox = ob
	w.eng.Handle(ctx, inbound("jane@store.example", "shop.k7q2@alias.example", fixture(t, "simple.eml")))
	c := w.contact(t, "jane@store.example")
	reverse := "ra+" + c.ReverseToken + "@alias.example"
	signed := w.keys.sign(t, "gmail.example", msg([]string{"From: Owner <owner@gmail.example>", "To: " + reverse, "Subject: Re: hi", "Date: Sat, 06 Dec 2025 09:30:00 +0000", "Message-ID: <r1@gmail.example>"}, "thanks\n"))
	dec, text, err := w.eng.Handle(ctx, inbound("owner@gmail.example", reverse, signed))
	if err != nil || dec != Accept {
		t.Fatalf("relay: %v %q %v", dec, text, err)
	}
	out := w.messages(t, store.MessageFilter{Direction: model.DirectionOut})
	rows, err := store.ListOutbox(ctx, w.st.DB, "", 10)
	if err != nil || len(out) != 1 {
		t.Fatalf("out=%d err=%v", len(out), err)
	}
	// The inbound forward and the reply are both queued; the reply row
	// belongs to the out message and carries its VERP sender.
	var reply *model.Outbox
	for i := range rows {
		if rows[i].Kind == model.OutboxReply {
			reply = &rows[i]
		}
	}
	if len(rows) != 2 || reply == nil || reply.MessageID != out[0].ID {
		t.Fatalf("outbox rows = %d reply=%+v", len(rows), reply)
	}
	if reply.EnvelopeFrom != "b+"+reply.ID+"@alias.example" {
		t.Errorf("envelope from = %s", reply.EnvelopeFrom)
	}
}

type nopSender struct{}

func (nopSender) Send(context.Context, egress.Envelope, []byte) (bool, error) { return false, nil }

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
