package mail

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/alias"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/mail/egress"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// fakeCrypto is a reversible stand-in for the vault: blobs are
// "<class>|<aad>|<plaintext>" so tests can check which class and AAD a
// column got. Dec fails with vault.ErrLocked while locked.
type fakeCrypto struct {
	mu     sync.Mutex
	locked bool
}

func (f *fakeCrypto) Locked() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.locked }
func (f *fakeCrypto) setLocked(v bool) {
	f.mu.Lock()
	f.locked = v
	f.mu.Unlock()
}

func (f *fakeCrypto) Enc(table, id, col string, pt []byte) ([]byte, error) {
	class := "V"
	if f.Locked() {
		class = "M"
	}
	return []byte(class + "|" + table + ":" + id + ":" + col + "|" + string(pt)), nil
}

func (f *fakeCrypto) Dec(table, id, col string, blob []byte) ([]byte, error) {
	if f.Locked() {
		return nil, vault.ErrLocked
	}
	return unwrapFake(table, id, col, blob)
}

func (f *fakeCrypto) EncS(table, id, col string, pt []byte) ([]byte, error) {
	return []byte("S|" + table + ":" + id + ":" + col + "|" + string(pt)), nil
}

func (f *fakeCrypto) DecS(table, id, col string, blob []byte) ([]byte, error) {
	return unwrapFake(table, id, col, blob)
}

func unwrapFake(table, id, col string, blob []byte) ([]byte, error) {
	parts := bytes.SplitN(blob, []byte("|"), 3)
	if len(parts) != 3 || string(parts[1]) != table+":"+id+":"+col {
		return nil, errors.New("fake: aad mismatch")
	}
	return parts[2], nil
}

// fakeQueue records enqueued items.
type fakeQueue struct {
	mu    sync.Mutex
	items []egress.Item
	ids   []string
	fail  error
}

func (q *fakeQueue) Enqueue(ctx context.Context, it egress.Item) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.fail != nil {
		return "", q.fail
	}
	id := ids.New()
	q.items = append(q.items, it)
	q.ids = append(q.ids, id)
	return id, nil
}

func (q *fakeQueue) last(t *testing.T) egress.Item {
	t.Helper()
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		t.Fatal("nothing enqueued")
	}
	return q.items[len(q.items)-1]
}

type fakeSettings map[string]string

func (s fakeSettings) Get(ctx context.Context, key string) (string, error) { return s[key], nil }

type fakeAudit struct {
	mu     sync.Mutex
	events []string
}

func (a *fakeAudit) Log(ctx context.Context, actor, event, detail string) {
	a.mu.Lock()
	a.events = append(a.events, event+": "+detail)
	a.mu.Unlock()
}

type fakeLimiter struct {
	mu    sync.Mutex
	count map[string]int
	deny  map[string]bool
}

func (l *fakeLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.count == nil {
		l.count = map[string]int{}
	}
	l.count[key]++
	return !l.deny[key], nil
}

// world is a seeded store with one domain, one verified destination, one
// identity and one alias.
type world struct {
	st       *store.Store
	eng      *Engine
	crypto   *fakeCrypto
	queue    *fakeQueue
	audit    *fakeAudit
	limiter  *fakeLimiter
	settings fakeSettings
	keys     *testKeys
	domain   *model.Domain
	dest     *model.Destination
	identity string
	alias    *model.Alias
	now      time.Time
}

func newWorld(t *testing.T) *world {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "veil.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	w := &world{st: st, crypto: &fakeCrypto{}, queue: &fakeQueue{}, audit: &fakeAudit{}, limiter: &fakeLimiter{deny: map[string]bool{}}, now: fixedNow}
	w.settings = fakeSettings{model.SettingEgressMode: egress.ModeRelay}
	w.keys = newTestKeys(t, "gmail.example", "store.example")
	w.domain = &model.Domain{ID: ids.New(), Name: "alias.example", ReplyDomain: "alias.example", Backend: model.BackendNativeSMTP, CatchAll: model.CatchAllReject, CreatedAt: 1}
	w.exec(t, `INSERT INTO domain (id, name, reply_domain, backend, catch_all, created_at) VALUES (?,?,?,?,?,?)`,
		w.domain.ID, w.domain.Name, w.domain.ReplyDomain, w.domain.Backend, w.domain.CatchAll, 1)
	w.dest = &model.Destination{ID: ids.New(), Kind: "email", Address: "owner@gmail.example", VerifiedAt: 1, IsDefault: true}
	w.exec(t, `INSERT INTO destination (id, kind, address, verified_at, is_default, created_at) VALUES (?,?,?,?,1,1)`, w.dest.ID, w.dest.Kind, w.dest.Address, 1)
	w.identity = ids.New()
	w.exec(t, `INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at) VALUES (?,?,?,1,1)`, w.identity, []byte("V|identity:"+w.identity+":label_enc|Shop"), []byte("V|x|[]"))
	w.alias = &model.Alias{ID: ids.New(), IdentityID: w.identity, DomainID: w.domain.ID, LocalPart: "shop.k7q2", Address: "shop.k7q2@alias.example",
		Format: "words", Status: model.AliasActive, Policy: model.PolicyUnrestricted, Forward: true, KeepCopy: true, AllowExtensions: true,
		DestinationID: w.dest.ID, CreatedAt: 1, UpdatedAt: 1}
	if err := store.InsertAlias(ctx, st.DB, w.alias); err != nil {
		t.Fatal(err)
	}
	w.eng, err = NewEngine(Deps{
		Store: st, Crypto: w.crypto, Outbox: w.queue, Settings: w.settings, Audit: w.audit, Limiter: w.limiter,
		Verifier: w.keys.verifier(), Config: Config{PublicHost: "mx.veil.example", SMTPHostname: "mx.veil.example", InstanceID: "instance-abc"},
		Now: func() time.Time { return w.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := w.st.DB.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func (w *world) reloadAlias(t *testing.T) *model.Alias {
	t.Helper()
	a, err := store.GetAlias(context.Background(), w.st.DB, w.alias.ID)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (w *world) contact(t *testing.T, address string) *model.Contact {
	t.Helper()
	c, err := store.GetContactByAddress(context.Background(), w.st.DB, w.alias.ID, address)
	if err != nil {
		t.Fatalf("contact %s: %v", address, err)
	}
	return c
}

func (w *world) messages(t *testing.T, f store.MessageFilter) []model.Message {
	t.Helper()
	ms, err := store.ListMessages(context.Background(), w.st.DB, f)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

func inbound(from, to string, raw []byte) Inbound {
	return Inbound{Source: "smtp", RemoteIP: "192.0.2.1", EnvelopeFrom: from, EnvelopeTo: to, Raw: raw}
}

func TestResolveRecipient(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	tok, _ := alias.NewReverseToken()
	c := &model.Contact{ID: ids.New(), AliasID: w.alias.ID, Address: "jane@store.example", ReverseToken: tok, Status: "approved", FirstSeenAt: 1}
	if err := store.InsertContact(ctx, w.st.DB, c); err != nil {
		t.Fatal(err)
	}
	obID := ids.New()
	w.exec(t, `INSERT INTO outbox (id, alias_id, kind, envelope_from, envelope_to, next_attempt_at, status, created_at) VALUES (?,?,?,?,?,?,?,?)`,
		obID, w.alias.ID, "forward", "b+"+obID+"@alias.example", `["owner@gmail.example"]`, 1, "sent", 1)
	cases := []struct {
		addr string
		kind TargetKind
		dec  Decision
		text string
	}{
		{"shop.k7q2@alias.example", TargetAlias, Accept, ""},
		{"Shop.K7Q2+news@ALIAS.example", TargetAlias, Accept, ""},
		{"shop.k7q2+jane=store.example@alias.example", TargetInitiate, Accept, ""},
		{"nobody@alias.example", TargetAlias, Reject550, replyNoSuchUser},
		{"shop.k7q2@other.example", TargetUnknown, Reject550, replyRelayDenied},
		{"ra+" + tok + "@alias.example", TargetReverseAlias, Accept, ""},
		{"ra+" + tok + "+jane_at_store.example@alias.example", TargetReverseAlias, Accept, ""},
		{"ra+" + strings.Repeat("z", 20) + "@alias.example", TargetReverseAlias, Reject550, replyNoSuchUser},
		{"ra+short@alias.example", TargetUnknown, Reject550, replyNoSuchUser},
		{"b+" + obID + "@alias.example", TargetBounce, Accept, ""},
		{"b+" + strings.Repeat("a", 26) + "@alias.example", TargetBounce, Reject550, replyNoSuchUser},
		{"b+bad@alias.example", TargetUnknown, Reject550, replyNoSuchUser},
		{"not an address", TargetUnknown, Reject550, replyNoSuchUser},
	}
	for _, c := range cases {
		tgt, dec, text := w.eng.ResolveRecipient(ctx, c.addr)
		if tgt.Kind != c.kind || dec != c.dec || text != c.text {
			t.Errorf("%s: kind=%v dec=%v text=%q; want %v %v %q", c.addr, tgt.Kind, dec, text, c.kind, c.dec, c.text)
		}
		if dec == Accept && c.kind == TargetAlias && (tgt.Alias == nil || tgt.Destination == nil) {
			t.Errorf("%s: alias or destination not loaded", c.addr)
		}
		if dec == Accept && c.kind == TargetBounce && (tgt.Outbox == nil || tgt.Outbox.AliasID != w.alias.ID) {
			t.Errorf("%s: outbox row not loaded", c.addr)
		}
	}
	// Replies and bounces are rate limited too (every refusal or DSN may
	// write an inbox notice).
	if w.limiter.count["in:alias:"+w.alias.ID] == 0 {
		t.Error("reverse alias RCPT did not charge the alias inbound limit")
	}
	if w.limiter.count["in:bounce:domain:"+w.domain.ID] != 1 {
		t.Errorf("bounce limiter count = %d", w.limiter.count["in:bounce:domain:"+w.domain.ID])
	}
	w.limiter.deny["in:bounce:domain:"+w.domain.ID] = true
	if _, dec, text := w.eng.ResolveRecipient(ctx, "b+"+obID+"@alias.example"); dec != TempFail451 || text != replyRateLimit {
		t.Errorf("bounce over limit: %v %q", dec, text)
	}
	delete(w.limiter.deny, "in:bounce:domain:"+w.domain.ID)
	// Extension refused when the alias forbids it.
	w.exec(t, `UPDATE alias SET allow_extensions=0 WHERE id=?`, w.alias.ID)
	if _, dec, _ := w.eng.ResolveRecipient(ctx, "shop.k7q2+news@alias.example"); dec != Reject550 {
		t.Error("extension accepted with allow_extensions=0")
	}
	// Disabled accepts (discard later), deleted refuses.
	w.exec(t, `UPDATE alias SET status='disabled' WHERE id=?`, w.alias.ID)
	if _, dec, _ := w.eng.ResolveRecipient(ctx, "shop.k7q2@alias.example"); dec != Accept {
		t.Error("disabled alias must accept at RCPT")
	}
	if _, dec, _ := w.eng.ResolveRecipient(ctx, "ra+"+tok+"@alias.example"); dec != Reject550 {
		t.Error("reverse alias of a disabled alias must refuse")
	}
	w.exec(t, `UPDATE alias SET status='deleted' WHERE id=?`, w.alias.ID)
	if _, dec, text := w.eng.ResolveRecipient(ctx, "shop.k7q2@alias.example"); dec != Reject550 || text != replyNoSuchUser {
		t.Error("deleted alias must refuse")
	}
	w.exec(t, `UPDATE alias SET status='active' WHERE id=?`, w.alias.ID)
	// Rate limit, on the alias and on its reverse aliases alike.
	w.limiter.deny["in:alias:"+w.alias.ID] = true
	if _, dec, text := w.eng.ResolveRecipient(ctx, "shop.k7q2@alias.example"); dec != TempFail451 || text != replyRateLimit {
		t.Errorf("rate limit: %v %q", dec, text)
	}
	if _, dec, text := w.eng.ResolveRecipient(ctx, "ra+"+tok+"@alias.example"); dec != TempFail451 || text != replyRateLimit {
		t.Errorf("reverse alias rate limit: %v %q", dec, text)
	}
}

// erroringLimiter fails every call, like a busy rate_counter table.
type erroringLimiter struct{}

func (erroringLimiter) Allow(context.Context, string, int, time.Duration) (bool, error) {
	return false, errors.New("database is locked")
}

func TestLimiterChargedOncePerRecipientAndFailsClosed(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	key := "in:alias:" + w.alias.ID
	raw := msg([]string{"From: jane@store.example", "Subject: hi"}, "x")
	// The ingress flow: RCPT resolves, DATA hands the Target to Handle.
	tgt, dec, _ := w.eng.ResolveRecipient(ctx, "shop.k7q2@alias.example")
	if dec != Accept {
		t.Fatal(dec)
	}
	in := inbound("jane@store.example", "shop.k7q2@alias.example", raw)
	in.Target = &tgt
	if dec, text, err := w.eng.Handle(ctx, in); dec != Accept || err != nil {
		t.Fatalf("handle: %v %q %v", dec, text, err)
	}
	if w.limiter.count[key] != 1 {
		t.Errorf("limiter charged %d times for one message, want 1", w.limiter.count[key])
	}
	// A Target for a different recipient is ignored and Handle resolves.
	in.Target = &Target{Address: "other@alias.example", Kind: TargetAlias}
	w.eng.Handle(ctx, in)
	if w.limiter.count[key] != 2 {
		t.Errorf("mismatched Target: count = %d, want 2", w.limiter.count[key])
	}
	// Handle without a Target (no RCPT phase) charges once itself.
	w.eng.Handle(ctx, inbound("jane@store.example", "shop.k7q2@alias.example", raw))
	if w.limiter.count[key] != 3 {
		t.Errorf("standalone Handle: count = %d, want 3", w.limiter.count[key])
	}
	// The limit accepted at RCPT is never re-checked at DATA.
	tgt, _, _ = w.eng.ResolveRecipient(ctx, "shop.k7q2@alias.example")
	w.limiter.deny[key] = true
	in.Target = &tgt
	if dec, text, _ := w.eng.Handle(ctx, in); dec != Accept {
		t.Errorf("accepted RCPT refused at DATA: %v %q", dec, text)
	}
	// A limiter failure defers instead of lifting the limit.
	w.eng.d.Limiter = erroringLimiter{}
	if _, dec, text := w.eng.ResolveRecipient(ctx, "shop.k7q2@alias.example"); dec != TempFail451 || text != replyRateLimit {
		t.Errorf("limiter error must fail closed: %v %q", dec, text)
	}
}

func TestParseMessageTextSkipsAttachmentBodies(t *testing.T) {
	blob := strings.Repeat("A", 400) + "="
	body := strings.Join([]string{
		"--bb",
		"Content-Type: text/plain",
		"",
		"hello there",
		"--bb",
		`Content-Type: application/octet-stream; name="blob.bin"`,
		`Content-Disposition: attachment; filename="blob.bin"`,
		"Content-Transfer-Encoding: base64",
		"",
		blob,
		"--bb--",
		"",
	}, "\n")
	raw := msg([]string{
		"From: a@b.example", "Subject: files", "MIME-Version: 1.0",
		`Content-Type: multipart/mixed; boundary="bb"`,
	}, body)
	full, err := ParseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	text, err := ParseMessageText(raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(text.Text) != "hello there" || text.Text != full.Text {
		t.Errorf("text = %q", text.Text)
	}
	if len(full.Parts) != 1 || len(text.Parts) != 0 {
		t.Errorf("parts: full=%d text=%d", len(full.Parts), len(text.Parts))
	}
	if len(text.Attachments) != 1 || text.Attachments[0].Name != "blob.bin" || text.Attachments[0].Size != full.Attachments[0].Size || text.Attachments[0].Size != len(full.Parts[0].Data) {
		t.Errorf("attachments: full=%+v text=%+v", full.Attachments, text.Attachments)
	}
	// Headers only: no body kept, sizes still known.
	hdr, err := ParseMessageWith(raw, SelectHeaders)
	if err != nil || hdr.Text != "" || len(hdr.Parts) != 0 || len(hdr.Attachments) != 1 || hdr.Attachments[0].Size != full.Attachments[0].Size {
		t.Errorf("headers only: %+v %v", hdr, err)
	}
	if subj, _ := hdr.Header.Subject(); subj != "files" {
		t.Errorf("headers only subject %q", subj)
	}
}

// TestParseMessageWithOnePart keeps exactly the part asked for by number or
// Content-ID and measures the rest.
func TestParseMessageWithOnePart(t *testing.T) {
	body := strings.Join([]string{
		"--bb",
		"Content-Type: text/html",
		"",
		`<img src="cid:logo@x">`,
		"--bb",
		`Content-Type: image/png; name="logo.png"`,
		"Content-ID: <logo@x>",
		"Content-Disposition: inline",
		"Content-Transfer-Encoding: base64",
		"",
		"UE5H",
		"--bb",
		`Content-Type: application/pdf; name="r.pdf"`,
		`Content-Disposition: attachment; filename="r.pdf"`,
		"Content-Transfer-Encoding: base64",
		"",
		"JVBERg==",
		"--bb--",
		"",
	}, "\n")
	raw := msg([]string{
		"From: a@b.example", "Subject: parts", "MIME-Version: 1.0",
		`Content-Type: multipart/mixed; boundary="bb"`,
	}, body)
	byN, err := ParseMessageWith(raw, PartSelect{Text: true, N: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(byN.Parts) != 1 || byN.Parts[0].N != 2 || string(byN.Parts[0].Data) != "%PDF" || !byN.HasHTML {
		t.Fatalf("by number: %+v", byN.Parts)
	}
	if len(byN.Attachments) != 2 || byN.Attachments[0].Size != 3 || byN.Attachments[1].Size != 4 {
		t.Fatalf("sizes: %+v", byN.Attachments)
	}
	byCID, err := ParseMessageWith(raw, PartSelect{CID: "<logo@x>"})
	if err != nil {
		t.Fatal(err)
	}
	if len(byCID.Parts) != 1 || byCID.Parts[0].N != 1 || string(byCID.Parts[0].Data) != "PNG" || byCID.HTML != "" {
		t.Fatalf("by cid: %+v html %q", byCID.Parts, byCID.HTML)
	}
	none, err := ParseMessageWith(raw, PartSelect{N: 9})
	if err != nil || len(none.Parts) != 0 || len(none.Attachments) != 2 {
		t.Fatalf("no such part: %+v %v", none, err)
	}
}

func TestHandleInboundForward(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	raw := fixture(t, "simple.eml")
	dec, text, err := w.eng.Handle(ctx, inbound("bounce-123@mail.store.example", "shop.k7q2@alias.example", raw))
	if err != nil || dec != Accept || !strings.HasPrefix(text, "queued as ") {
		t.Fatalf("Handle = %v %q %v", dec, text, err)
	}
	c := w.contact(t, "jane@store.example")
	if c.Status != model.ContactPending || c.NIn != 1 || !alias.ValidReverseToken(c.ReverseToken) {
		t.Errorf("contact = %+v", c)
	}
	if string(c.NameEnc) != "V|contact:"+c.ID+":name_enc|Jane Doe (security at bank.example)" {
		t.Errorf("name_enc = %q", c.NameEnc)
	}
	ms := w.messages(t, store.MessageFilter{})
	if len(ms) != 1 {
		t.Fatalf("messages = %d", len(ms))
	}
	m := ms[0]
	if m.Status != model.MessageStored || m.ContactID != c.ID || m.MessageIDHdr != "order-4711@store.example" || m.Size != int64(len(raw)) || m.Source != "smtp" {
		t.Errorf("message = %+v", m)
	}
	if string(m.SubjectEnc) != "V|message:"+m.ID+":subject_enc|Your order 4711 has shipped" {
		t.Errorf("subject_enc = %q", m.SubjectEnc)
	}
	if !strings.HasPrefix(string(m.SnippetEnc), "V|message:"+m.ID+":snippet_enc|Hello, your order 4711") {
		t.Errorf("snippet_enc = %q", m.SnippetEnc)
	}
	if !strings.HasPrefix(m.AuthResults, "dkim=") || !strings.Contains(m.AuthResults, "dmarc=") {
		t.Errorf("auth_results = %q", m.AuthResults)
	}
	blob, err := store.GetMessageBlob(ctx, w.st.DB, m.ID)
	if err != nil || !bytes.HasPrefix(blob, []byte("V|message_blob:"+m.ID+":raw_enc|")) {
		t.Errorf("blob = %q %v", blob[:40], err)
	}
	// Forward enqueued with VERP placeholder and the destination as RCPT.
	it := w.queue.last(t)
	if it.Kind != model.OutboxForward || it.MessageID != m.ID || it.AliasID != w.alias.ID || it.DestinationID != w.dest.ID || !it.Sign {
		t.Errorf("item = %+v", it)
	}
	if it.Envelope.From != "b+{outbox_id}@alias.example" || len(it.Envelope.To) != 1 || it.Envelope.To[0] != "owner@gmail.example" {
		t.Errorf("envelope = %+v", it.Envelope)
	}
	h, _ := parse(t, it.Raw)
	if !strings.Contains(h.Get("From"), "ra+"+c.ReverseToken+"@alias.example") || h.Get(HeaderLoop) != "instance-abc" {
		t.Errorf("forward headers: From=%q", h.Get("From"))
	}
	// The Reply-To contact was created too.
	rc := w.contact(t, "support@store.example")
	if h.Get("Reply-To") != "<ra+"+rc.ReverseToken+"@alias.example>" {
		t.Errorf("Reply-To = %q", h.Get("Reply-To"))
	}
	a := w.reloadAlias(t)
	if a.LastInboundAt != fixedNow.Unix() || a.NForwarded != 0 {
		t.Errorf("alias stamps = %+v", a)
	}
	// Second message from the same sender reuses the contact.
	if _, _, err := w.eng.Handle(ctx, inbound("jane@store.example", "shop.k7q2@alias.example", raw)); err != nil {
		t.Fatal(err)
	}
	if c2 := w.contact(t, "jane@store.example"); c2.ID != c.ID || c2.NIn != 2 {
		t.Errorf("contact not reused: %+v", c2)
	}
	// Locked vault stores M class.
	w.crypto.setLocked(true)
	w.eng.Handle(ctx, inbound("new@store.example", "shop.k7q2@alias.example", msg([]string{"From: New <new@store.example>", "Subject: locked"}, "x")))
	nc := w.contact(t, "new@store.example")
	if !strings.HasPrefix(string(nc.NameEnc), "M|") {
		t.Errorf("locked name_enc = %q", nc.NameEnc)
	}
}

func TestHandlePolicyMatrix(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	send := func(from string) (Decision, string) {
		dec, text, err := w.eng.Handle(ctx, inbound(from, "shop.k7q2@alias.example", msg([]string{"From: " + from, "To: shop.k7q2@alias.example", "Subject: s"}, "b")))
		if err != nil {
			t.Fatal(err)
		}
		return dec, text
	}
	// Approval policy: unknown sender held, no forward.
	w.exec(t, `UPDATE alias SET policy='approval' WHERE id=?`, w.alias.ID)
	before := len(w.queue.items)
	if dec, text := send("p1@x.example"); dec != Accept || !strings.HasPrefix(text, "held as ") {
		t.Errorf("approval pending: %v %q", dec, text)
	}
	if len(w.queue.items) != before {
		t.Error("held message must not be forwarded")
	}
	held := w.messages(t, store.MessageFilter{Status: model.MessageHeld})
	if len(held) != 1 || held[0].HeldUntil != fixedNow.Add(HeldFor).Unix() {
		t.Errorf("held = %+v", held)
	}
	if a := w.reloadAlias(t); a.NHeld != 1 {
		t.Errorf("n_held = %d", a.NHeld)
	}
	// Approved contact delivers.
	w.exec(t, `UPDATE contact SET status='approved' WHERE address='p1@x.example'`)
	if dec, text := send("p1@x.example"); dec != Accept || !strings.HasPrefix(text, "queued as ") {
		t.Errorf("approval approved: %v %q", dec, text)
	}
	// Blocked contact discards with n_blocked.
	w.exec(t, `UPDATE contact SET status='blocked' WHERE address='p1@x.example'`)
	n := len(w.messages(t, store.MessageFilter{}))
	if dec, text := send("p1@x.example"); dec != Accept || text != "discarded" {
		t.Errorf("blocked: %v %q", dec, text)
	}
	if len(w.messages(t, store.MessageFilter{})) != n {
		t.Error("blocked message must not be stored")
	}
	if a := w.reloadAlias(t); a.NBlocked != 1 {
		t.Errorf("n_blocked = %d", a.NBlocked)
	}
	// Locked policy: unknown sender silently dropped.
	w.exec(t, `UPDATE alias SET policy='locked' WHERE id=?`, w.alias.ID)
	if dec, text := send("stranger@x.example"); dec != Accept || text != "discarded" {
		t.Errorf("locked: %v %q", dec, text)
	}
	if a := w.reloadAlias(t); a.NBlocked != 2 {
		t.Errorf("n_blocked = %d", a.NBlocked)
	}
	// Disabled alias: accepted at RCPT, discarded after DATA.
	w.exec(t, `UPDATE alias SET status='disabled', policy='unrestricted' WHERE id=?`, w.alias.ID)
	if dec, text := send("any@x.example"); dec != Accept || text != "discarded" {
		t.Errorf("disabled: %v %q", dec, text)
	}
	// Deleted identity: discarded without counter.
	w.exec(t, `UPDATE alias SET status='active' WHERE id=?`, w.alias.ID)
	w.exec(t, `UPDATE identity SET deleted_at=5 WHERE id=?`, w.identity)
	nb := w.reloadAlias(t).NBlocked
	if dec, text := send("any@x.example"); dec != Accept || text != "discarded" {
		t.Errorf("deleted identity: %v %q", dec, text)
	}
	if w.reloadAlias(t).NBlocked != nb {
		t.Error("deleted identity must not count as blocked")
	}
	w.exec(t, `UPDATE identity SET deleted_at=NULL WHERE id=?`, w.identity)
	// Forwarding off: stored only.
	w.exec(t, `UPDATE alias SET forward=0 WHERE id=?`, w.alias.ID)
	before = len(w.queue.items)
	send("x@x.example")
	if len(w.queue.items) != before {
		t.Error("forward=0 must not enqueue")
	}
	// Unverified destination: stored only.
	w.exec(t, `UPDATE alias SET forward=1 WHERE id=?`, w.alias.ID)
	w.exec(t, `UPDATE destination SET verified_at=NULL WHERE id=?`, w.dest.ID)
	send("y@x.example")
	if len(w.queue.items) != before {
		t.Error("unverified destination must not enqueue")
	}
	w.exec(t, `UPDATE destination SET verified_at=1, unhealthy_at=7 WHERE id=?`, w.dest.ID)
	send("z@x.example")
	if len(w.queue.items) != before {
		t.Error("unhealthy destination must not enqueue")
	}
}

func TestHandleLoopAndLimits(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	dec, text, err := w.eng.Handle(ctx, inbound("robot@store.example", "shop.k7q2@alias.example", fixture(t, "loop.eml")))
	if err != nil || dec != Accept || text != "loop dropped" {
		t.Errorf("loop: %v %q %v", dec, text, err)
	}
	if len(w.messages(t, store.MessageFilter{})) != 0 {
		t.Error("looped message stored")
	}
	var lines []string
	for i := 0; i < 201; i++ {
		lines = append(lines, "X-A: b")
	}
	if dec, text, _ := w.eng.Handle(ctx, inbound("a@b.example", "shop.k7q2@alias.example", msg(lines, "x"))); dec != Reject550 || text != replyTooMany {
		t.Errorf("too many headers: %v %q", dec, text)
	}
	if dec, text, _ := w.eng.Handle(ctx, inbound("a@b.example", "shop.k7q2@alias.example", make([]byte, MaxMessageBytes+1))); dec != Reject550 || !strings.HasPrefix(text, "5.3.4") {
		t.Errorf("too large: %v %q", dec, text)
	}
	if dec, _, _ := w.eng.Handle(ctx, inbound("a@b.example", "nobody@alias.example", msg([]string{"From: a@b.example"}, "x"))); dec != Reject550 {
		t.Error("unknown recipient at DATA must refuse")
	}
}

func TestHandleReplyRelay(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	// Inbound first so the contact exists.
	if _, _, err := w.eng.Handle(ctx, inbound("jane@store.example", "shop.k7q2@alias.example", fixture(t, "simple.eml"))); err != nil {
		t.Fatal(err)
	}
	c := w.contact(t, "jane@store.example")
	reverse := "ra+" + c.ReverseToken + "@alias.example"
	headers := []string{
		"From: Owner <owner@gmail.example>",
		"To: " + reverse,
		"Subject: Re: Your order 4711 has shipped",
		"Date: Sat, 06 Dec 2025 09:30:00 +0000",
		"Message-ID: <r1@gmail.example>",
		"In-Reply-To: <order-4711@store.example>",
		"Content-Type: text/plain",
	}
	body := "Thanks, reach me at owner@gmail.example or " + reverse + ".\n"
	signed := w.keys.sign(t, "gmail.example", msg(headers, body))

	before := len(w.queue.items)
	dec, text, err := w.eng.Handle(ctx, inbound("owner@gmail.example", reverse, signed))
	if err != nil || dec != Accept || !strings.HasPrefix(text, "relayed as ") {
		t.Fatalf("relay: %v %q %v", dec, text, err)
	}
	if len(w.queue.items) != before+1 {
		t.Fatal("reply not enqueued")
	}
	it := w.queue.last(t)
	if it.Kind != model.OutboxReply || it.Envelope.From != "b+{outbox_id}@alias.example" || it.Envelope.To[0] != "jane@store.example" || !it.Sign {
		t.Errorf("item = %+v", it)
	}
	h, _ := parse(t, it.Raw)
	if h.Get("From") != `"shop.k7q2" <shop.k7q2@alias.example>` || h.Get("To") != "<jane@store.example>" || h.Get("In-Reply-To") != "<order-4711@store.example>" {
		t.Errorf("relayed headers From=%q To=%q IRT=%q", h.Get("From"), h.Get("To"), h.Get("In-Reply-To"))
	}
	if h.Has("Received") || h.Has("DKIM-Signature") || h.Has("Return-Path") {
		t.Error("relayed message not scrubbed")
	}
	p, _ := ParseMessage(it.Raw)
	if !strings.Contains(p.Text, "reach me at shop.k7q2@alias.example or jane@store.example.") {
		t.Errorf("body = %q", p.Text)
	}
	out := w.messages(t, store.MessageFilter{Direction: model.DirectionOut})
	if len(out) != 1 || out[0].Status != model.MessageQueued || out[0].ContactID != c.ID || !out[0].Read {
		t.Errorf("out message = %+v", out)
	}
	if c2 := w.contact(t, "jane@store.example"); c2.NOut != 1 || c2.LastOutboundAt != fixedNow.Unix() {
		t.Errorf("contact out counters = %+v", c2)
	}
	if w.limiter.count["out:alias:"+w.alias.ID] != 1 || w.limiter.count["out:global"] != 1 {
		t.Errorf("limiter keys = %v", w.limiter.count)
	}
	// Alias display name is used when set (S class).
	w.exec(t, `UPDATE alias SET from_name_senc=? WHERE id=?`, []byte("S|alias:"+w.alias.ID+":from_name_senc|My Shop"), w.alias.ID)
	w.eng.Handle(ctx, inbound("owner@gmail.example", reverse, signed))
	h, _ = parse(t, w.queue.last(t).Raw)
	if h.Get("From") != `"My Shop" <shop.k7q2@alias.example>` {
		t.Errorf("From with display name = %q", h.Get("From"))
	}

	// Rejections: stranger with matching envelope but no DKIM gets 550 and
	// a system message plus an audit entry.
	before = len(w.queue.items)
	unsigned := msg(headers, body)
	dec, text, err = w.eng.Handle(ctx, inbound("owner@gmail.example", reverse, unsigned))
	if err != nil || dec != Reject550 || text != replyNotAuth {
		t.Errorf("unsigned from destination: %v %q %v", dec, text, err)
	}
	sys := w.messages(t, store.MessageFilter{Channel: model.ChannelSystem})
	if len(sys) != 1 || sys[0].AliasID != w.alias.ID {
		t.Fatalf("system messages = %+v", sys)
	}
	if !strings.Contains(string(sys[0].SubjectEnc), "Reply not relayed") {
		t.Errorf("system subject = %q", sys[0].SubjectEnc)
	}
	if !strings.Contains(string(sys[0].SnippetEnc), "A reply to "+reverse+" from ") || strings.Contains(string(sys[0].SnippetEnc), "owner@") || !strings.Contains(string(sys[0].SnippetEnc), "no aligned DKIM pass") {
		t.Errorf("system snippet = %q", sys[0].SnippetEnc)
	}
	found := false
	for _, ev := range w.audit.events {
		if strings.HasPrefix(ev, "reply_rejected: rule 4") {
			found = true
		}
	}
	if !found {
		t.Errorf("audit = %v", w.audit.events)
	}
	// Stranger envelope: silent 250 discard, no oracle.
	dec, text, _ = w.eng.Handle(ctx, inbound("spammer@evil.example", reverse, unsigned))
	if dec != Accept || text != "discarded" {
		t.Errorf("stranger: %v %q", dec, text)
	}
	if len(w.queue.items) != before {
		t.Error("rejected replies must not enqueue")
	}
	// Stranger notices are capped per contact: once the limiter says no,
	// the refusal is still audited but no further inbox notice is written.
	// A refusal of the real destination is always surfaced.
	if n := len(w.messages(t, store.MessageFilter{Channel: model.ChannelSystem})); n != 2 {
		t.Fatalf("system messages = %d, want 2", n)
	}
	if w.limiter.count["notice:contact:"+c.ID] != 1 {
		t.Errorf("notice limiter count = %d", w.limiter.count["notice:contact:"+c.ID])
	}
	w.limiter.deny["notice:contact:"+c.ID] = true
	audits := len(w.audit.events)
	w.eng.Handle(ctx, inbound("spammer@evil.example", reverse, unsigned))
	w.eng.Handle(ctx, inbound("spammer2@evil.example", reverse, unsigned))
	if n := len(w.messages(t, store.MessageFilter{Channel: model.ChannelSystem})); n != 2 {
		t.Errorf("stranger notices not collapsed: %d system messages", n)
	}
	if len(w.audit.events) != audits+2 {
		t.Errorf("audit events = %d, want %d", len(w.audit.events), audits+2)
	}
	w.eng.Handle(ctx, inbound("owner@gmail.example", reverse, unsigned))
	if n := len(w.messages(t, store.MessageFilter{Channel: model.ChannelSystem})); n != 3 {
		t.Errorf("destination refusal must always be surfaced: %d system messages", n)
	}
	delete(w.limiter.deny, "notice:contact:"+c.ID)
	// Replay: the same signed reply (addressed to jane's reverse alias)
	// submitted to another contact's reverse alias is refused, so a signed
	// message the owner once sent cannot be turned into mail from the alias.
	w.eng.Handle(ctx, inbound("bob@other.example", "shop.k7q2@alias.example", msg([]string{"From: bob@other.example", "Subject: hi"}, "x")))
	bob := w.contact(t, "bob@other.example")
	before = len(w.queue.items)
	dec, text, _ = w.eng.Handle(ctx, inbound("owner@gmail.example", "ra+"+bob.ReverseToken+"@alias.example", signed))
	if dec != Reject550 || text != replyNotAuth || len(w.queue.items) != before {
		t.Errorf("replayed reply: %v %q queued=%d", dec, text, len(w.queue.items)-before)
	}
	found = false
	for _, ev := range w.audit.events {
		if strings.Contains(ev, "rule 4: message is not addressed to") {
			found = true
		}
	}
	if !found {
		t.Errorf("replay audit missing: %v", w.audit.events)
	}
	// The reverse alias with the sender suffix is the same recipient.
	dec, text, _ = w.eng.Handle(ctx, inbound("owner@gmail.example", "ra+"+c.ReverseToken+"+jane_at_store.example@alias.example", signed))
	if dec != Accept || !strings.HasPrefix(text, "relayed as ") {
		t.Errorf("suffixed reverse alias: %v %q", dec, text)
	}
	// Auto-submitted to the reverse alias is dropped before authorization.
	dec, text, _ = w.eng.Handle(ctx, inbound("owner@gmail.example", reverse, fixture(t, "autosubmitted.eml")))
	if dec != Accept || text != "loop dropped" {
		t.Errorf("auto-submitted: %v %q", dec, text)
	}
	// Rule 5.
	w.limiter.deny["out:alias:"+w.alias.ID] = true
	if dec, _, _ := w.eng.Handle(ctx, inbound("owner@gmail.example", reverse, signed)); dec != Reject550 {
		t.Error("counter denial must reject")
	}
}

func TestHandleInitiate(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	to := "shop.k7q2+bob=store.example@alias.example"
	headers := []string{"From: Owner <owner@gmail.example>", "To: " + to, "Subject: Hello Bob", "Date: Sat, 06 Dec 2025 09:30:00 +0000", "Message-ID: <i1@gmail.example>", "Content-Type: text/plain"}
	signed := w.keys.sign(t, "gmail.example", msg(headers, "Hi Bob\n"))
	dec, text, err := w.eng.Handle(ctx, inbound("owner@gmail.example", to, signed))
	if err != nil || dec != Accept || !strings.HasPrefix(text, "relayed as ") {
		t.Fatalf("initiate: %v %q %v", dec, text, err)
	}
	c := w.contact(t, "bob@store.example")
	if c.Status != model.ContactApproved {
		t.Errorf("contact = %+v", c)
	}
	it := w.queue.last(t)
	if it.Kind != model.OutboxSend || it.Envelope.To[0] != "bob@store.example" {
		t.Errorf("item = %+v", it)
	}
	h, _ := parse(t, it.Raw)
	if h.Get("To") != "<bob@store.example>" || h.Get("Subject") != "Hello Bob" {
		t.Errorf("headers = %q %q", h.Get("To"), h.Get("Subject"))
	}
	// Same address from a stranger is ordinary inbound to the alias.
	before := len(w.queue.items)
	dec, text, _ = w.eng.Handle(ctx, inbound("someone@elsewhere.example", to, msg([]string{"From: someone@elsewhere.example", "Subject: x"}, "y")))
	if dec != Accept || !strings.HasPrefix(text, "queued as ") {
		t.Errorf("stranger to initiate address: %v %q", dec, text)
	}
	if w.queue.last(t).Kind != model.OutboxForward || len(w.queue.items) != before+1 {
		t.Error("stranger mail should be forwarded as ordinary inbound")
	}
	// From the destination but unsigned: refused.
	if dec, _, _ := w.eng.Handle(ctx, inbound("owner@gmail.example", to, msg(headers, "Hi\n"))); dec != Reject550 {
		t.Error("unsigned initiate accepted")
	}
}

func TestHandleBounce(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	obID := ids.New()
	w.exec(t, `INSERT INTO outbox (id, alias_id, kind, envelope_from, envelope_to, next_attempt_at, status, created_at) VALUES (?,?,?,?,?,?,?,?)`,
		obID, w.alias.ID, "forward", "b+"+obID+"@alias.example", `["owner@gmail.example"]`, 1, "sent", 1)
	var got string
	w.eng.d.Bounces = bounceFunc(func(ctx context.Context, id string, raw []byte) error { got = id; return nil })
	dsn := msg([]string{"From: MAILER-DAEMON@gmail.example", "To: b+" + obID + "@alias.example", "Subject: Undelivered", "Content-Type: text/plain"},
		"Reporting-MTA: dns; gmail.example\nFinal-Recipient: rfc822; owner@gmail.example\nAction: failed\nStatus: 5.1.1\n")
	dec, text, err := w.eng.Handle(ctx, inbound("", "b+"+obID+"@alias.example", dsn))
	if err != nil || dec != Accept || text != "bounce recorded" || got != obID {
		t.Fatalf("bounce: %v %q %v handler=%q", dec, text, err, got)
	}
	sys := w.messages(t, store.MessageFilter{Channel: model.ChannelSystem})
	if len(sys) != 1 || sys[0].AliasID != w.alias.ID || !strings.Contains(string(sys[0].SubjectEnc), "Delivery failed (5.1.1)") {
		t.Errorf("system = %+v", sys)
	}
	if len(w.queue.items) != 0 {
		t.Error("bounces must never be relayed")
	}
}

type bounceFunc func(ctx context.Context, outboxID string, raw []byte) error

func (f bounceFunc) HandleBounce(ctx context.Context, id string, raw []byte) error {
	return f(ctx, id, raw)
}

func TestCatchAllAutoCreate(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.exec(t, `UPDATE domain SET catch_all='auto_create', catch_all_regex='^[a-z]+$' WHERE id=?`, w.domain.ID)
	// Two verified destinations, none flagged default, no setting: there is
	// no default to derive, so the catch-all refuses.
	w.exec(t, `UPDATE destination SET is_default=0`)
	w.exec(t, `INSERT INTO destination (id, kind, address, verified_at, is_default, created_at) VALUES (?,?,?,?,0,2)`, ids.New(), "email", "two@gmail.example", 1)
	if _, dec, _ := w.eng.ResolveRecipient(ctx, "newsite@alias.example"); dec != Reject550 {
		t.Error("without a default destination the catch-all must refuse")
	}
	w.settings[model.SettingDefaultDestinationID] = w.dest.ID
	w.settings[model.SettingDefaultPolicy] = model.PolicyApproval
	w.crypto.setLocked(true)
	tgt, dec, text := w.eng.ResolveRecipient(ctx, "newsite@alias.example")
	if dec != Accept || !tgt.AutoCreated || tgt.Alias == nil {
		t.Fatalf("catch-all: %v %q %+v", dec, text, tgt)
	}
	if tgt.Alias.Policy != model.PolicyApproval || tgt.Alias.DestinationID != w.dest.ID || tgt.Alias.Format != model.AliasFormatCustom {
		t.Errorf("auto alias = %+v", tgt.Alias)
	}
	var label []byte
	if err := w.st.DB.QueryRow(`SELECT label_enc FROM identity WHERE id=?`, tgt.Alias.IdentityID).Scan(&label); err != nil {
		t.Fatal(err)
	}
	if string(label) != "M|identity:"+tgt.Alias.IdentityID+":label_enc|auto: newsite" {
		t.Errorf("label = %q", label)
	}
	// Second RCPT finds it.
	if tgt2, dec, _ := w.eng.ResolveRecipient(ctx, "newsite@alias.example"); dec != Accept || tgt2.AutoCreated || tgt2.Alias.ID != tgt.Alias.ID {
		t.Error("existing auto alias not found")
	}
	// Regex miss refuses; reserved refuses; burned refuses; limit refuses.
	if _, dec, _ := w.eng.ResolveRecipient(ctx, "with1digit@alias.example"); dec != Reject550 {
		t.Error("regex miss accepted")
	}
	if _, dec, _ := w.eng.ResolveRecipient(ctx, "postmaster@alias.example"); dec != Reject550 {
		t.Error("reserved accepted")
	}
	store.BurnAddress(ctx, w.st.DB, "gone@alias.example", 1)
	if _, dec, _ := w.eng.ResolveRecipient(ctx, "gone@alias.example"); dec != Reject550 {
		t.Error("burned accepted")
	}
	w.limiter.deny["autocreate:domain:"+w.domain.ID] = true
	if _, dec, _ := w.eng.ResolveRecipient(ctx, "another@alias.example"); dec != Reject550 {
		t.Error("limit ignored")
	}
}
