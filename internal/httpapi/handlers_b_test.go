package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/auth"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/mail"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// Test doubles for the handler files of the HTTP API B step (aliases,
// contacts, domains, destinations, messages, view, outbox, hooks). Names
// carry the fb prefix so they never collide with doubles of other steps in
// this package.

var fbTestParams = crypto.Params{MemKiB: crypto.MinMemKiB, Time: crypto.MinTime, Par: 1}

// fbUnlockedVault opens a temp store and an initialized, unlocked vault.
func fbUnlockedVault(t *testing.T) (*vault.Vault, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.OpenDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sk, _ := crypto.NewKey()
	v, err := vault.New(vault.Options{Store: st, DataDir: dir, ServiceKey: sk})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Init(context.Background(), []byte("correct horse battery"), fbTestParams); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Lock)
	if v.Locked() {
		t.Fatal("Init must leave the vault unlocked")
	}
	return v, st
}

type fbAudit struct {
	events []string
}

func (a *fbAudit) Log(_ context.Context, actor, event, detail string) {
	a.events = append(a.events, event)
}

func (a *fbAudit) List(context.Context, int, int64) ([]model.AuditEntry, error) { return nil, nil }

// fbAlias is an Alias double returning canned views; err, when set, is
// returned by every method.
type fbAlias struct {
	err   error
	calls []string
}

var fbAliasView = model.AliasView{ID: "al1", IdentityID: "id1", Address: "acorn.tiger42@mail.example", Format: "words", Status: "active", Policy: "unrestricted", Forward: true, KeepCopy: true, AllowExtensions: true, DestinationID: "d1"}
var fbContactView = model.ContactView{ID: "c1", Address: "jane@store.example", Name: "Jane", ReverseAlias: "ra+abcdefghijklmnopqrst@mail.example", Status: "pending"}

func (f *fbAlias) rec(s string) error { f.calls = append(f.calls, s); return f.err }
func (f *fbAlias) List(_ context.Context, q model.AliasQuery) ([]model.AliasView, error) {
	if err := f.rec("list:" + q.Status); err != nil {
		return nil, err
	}
	return []model.AliasView{fbAliasView}, nil
}
func (f *fbAlias) Create(_ context.Context, req model.AliasCreate) (*model.AliasView, error) {
	if err := f.rec("create:" + req.IdentityID); err != nil {
		return nil, err
	}
	v := fbAliasView
	return &v, nil
}
func (f *fbAlias) Get(_ context.Context, id string) (*model.AliasView, error) {
	if err := f.rec("get:" + id); err != nil {
		return nil, err
	}
	v := fbAliasView
	return &v, nil
}
func (f *fbAlias) Update(_ context.Context, id string, p model.AliasPatch) (*model.AliasView, error) {
	s := "update:" + id
	if p.Status != nil {
		s += ":" + *p.Status
	}
	if err := f.rec(s); err != nil {
		return nil, err
	}
	v := fbAliasView
	return &v, nil
}
func (f *fbAlias) Delete(_ context.Context, id string) error { return f.rec("delete:" + id) }
func (f *fbAlias) Restore(_ context.Context, id string) (*model.AliasView, error) {
	if err := f.rec("restore:" + id); err != nil {
		return nil, err
	}
	v := fbAliasView
	return &v, nil
}
func (f *fbAlias) Sync(_ context.Context, id string) (*model.AliasView, error) {
	if err := f.rec("sync:" + id); err != nil {
		return nil, err
	}
	v := fbAliasView
	return &v, nil
}
func (f *fbAlias) Preview(context.Context, string, string, string) (string, string, error) {
	return "x", "x@mail.example", f.err
}
func (f *fbAlias) Contacts(_ context.Context, aliasID, status string) ([]model.ContactView, error) {
	if err := f.rec("contacts:" + aliasID + ":" + status); err != nil {
		return nil, err
	}
	return []model.ContactView{fbContactView}, nil
}
func (f *fbAlias) CreateContact(_ context.Context, aliasID, address, name string) (*model.ContactView, error) {
	if err := f.rec("createcontact:" + aliasID + ":" + address + ":" + name); err != nil {
		return nil, err
	}
	v := fbContactView
	return &v, nil
}
func (f *fbAlias) UpdateContact(_ context.Context, id string, p model.ContactPatch) (*model.ContactView, error) {
	s := "updatecontact:" + id
	if p.Status != nil {
		s += ":" + *p.Status
	}
	if err := f.rec(s); err != nil {
		return nil, err
	}
	v := fbContactView
	return &v, nil
}
func (f *fbAlias) DeleteContact(_ context.Context, id string) error {
	return f.rec("deletecontact:" + id)
}
func (f *fbAlias) Requests(context.Context) ([]model.RequestView, error) {
	if err := f.rec("requests"); err != nil {
		return nil, err
	}
	return []model.RequestView{{Contact: fbContactView, HeldCount: 2, AliasID: "al1", AliasAddress: "shop@mail.example", IdentityLabel: "Shop", LatestSubject: "Hi", LatestAt: 100}}, nil
}
func (f *fbAlias) Approve(_ context.Context, id string) error { return f.rec("approve:" + id) }
func (f *fbAlias) Block(_ context.Context, id string) error   { return f.rec("block:" + id) }

// fbMail is a Mail double that also implements mail.Pipeline (for the
// ingress hook test).
type fbMail struct {
	err     error
	calls   []string
	body    *model.MessageBody
	handled int
}

var fbSummary = model.MessageSummary{ID: "m1", AliasID: "al1", IdentityLabel: "Shop", AliasAddress: "acorn.tiger42@mail.example",
	Contact: &model.MessageContact{Address: "jane@store.example", Name: "Jane", ReverseAlias: "ra+abcdefghijklmnopqrst@mail.example"},
	Channel: "email", Direction: "in", Status: "stored", Subject: "Hello", Snippet: "Hi there", Read: false, ReceivedAt: 100}

func (f *fbMail) rec(s string) error { f.calls = append(f.calls, s); return f.err }
func (f *fbMail) Messages(_ context.Context, q model.MessageQuery) ([]model.MessageSummary, string, error) {
	if err := f.rec("messages:" + q.Q); err != nil {
		return nil, "", err
	}
	return []model.MessageSummary{fbSummary}, "next1", nil
}
func (f *fbMail) Message(_ context.Context, id string) (*model.MessageDetail, error) {
	if err := f.rec("message:" + id); err != nil {
		return nil, err
	}
	if id == "missing" {
		return nil, model.NotFound("message")
	}
	return &model.MessageDetail{MessageSummary: fbSummary, Headers: model.MessageHeaders{From: "Jane <jane@store.example>"}, Text: "Hi there", HasHTML: true, Attachments: []model.AttachmentInfo{{N: 1, Name: "a.pdf", ContentType: "application/pdf", Size: 3}}, ReverseAlias: fbSummary.Contact.ReverseAlias}, nil
}
func (f *fbMail) Body(_ context.Context, id string, want model.PartRef) (*model.MessageBody, error) {
	if err := f.rec("body:" + id); err != nil {
		return nil, err
	}
	if id == "missing" {
		return nil, model.NotFound("message")
	}
	if f.body != nil {
		return f.body, nil
	}
	body := &model.MessageBody{HTML: []byte(`<html><body><img src="cid:logo@x"><p>hi</p></body></html>`), Parts: []model.MessagePart{
		{N: 1, Name: "logo.png", ContentType: "image/png", CID: "<logo@x>", Data: []byte("PNG")},
		{N: 2, Name: "report (final).pdf", ContentType: "application/pdf", Data: []byte("%PDF")},
	}}
	// Honor the selector the way the engine does, so the view tests see
	// exactly what a narrowed decode returns.
	switch {
	case want.HTMLOnly:
		body.Parts = nil
	case want.N != 0 || want.CID != "":
		var keep []model.MessagePart
		for _, p := range body.Parts {
			if p.N == want.N || (want.CID != "" && strings.Trim(p.CID, "<>") == strings.Trim(want.CID, "<>")) {
				keep = append(keep, p)
			}
		}
		body.Parts = keep
	}
	return body, nil
}
func (f *fbMail) Raw(_ context.Context, id string) ([]byte, error) {
	if err := f.rec("raw:" + id); err != nil {
		return nil, err
	}
	return []byte("From: a@b\r\n\r\nhi\r\n"), nil
}
func (f *fbMail) MarkRead(_ context.Context, id string, read bool) error {
	return f.rec("markread:" + id)
}
func (f *fbMail) Delete(_ context.Context, id string) error { return f.rec("delete:" + id) }
func (f *fbMail) Release(_ context.Context, id string, approve bool) error {
	s := "release:" + id
	if approve {
		s += ":approve"
	}
	return f.rec(s)
}
func (f *fbMail) Reply(_ context.Context, id string, req model.ReplyRequest) (*model.SendResult, error) {
	if err := f.rec("reply:" + id); err != nil {
		return nil, err
	}
	return &model.SendResult{MessageID: "m2", OutboxID: "o1"}, nil
}
func (f *fbMail) Send(_ context.Context, req model.SendRequest) (*model.SendResult, error) {
	if err := f.rec("send:" + strings.Join(req.To, ",") + ":" + req.Subject); err != nil {
		return nil, err
	}
	return &model.SendResult{MessageID: "m3", OutboxID: "o2"}, nil
}
func (f *fbMail) OTPCodes(context.Context, string) ([]model.OTPCode, error) { return nil, f.err }
func (f *fbMail) Outbox(_ context.Context, status string) ([]model.OutboxView, error) {
	if err := f.rec("outbox:" + status); err != nil {
		return nil, err
	}
	return []model.OutboxView{{ID: "o1", Kind: "forward", AliasAddress: fbAliasView.Address, EnvelopeTo: []string{"me@example.com"}, Status: "queued", Attempts: 1, NextAttemptAt: 200, CreatedAt: 100}}, nil
}
func (f *fbMail) RetryOutbox(_ context.Context, id string) error  { return f.rec("retry:" + id) }
func (f *fbMail) DeleteOutbox(_ context.Context, id string) error { return f.rec("deleteoutbox:" + id) }
func (f *fbMail) TestEgress(context.Context, string) (bool, string, error) {
	return true, "ok", f.err
}

// Pipeline half.
func (f *fbMail) ResolveRecipient(_ context.Context, address string) (mail.Target, mail.Decision, string) {
	if strings.HasPrefix(address, "nobody@") {
		return mail.Target{}, mail.Reject550, "5.1.1 No such address"
	}
	return mail.Target{Kind: mail.TargetAlias, Address: address}, mail.Accept, ""
}
func (f *fbMail) Handle(_ context.Context, in mail.Inbound) (mail.Decision, string, error) {
	f.handled++
	return mail.Accept, "", nil
}

// fbBackends is a Backends double. It also implements destinationHealer.
type fbBackends struct {
	err   error
	calls []string
}

var fbDomainView = model.DomainView{ID: "dom1", Name: "mail.example", ReplyDomain: "mail.example", Backend: "cloudflare_worker", CatchAll: "reject",
	Caps: model.Caps{Inbox: true, ReverseAlias: true, Policy: true, CatchAll: true}, CFRulesLimit: 200, DKIMSelector: "veil1", CreatedAt: 100}
var fbDestView = model.DestinationView{ID: "d1", Kind: "email", Address: "me@example.com", VerifiedAt: 100, IsDefault: true}

func (f *fbBackends) rec(s string) error { f.calls = append(f.calls, s); return f.err }
func (f *fbBackends) Zones(context.Context) ([]model.Zone, error) {
	if err := f.rec("zones"); err != nil {
		return nil, err
	}
	return []model.Zone{{ZoneID: "z1", Name: "example", AccountID: "a1", EmailRoutingEnabled: true}}, nil
}
func (f *fbBackends) Domains(context.Context) ([]model.DomainView, error) {
	if err := f.rec("domains"); err != nil {
		return nil, err
	}
	return []model.DomainView{fbDomainView}, nil
}
func (f *fbBackends) CreateDomain(_ context.Context, req model.DomainCreate) (*model.DomainCreated, error) {
	if err := f.rec("createdomain:" + req.Name + ":" + req.Backend + ":" + req.CFZoneID); err != nil {
		return nil, err
	}
	return &model.DomainCreated{Domain: fbDomainView, WorkerSecret: "c2VjcmV0", DKIMRecord: &model.DNSRecord{Name: "veil1._domainkey.mail.example", Value: "v=DKIM1; k=rsa; p=AAA"}}, nil
}
func (f *fbBackends) Domain(_ context.Context, id string) (*model.DomainView, error) {
	if err := f.rec("domain:" + id); err != nil {
		return nil, err
	}
	v := fbDomainView
	return &v, nil
}
func (f *fbBackends) UpdateDomain(_ context.Context, id string, p model.DomainPatch) (*model.DomainView, error) {
	s := "updatedomain:" + id
	if p.CatchAll != nil {
		s += ":" + *p.CatchAll
	}
	if err := f.rec(s); err != nil {
		return nil, err
	}
	v := fbDomainView
	return &v, nil
}
func (f *fbBackends) DeleteDomain(_ context.Context, id string) error {
	return f.rec("deletedomain:" + id)
}
func (f *fbBackends) DNS(_ context.Context, id string, live bool) ([]model.DNSCheck, error) {
	s := "dns:" + id
	if live {
		s += ":live"
	}
	if err := f.rec(s); err != nil {
		return nil, err
	}
	return []model.DNSCheck{{Check: "mx", OK: true, Expected: "x", Found: "x"}}, nil
}
func (f *fbBackends) Reconcile(_ context.Context, id string) (*model.ReconcileReport, error) {
	if err := f.rec("reconcile:" + id); err != nil {
		return nil, err
	}
	return &model.ReconcileReport{Managed: 3}, nil
}
func (f *fbBackends) Worker(_ context.Context, id string) (*model.WorkerBundle, error) {
	if err := f.rec("worker:" + id); err != nil {
		return nil, err
	}
	return &model.WorkerBundle{Script: "export default {}", WranglerToml: "name = \"veil-shim\"", SecretSet: true}, nil
}
func (f *fbBackends) RotateWorkerSecret(_ context.Context, id string) (string, error) {
	if err := f.rec("rotate:" + id); err != nil {
		return "", err
	}
	return "bmV3", nil
}
func (f *fbBackends) Destinations(context.Context) ([]model.DestinationView, error) {
	if err := f.rec("destinations"); err != nil {
		return nil, err
	}
	return []model.DestinationView{fbDestView}, nil
}
func (f *fbBackends) CreateDestination(_ context.Context, kind, address string) (*model.DestinationView, error) {
	if err := f.rec("createdest:" + kind + ":" + address); err != nil {
		return nil, err
	}
	v := fbDestView
	v.VerifiedAt = 0
	return &v, nil
}
func (f *fbBackends) VerifyDestination(_ context.Context, id, code string) (*model.DestinationView, error) {
	if err := f.rec("verify:" + id + ":" + code); err != nil {
		return nil, err
	}
	v := fbDestView
	return &v, nil
}
func (f *fbBackends) ResendDestination(_ context.Context, id string) error {
	return f.rec("resend:" + id)
}
func (f *fbBackends) SetDefaultDestination(_ context.Context, id string) (*model.DestinationView, error) {
	if err := f.rec("default:" + id); err != nil {
		return nil, err
	}
	v := fbDestView
	return &v, nil
}
func (f *fbBackends) DeleteDestination(_ context.Context, id string) error {
	return f.rec("deletedest:" + id)
}
func (f *fbBackends) MarkDestinationHealthy(_ context.Context, id string) error {
	return f.rec("healthy:" + id)
}

// Principals used by the table.
var (
	fbSession = Principal{Kind: KindSession, ID: "sessionsession01"}
	fbCLI     = Principal{Kind: KindToken, ID: "t1", Prefix: "cli12345", Scope: model.ScopeCLI}
	fbExt     = Principal{Kind: KindToken, ID: "t2", Prefix: "ext12345", Scope: model.ScopeExt}
)

type fbEnv struct {
	alias    *fbAlias
	mail     *fbMail
	backends *fbBackends
	audit    *fbAudit
	deps     Deps
}

func fbNewEnv(t *testing.T, v *vault.Vault, st *store.Store, p Principal) *fbEnv {
	t.Helper()
	e := &fbEnv{alias: &fbAlias{}, mail: &fbMail{}, backends: &fbBackends{}, audit: &fbAudit{}}
	e.deps = Deps{Store: st, Vault: v, Alias: e.alias, Mail: e.mail, Backends: e.backends, Audit: e.audit}
	if p.Kind != "" {
		e.deps.Auth = fakeAuth{p: p}
	}
	return e
}

func fbDo(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "veil.example.com"
	r.RemoteAddr = "203.0.113.9:4444"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set(auth.RequestHeader, "1")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	return rr
}

func fbKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("not an object: %s", raw)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func fbHasKeys(t *testing.T, raw []byte, want ...string) {
	t.Helper()
	have := fbKeys(t, raw)
	set := map[string]bool{}
	for _, k := range have {
		set[k] = true
	}
	for _, k := range want {
		if !set[k] {
			t.Fatalf("missing key %q in %s", k, raw)
		}
	}
}

// TestRoutesB is the table of section 15 for this step: one row per route
// asserting method, auth, 423 behaviour and the response shape.
func TestRoutesB(t *testing.T) {
	v, _ := fbUnlockedVault(t)
	lockedSK, _ := crypto.NewKey()
	locked, _ := vault.New(vault.Options{ServiceKey: lockedSK})
	cfg := config.Defaults()

	type tc struct {
		name      string
		method    string
		path      string
		body      string
		principal Principal
		locked    bool
		status    int
		code      string   // expected error code for non 2xx
		keys      []string // required object keys for 2xx objects
		array     bool     // 2xx body is a bare array
		list      bool     // 2xx body is the items envelope
		call      string   // expected recorded call (prefix match) on the fake
		event     string   // expected audit event
	}
	cases := []tc{
		// Aliases.
		{name: "aliases list", method: "GET", path: "/v1/aliases?status=active", principal: fbSession, status: 200, list: true, call: "list:active"},
		{name: "aliases list cli", method: "GET", path: "/v1/aliases", principal: fbCLI, status: 200, list: true},
		{name: "aliases list ext denied", method: "GET", path: "/v1/aliases", principal: fbExt, status: 403, code: "scope"},
		{name: "aliases list bad status", method: "GET", path: "/v1/aliases?status=odd", principal: fbSession, status: 422, code: "invalid"},
		{name: "aliases list anonymous", method: "GET", path: "/v1/aliases", status: 401, code: "unauthenticated"},
		{name: "alias create", method: "POST", path: "/v1/aliases", body: `{"identity_id":"id1"}`, principal: fbSession, status: 201, keys: []string{"id", "identity_id", "address", "format", "status", "policy", "forward", "keep_copy", "allow_extensions", "destination_id", "from_name", "counters", "last_inbound_at", "last_outbound_at", "backend", "deleted_at"}, call: "create:id1", event: eventAliasCreated},
		{name: "alias create ext", method: "POST", path: "/v1/aliases", body: `{"identity_id":"id1"}`, principal: fbExt, status: 201},
		{name: "alias create locked", method: "POST", path: "/v1/aliases", body: `{"identity_id":"id1"}`, principal: fbSession, locked: true, status: 423, code: "vault_locked"},
		{name: "alias create missing identity", method: "POST", path: "/v1/aliases", body: `{}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "alias create bad format", method: "POST", path: "/v1/aliases", body: `{"identity_id":"id1","format":"emoji"}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "alias create bad json", method: "POST", path: "/v1/aliases", body: `{`, principal: fbSession, status: 400, code: "bad_request"},
		{name: "alias get", method: "GET", path: "/v1/aliases/al1", principal: fbCLI, status: 200, keys: []string{"id", "address"}, call: "get:al1"},
		{name: "alias patch", method: "PATCH", path: "/v1/aliases/al1", body: `{"status":"disabled"}`, principal: fbSession, status: 200, keys: []string{"id"}, call: "update:al1:disabled", event: eventAliasUpdated},
		{name: "alias patch deleted status", method: "PATCH", path: "/v1/aliases/al1", body: `{"status":"deleted"}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "alias patch empty", method: "PATCH", path: "/v1/aliases/al1", body: `{}`, principal: fbSession, status: 400, code: "bad_request"},
		{name: "alias patch from_name newline", method: "PATCH", path: "/v1/aliases/al1", body: "{\"from_name\":\"a\\nb\"}", principal: fbSession, status: 422, code: "invalid"},
		{name: "alias delete", method: "DELETE", path: "/v1/aliases/al1", principal: fbCLI, status: 204, call: "delete:al1", event: eventAliasDeleted},
		{name: "alias restore", method: "POST", path: "/v1/aliases/al1/restore", principal: fbSession, status: 200, keys: []string{"id"}, call: "restore:al1"},
		{name: "alias sync", method: "POST", path: "/v1/aliases/al1/sync", principal: fbSession, status: 200, keys: []string{"backend"}, call: "sync:al1"},
		{name: "alias sync ext denied", method: "POST", path: "/v1/aliases/al1/sync", principal: fbExt, status: 403, code: "scope"},
		// Contacts and requests.
		{name: "contacts list", method: "GET", path: "/v1/aliases/al1/contacts?status=pending", principal: fbSession, status: 200, array: true, call: "contacts:al1:pending"},
		{name: "contacts list cli", method: "GET", path: "/v1/aliases/al1/contacts", principal: fbCLI, status: 200, array: true, call: "contacts:al1:"},
		{name: "contacts bad status", method: "GET", path: "/v1/aliases/al1/contacts?status=x", principal: fbSession, status: 422, code: "invalid"},
		{name: "contact create", method: "POST", path: "/v1/aliases/al1/contacts", body: `{"address":"Jane@Store.example","name":"Jane"}`, principal: fbSession, status: 201, keys: []string{"id", "reverse_alias"}, call: "createcontact:al1:jane@store.example:Jane", event: eventContactCreated},
		{name: "contact create bad address", method: "POST", path: "/v1/aliases/al1/contacts", body: `{"address":"nope"}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "contact patch", method: "PATCH", path: "/v1/contacts/c1", body: `{"status":"approved"}`, principal: fbSession, status: 200, keys: []string{"id", "address", "name", "reverse_alias", "status", "n_in", "n_out", "first_seen_at", "last_inbound_at", "last_outbound_at"}, call: "updatecontact:c1:approved", event: eventContactUpdated},
		{name: "contact patch bad status", method: "PATCH", path: "/v1/contacts/c1", body: `{"status":"vip"}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "contact delete", method: "DELETE", path: "/v1/contacts/c1", principal: fbSession, status: 204, call: "deletecontact:c1"},
		{name: "requests", method: "GET", path: "/v1/requests", principal: fbSession, status: 200, array: true, call: "requests"},
		{name: "request approve", method: "POST", path: "/v1/requests/c1/approve", principal: fbSession, status: 204, call: "approve:c1", event: eventRequestApproved},
		{name: "request block", method: "POST", path: "/v1/requests/c1/block", principal: fbSession, status: 204, call: "block:c1", event: eventRequestBlocked},
		{name: "request approve csrf", method: "POST", path: "/v1/requests/c1/approve", principal: fbSession, status: 403, code: "csrf"},
		// Domains.
		{name: "zones", method: "GET", path: "/v1/cloudflare/zones", principal: fbSession, status: 200, array: true, call: "zones"},
		{name: "zones cli", method: "GET", path: "/v1/cloudflare/zones", principal: fbCLI, status: 200, array: true, call: "zones"},
		{name: "domains list", method: "GET", path: "/v1/domains", principal: fbCLI, status: 200, array: true, call: "domains"},
		{name: "domain create", method: "POST", path: "/v1/domains", body: `{"name":"Mail.Example.","backend":"cloudflare_worker","cf_zone_id":"z1","catch_all":"reject"}`, principal: fbSession, status: 201, keys: []string{"domain", "worker_secret", "dkim_record"}, call: "createdomain:mail.example:cloudflare_worker:z1", event: eventDomainCreated},
		{name: "domain create bad name", method: "POST", path: "/v1/domains", body: `{"name":"not a domain","backend":"native_smtp"}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "domain create bad backend", method: "POST", path: "/v1/domains", body: `{"name":"mail.example","backend":"pigeon"}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "domain create cli", method: "POST", path: "/v1/domains", body: `{"name":"mail.example","backend":"native_smtp"}`, principal: fbCLI, status: 201, keys: []string{"domain"}, call: "createdomain:mail.example:native_smtp:", event: eventDomainCreated},
		{name: "domain get", method: "GET", path: "/v1/domains/dom1", principal: fbCLI, status: 200, keys: []string{"id", "name", "reply_domain", "backend", "catch_all", "catch_all_regex", "caps", "dns_ok", "dns_checked_at", "cf_rules_count", "cf_rules_limit", "dkim_selector", "created_at"}, call: "domain:dom1"},
		{name: "domain patch", method: "PATCH", path: "/v1/domains/dom1", body: `{"catch_all":"auto_create"}`, principal: fbSession, status: 200, keys: []string{"id"}, call: "updatedomain:dom1:auto_create", event: eventDomainUpdated},
		{name: "domain patch bad regex", method: "PATCH", path: "/v1/domains/dom1", body: `{"catch_all_regex":"("}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "domain patch empty", method: "PATCH", path: "/v1/domains/dom1", body: `{}`, principal: fbSession, status: 400, code: "bad_request"},
		{name: "domain delete", method: "DELETE", path: "/v1/domains/dom1", principal: fbSession, status: 204, call: "deletedomain:dom1", event: eventDomainDeleted},
		{name: "domain dns", method: "GET", path: "/v1/domains/dom1/dns", principal: fbCLI, status: 200, array: true, call: "dns:dom1"},
		{name: "domain check", method: "POST", path: "/v1/domains/dom1/check", principal: fbCLI, status: 200, array: true, call: "dns:dom1:live"},
		{name: "domain reconcile", method: "POST", path: "/v1/domains/dom1/reconcile", principal: fbSession, status: 200, keys: []string{"managed", "unmanaged", "missing", "repaired"}, call: "reconcile:dom1"},
		{name: "domain import-unmanaged 501", method: "POST", path: "/v1/domains/dom1/import-unmanaged", body: `{"rule_ids":[]}`, principal: fbSession, status: 501, code: "not_implemented"},
		{name: "domain dkim rotate 501", method: "POST", path: "/v1/domains/dom1/dkim/rotate", principal: fbSession, status: 501, code: "not_implemented"},
		{name: "domain worker", method: "GET", path: "/v1/domains/dom1/worker", principal: fbSession, status: 200, keys: []string{"script", "wrangler_toml", "secret_set"}, call: "worker:dom1"},
		{name: "domain worker cli", method: "GET", path: "/v1/domains/dom1/worker", principal: fbCLI, status: 200, keys: []string{"script", "wrangler_toml", "secret_set"}, call: "worker:dom1"},
		{name: "domain worker-secret", method: "POST", path: "/v1/domains/dom1/worker-secret", principal: fbSession, status: 200, keys: []string{"worker_secret"}, call: "rotate:dom1", event: eventWorkerSecretRotated},
		// Destinations.
		{name: "destinations list", method: "GET", path: "/v1/destinations", principal: fbCLI, status: 200, array: true, call: "destinations"},
		{name: "destination create", method: "POST", path: "/v1/destinations", body: `{"kind":"email","address":"me@example.com"}`, principal: fbSession, status: 201, keys: []string{"id", "kind", "address", "verified_at", "cf_verified_at", "is_default", "hard_bounces", "unhealthy_at"}, call: "createdest:email:me@example.com", event: eventDestinationCreated},
		{name: "destination create bad kind", method: "POST", path: "/v1/destinations", body: `{"kind":"fax","address":"x"}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "destination verify", method: "POST", path: "/v1/destinations/d1/verify", body: `{"code":" 123456 "}`, principal: fbCLI, status: 200, keys: []string{"id", "verified_at"}, call: "verify:d1:123456", event: eventDestinationVerified},
		{name: "destination verify short code", method: "POST", path: "/v1/destinations/d1/verify", body: `{"code":"12"}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "destination resend", method: "POST", path: "/v1/destinations/d1/resend", principal: fbSession, status: 204, call: "resend:d1"},
		{name: "destination default", method: "PATCH", path: "/v1/destinations/d1", body: `{"is_default":true}`, principal: fbSession, status: 200, keys: []string{"id", "is_default"}, call: "default:d1"},
		{name: "destination healthy", method: "PATCH", path: "/v1/destinations/d1", body: `{"healthy":true}`, principal: fbSession, status: 200, keys: []string{"id"}, call: "healthy:d1", event: eventDestinationHealthy},
		{name: "destination patch nothing", method: "PATCH", path: "/v1/destinations/d1", body: `{"is_default":false}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "destination delete", method: "DELETE", path: "/v1/destinations/d1", principal: fbCLI, status: 204, call: "deletedest:d1", event: eventDestinationDeleted},
		// Messages.
		{name: "messages list", method: "GET", path: "/v1/messages?q=hello&unread=1", principal: fbSession, status: 200, list: true, call: "messages:hello"},
		{name: "messages list locked", method: "GET", path: "/v1/messages", principal: fbSession, locked: true, status: 423, code: "vault_locked"},
		{name: "messages list cli", method: "GET", path: "/v1/messages", principal: fbCLI, status: 200, list: true, call: "messages:"},
		{name: "messages list bad channel", method: "GET", path: "/v1/messages?channel=fax", principal: fbSession, status: 422, code: "invalid"},
		{name: "message get", method: "GET", path: "/v1/messages/m1", principal: fbSession, status: 200, keys: []string{"id", "alias_id", "identity_label", "alias_address", "contact", "channel", "direction", "status", "subject", "snippet", "has_attachments", "read", "auth_results", "received_at", "headers", "text", "has_html", "attachments", "reverse_alias", "outbox"}, call: "message:m1"},
		{name: "message get missing", method: "GET", path: "/v1/messages/missing", principal: fbSession, status: 404, code: "not_found"},
		{name: "message view-token", method: "GET", path: "/v1/messages/m1/view-token", principal: fbSession, status: 200, keys: []string{"token", "expires_at"}},
		{name: "message view-token missing", method: "GET", path: "/v1/messages/missing/view-token", principal: fbSession, status: 404, code: "not_found"},
		{name: "message view-token locked", method: "GET", path: "/v1/messages/m1/view-token", principal: fbSession, locked: true, status: 423, code: "vault_locked"},
		{name: "message raw", method: "GET", path: "/v1/messages/m1/raw", principal: fbSession, status: 200, call: "raw:m1"},
		{name: "message patch", method: "PATCH", path: "/v1/messages/m1", body: `{"read":true}`, principal: fbSession, status: 204, call: "markread:m1"},
		{name: "message patch no read", method: "PATCH", path: "/v1/messages/m1", body: `{}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "message delete", method: "DELETE", path: "/v1/messages/m1", principal: fbSession, status: 204, call: "delete:m1", event: eventMessageDeleted},
		{name: "message release", method: "POST", path: "/v1/messages/m1/release", body: `{"approve_contact":true}`, principal: fbSession, status: 204, call: "release:m1:approve", event: eventMessageReleased},
		{name: "message release no body", method: "POST", path: "/v1/messages/m1/release", principal: fbSession, status: 204, call: "release:m1"},
		{name: "message release locked ok", method: "POST", path: "/v1/messages/m1/release", principal: fbSession, locked: true, status: 204},
		{name: "message reply", method: "POST", path: "/v1/messages/m1/reply", body: `{"text":"thanks"}`, principal: fbSession, status: 201, keys: []string{"message_id", "outbox_id"}, call: "reply:m1", event: eventMessageReplied},
		{name: "message reply empty", method: "POST", path: "/v1/messages/m1/reply", body: `{"text":"  "}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "message reply bad attachment", method: "POST", path: "/v1/messages/m1/reply", body: `{"text":"x","attachments":[{"name":"a.txt","content_type":"text/plain"}]}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "message send", method: "POST", path: "/v1/messages/send", body: "{\"alias_id\":\"al1\",\"to\":[\"Bob@Example.com\"],\"cc\":[\"bob@example.com\"],\"subject\":\"Hi\\r\\nBcc: evil@x\",\"text\":\"hello\"}", principal: fbSession, status: 201, keys: []string{"message_id", "outbox_id"}, call: "send:bob@example.com:HiBcc: evil@x", event: eventMessageSent},
		{name: "message send too many", method: "POST", path: "/v1/messages/send", body: `{"alias_id":"al1","to":["a1@x.io","a2@x.io","a3@x.io","a4@x.io","a5@x.io","a6@x.io","a7@x.io","a8@x.io","a9@x.io","a10@x.io","a11@x.io"],"text":"hello"}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "message send no recipient", method: "POST", path: "/v1/messages/send", body: `{"alias_id":"al1","to":[],"text":"hello"}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "message send bad address", method: "POST", path: "/v1/messages/send", body: `{"alias_id":"al1","to":["nope"],"text":"hello"}`, principal: fbSession, status: 422, code: "invalid"},
		{name: "message send locked", method: "POST", path: "/v1/messages/send", body: `{"alias_id":"al1","to":["a@b.io"],"text":"hello"}`, principal: fbSession, locked: true, status: 423, code: "vault_locked"},
		// Outbox.
		{name: "outbox list", method: "GET", path: "/v1/outbox?status=queued", principal: fbCLI, status: 200, array: true, call: "outbox:queued"},
		{name: "outbox list bad status", method: "GET", path: "/v1/outbox?status=lost", principal: fbSession, status: 422, code: "invalid"},
		{name: "outbox list locked ok", method: "GET", path: "/v1/outbox", principal: fbSession, locked: true, status: 200, array: true},
		{name: "outbox retry", method: "POST", path: "/v1/outbox/o1/retry", principal: fbCLI, status: 204, call: "retry:o1", event: eventOutboxRetried},
		{name: "outbox delete", method: "DELETE", path: "/v1/outbox/o1", principal: fbSession, status: 204, call: "deleteoutbox:o1", event: eventOutboxDeleted},
		{name: "outbox ext denied", method: "GET", path: "/v1/outbox", principal: fbExt, status: 403, code: "scope"},
		// Hooks.
		{name: "twilio hook 404", method: "POST", path: "/hooks/twilio/sms", body: `From=x`, status: 404, code: "not_found"},
		{name: "telnyx hook 404", method: "POST", path: "/hooks/telnyx", body: `{}`, status: 404, code: "not_found"},
		{name: "ingress without pipeline store", method: "POST", path: "/ingress/cloudflare", body: "raw", status: 503, code: "busy"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			vv := v
			if c.locked {
				vv = locked
			}
			env := fbNewEnv(t, vv, nil, c.principal)
			h := New(cfg, env.deps)
			rr := fbDo(h, c.method, c.path, c.body)
			if strings.Contains(c.name, "csrf") {
				// Re-run without the CSRF header.
				r := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
				rr = httptest.NewRecorder()
				h.ServeHTTP(rr, r)
			}
			if rr.Code != c.status {
				t.Fatalf("status %d want %d: %s", rr.Code, c.status, rr.Body.String())
			}
			if c.status >= 400 {
				code, _ := decodeErr(t, rr)
				if code != c.code {
					t.Fatalf("code %q want %q", code, c.code)
				}
				if c.status == 429 && rr.Header().Get("Retry-After") == "" {
					t.Fatal("429 without Retry-After")
				}
				return
			}
			if c.status != 204 && !strings.Contains(c.path, "/raw") {
				if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
					t.Fatalf("content type %q", ct)
				}
			}
			if c.array {
				var arr []json.RawMessage
				if err := json.Unmarshal(rr.Body.Bytes(), &arr); err != nil {
					t.Fatalf("not an array: %s", rr.Body.String())
				}
			}
			if c.list {
				fbHasKeys(t, rr.Body.Bytes(), "items", "next_cursor")
			}
			if len(c.keys) > 0 {
				fbHasKeys(t, rr.Body.Bytes(), c.keys...)
			}
			if c.call != "" {
				all := append(append(append([]string{}, env.alias.calls...), env.mail.calls...), env.backends.calls...)
				found := false
				for _, s := range all {
					if strings.HasPrefix(s, c.call) {
						found = true
					}
				}
				if !found {
					t.Fatalf("call %q not recorded in %v", c.call, all)
				}
			}
			if c.event != "" {
				found := false
				for _, e := range env.audit.events {
					if e == c.event {
						found = true
					}
				}
				if !found {
					t.Fatalf("audit event %q not logged: %v", c.event, env.audit.events)
				}
			}
		})
	}
}

// TestServiceErrorsPassThrough checks that *model.Error values from the
// services keep their status and code and that unknown errors become 500.
func TestServiceErrorsPassThrough(t *testing.T) {
	v, _ := fbUnlockedVault(t)
	env := fbNewEnv(t, v, nil, fbSession)
	env.alias.err = model.Conflict("destination_unverified", "verify first")
	env.backends.err = model.Conflict("in_use", "aliases forward here")
	env.mail.err = context.DeadlineExceeded
	h := New(config.Defaults(), env.deps)

	rr := fbDo(h, "POST", "/v1/aliases", `{"identity_id":"id1"}`)
	if code, _ := decodeErr(t, rr); rr.Code != 409 || code != "destination_unverified" {
		t.Fatalf("alias: %d %s", rr.Code, rr.Body.String())
	}
	rr = fbDo(h, "DELETE", "/v1/destinations/d1", "")
	if code, _ := decodeErr(t, rr); rr.Code != 409 || code != "in_use" {
		t.Fatalf("destination: %d %s", rr.Code, rr.Body.String())
	}
	rr = fbDo(h, "GET", "/v1/outbox", "")
	if code, _ := decodeErr(t, rr); rr.Code != 503 || code != "busy" {
		t.Fatalf("outbox: %d %s", rr.Code, rr.Body.String())
	}
}

// TestNotConfigured checks the 503 when a service is missing from Deps.
func TestNotConfigured(t *testing.T) {
	v, _ := fbUnlockedVault(t)
	h := New(config.Defaults(), Deps{Vault: v, Auth: fakeAuth{p: fbSession}})
	for _, p := range []string{"/v1/aliases", "/v1/requests", "/v1/domains", "/v1/destinations", "/v1/messages", "/v1/outbox"} {
		rr := fbDo(h, "GET", p, "")
		if code, _ := decodeErr(t, rr); rr.Code != 503 || code != "busy" {
			t.Fatalf("%s: %d %s", p, rr.Code, rr.Body.String())
		}
		if rr.Header().Get("Retry-After") == "" {
			t.Fatalf("%s: no Retry-After", p)
		}
	}
}

// TestRawDownloadHeaders checks the message/rfc822 download.
func TestRawDownloadHeaders(t *testing.T) {
	v, _ := fbUnlockedVault(t)
	env := fbNewEnv(t, v, nil, fbSession)
	h := New(config.Defaults(), env.deps)
	rr := fbDo(h, "GET", "/v1/messages/m1/raw", "")
	if rr.Code != 200 {
		t.Fatalf("status %d", rr.Code)
	}
	if rr.Header().Get("Content-Type") != "message/rfc822" {
		t.Fatalf("content type %q", rr.Header().Get("Content-Type"))
	}
	if cd := rr.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment; filename=\"m1.eml\"") {
		t.Fatalf("disposition %q", cd)
	}
	if rr.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("nosniff missing")
	}
	if !strings.HasPrefix(rr.Body.String(), "From: a@b") {
		t.Fatalf("body %q", rr.Body.String())
	}
}

// TestViewTokenRoundTrip checks the token issued by the API opens /view.
func TestViewTokenRoundTrip(t *testing.T) {
	v, _ := fbUnlockedVault(t)
	env := fbNewEnv(t, v, nil, fbSession)
	h := New(config.Defaults(), env.deps)
	rr := fbDo(h, "GET", "/v1/messages/m1/view-token", "")
	if rr.Code != 200 {
		t.Fatalf("token status %d %s", rr.Code, rr.Body.String())
	}
	var body viewTokenBody
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.ExpiresAt < time.Now().Add(9*time.Minute).Unix() || body.ExpiresAt > time.Now().Add(11*time.Minute).Unix() {
		t.Fatalf("expires_at %d not about 10 minutes out", body.ExpiresAt)
	}
	// The public route accepts it without any credential.
	r := httptest.NewRequest("GET", "/view/m1?t="+body.Token, nil)
	rr = httptest.NewRecorder()
	New(config.Defaults(), Deps{Vault: v, Mail: env.mail}).ServeHTTP(rr, r)
	if rr.Code != 200 {
		t.Fatalf("view status %d %s", rr.Code, rr.Body.String())
	}
}

// TestRoutesBSchemas validates the 2xx bodies of this step against the
// schemas under testdata/schemas (section 15).
func TestRoutesBSchemas(t *testing.T) {
	v, _ := fbUnlockedVault(t)
	env := fbNewEnv(t, v, nil, fbSession)
	h := New(config.Defaults(), env.deps)
	cases := []struct {
		method, path, body, schema string
	}{
		{"GET", "/v1/aliases", "", "aliases_list.json"},
		{"POST", "/v1/aliases", `{"identity_id":"id1"}`, "alias.json"},
		{"GET", "/v1/aliases/al1", "", "alias.json"},
		{"GET", "/v1/aliases/al1/contacts", "", "contacts.json"},
		{"POST", "/v1/aliases/al1/contacts", `{"address":"jane@store.example"}`, "contact_created.json"},
		{"PATCH", "/v1/contacts/c1", `{"status":"approved"}`, "contact.json"},
		{"GET", "/v1/requests", "", "requests.json"},
		{"GET", "/v1/cloudflare/zones", "", "zones.json"},
		{"GET", "/v1/domains", "", "domains.json"},
		{"POST", "/v1/domains", `{"name":"mail.example","backend":"cloudflare_worker","cf_zone_id":"z1"}`, "domain_created.json"},
		{"GET", "/v1/domains/dom1", "", "domain.json"},
		{"GET", "/v1/domains/dom1/dns", "", "dns_checks.json"},
		{"POST", "/v1/domains/dom1/reconcile", "", "reconcile.json"},
		{"GET", "/v1/domains/dom1/worker", "", "worker_bundle.json"},
		{"POST", "/v1/domains/dom1/worker-secret", "", "worker_secret.json"},
		{"GET", "/v1/destinations", "", "destinations.json"},
		{"POST", "/v1/destinations", `{"kind":"email","address":"me@example.com"}`, "destination.json"},
		{"POST", "/v1/destinations/d1/verify", `{"code":"123456"}`, "destination.json"},
		{"GET", "/v1/messages", "", "messages_list.json"},
		{"GET", "/v1/messages/m1", "", "message_detail.json"},
		{"GET", "/v1/messages/m1/view-token", "", "view_token.json"},
		{"POST", "/v1/messages/m1/reply", `{"text":"ok"}`, "send_result.json"},
		{"POST", "/v1/messages/send", `{"alias_id":"al1","to":["a@b.io"],"text":"ok"}`, "send_result.json"},
		{"GET", "/v1/outbox", "", "outbox.json"},
		{"DELETE", "/v1/outbox/o1", "", "no_content.json"},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			rr := fbDo(h, c.method, c.path, c.body)
			if rr.Code/100 != 2 {
				t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
			}
			checkSchema(t, c.schema, rr.Body.Bytes())
		})
	}
}
