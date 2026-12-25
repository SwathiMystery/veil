package alias

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

type fakeCrypto struct{}

func (fakeCrypto) Locked() bool { return false }
func (fakeCrypto) Enc(table, id, col string, pt []byte) ([]byte, error) {
	return []byte("V|" + table + ":" + id + ":" + col + "|" + string(pt)), nil
}
func (fakeCrypto) EncS(table, id, col string, pt []byte) ([]byte, error) {
	return []byte("S|" + table + ":" + id + ":" + col + "|" + string(pt)), nil
}
func (fakeCrypto) Dec(table, id, col string, blob []byte) ([]byte, error) {
	return unwrap(table, id, col, blob)
}
func (fakeCrypto) DecS(table, id, col string, blob []byte) ([]byte, error) {
	return unwrap(table, id, col, blob)
}
func unwrap(table, id, col string, blob []byte) ([]byte, error) {
	p := bytes.SplitN(blob, []byte("|"), 3)
	if len(p) != 3 || string(p[1]) != table+":"+id+":"+col {
		return nil, errors.New("aad mismatch")
	}
	return p[2], nil
}

type fakeBackend struct {
	mu      sync.Mutex
	calls   []string
	failing bool
}

func (b *fakeBackend) record(s string) {
	b.mu.Lock()
	b.calls = append(b.calls, s)
	b.mu.Unlock()
}
func (b *fakeBackend) Caps() backend.Caps {
	return backend.Caps{Inbox: true, ReverseAlias: true, Policy: true, MaxAliases: 3}
}
func (b *fakeBackend) CreateAlias(ctx context.Context, a *model.Alias, d *model.Destination) (string, error) {
	b.record("create " + a.Address)
	if b.failing {
		return "", errors.New("cf down")
	}
	return "rule-" + a.LocalPart, nil
}
func (b *fakeBackend) UpdateAlias(ctx context.Context, a *model.Alias, d *model.Destination) error {
	b.record("update " + a.Address + " " + a.Status)
	if b.failing {
		return errors.New("cf down")
	}
	return nil
}
func (b *fakeBackend) DeleteAlias(ctx context.Context, a *model.Alias, purge bool) error {
	if purge {
		b.record("purge " + a.Address)
	} else {
		b.record("delete " + a.Address)
	}
	return nil
}
func (b *fakeBackend) AddDestination(ctx context.Context, d *model.Destination) (string, error) {
	return "", nil
}
func (b *fakeBackend) DestinationVerified(ctx context.Context, d *model.Destination) (bool, error) {
	return true, nil
}
func (b *fakeBackend) DNSChecks(ctx context.Context, dom *model.Domain) ([]backend.Check, error) {
	return nil, nil
}
func (b *fakeBackend) Reconcile(ctx context.Context, dom *model.Domain) (backend.Report, error) {
	return backend.Report{}, nil
}

type fakeJobs struct {
	mu    sync.Mutex
	kinds []string
	// unique, when set, makes the fake implement EnqueueUnique and dedupe on
	// kind plus payload like the real runner.
	unique  bool
	pending map[string]bool
}

func (j *fakeJobs) Enqueue(ctx context.Context, kind string, payload any, runAt int64) (string, error) {
	j.mu.Lock()
	j.kinds = append(j.kinds, kind)
	j.mu.Unlock()
	return ids.New(), nil
}

// uniqueJobs wraps fakeJobs with EnqueueUnique.
type uniqueFakeJobs struct{ *fakeJobs }

func (j uniqueFakeJobs) EnqueueUnique(ctx context.Context, kind string, payload any, runAt int64) (string, bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	key := kind + ":" + fmt.Sprint(payload)
	if j.pending == nil {
		j.pending = map[string]bool{}
	}
	if j.pending[key] {
		return "", false, nil
	}
	j.pending[key] = true
	j.kinds = append(j.kinds, kind)
	return ids.New(), true, nil
}

type fakeHeld struct {
	released, discarded []string
	sweeps              int
}

func (h *fakeHeld) ReleaseHeld(ctx context.Context, id string) error {
	h.released = append(h.released, id)
	return nil
}
func (h *fakeHeld) DiscardHeld(ctx context.Context, id string) error {
	h.discarded = append(h.discarded, id)
	return nil
}
func (h *fakeHeld) ReleaseApproved(ctx context.Context) (int, error) {
	h.sweeps++
	return 0, nil
}

type settings map[string]string

func (s settings) Get(ctx context.Context, k string) (string, error) { return s[k], nil }

type world struct {
	st       *store.Store
	svc      *Service
	be       *fakeBackend
	jobs     *fakeJobs
	held     *fakeHeld
	settings settings
	cfDomain string
	native   string
	dest     string
	badDest  string
	identity string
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
	w := &world{st: st, be: &fakeBackend{}, jobs: &fakeJobs{}, held: &fakeHeld{}, now: time.Unix(1_800_000_000, 0)}
	w.cfDomain, w.native, w.dest, w.badDest, w.identity = ids.New(), ids.New(), ids.New(), ids.New(), ids.New()
	w.exec(t, `INSERT INTO domain (id, name, reply_domain, backend, catch_all, created_at) VALUES (?,?,?,?,?,1)`, w.cfDomain, "cf.example", "cf.example", model.BackendCloudflareRules, "reject")
	w.exec(t, `INSERT INTO domain (id, name, reply_domain, backend, catch_all, created_at) VALUES (?,?,?,?,?,1)`, w.native, "native.example", "reply.native.example", model.BackendNativeSMTP, "reject")
	w.exec(t, `INSERT INTO destination (id, kind, address, verified_at, is_default, created_at) VALUES (?,?,?,?,1,1)`, w.dest, "email", "owner@gmail.example", 1)
	w.exec(t, `INSERT INTO destination (id, kind, address, is_default, created_at) VALUES (?,?,?,0,1)`, w.badDest, "email", "new@gmail.example")
	w.exec(t, `INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at) VALUES (?,?,?,1,1)`, w.identity, []byte("x"), []byte("[]"))
	reg := backend.NewRegistry()
	reg.Register(model.BackendCloudflareRules, w.be)
	w.settings = settings{model.SettingDefaultDomainID: w.cfDomain, model.SettingDefaultDestinationID: w.dest}
	w.svc, err = NewService(Deps{Store: st, Crypto: fakeCrypto{}, Backends: reg, Jobs: w.jobs, Settings: w.settings, Held: w.held, Now: func() time.Time { return w.now }})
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

func (w *world) newIdentity(t *testing.T) string {
	t.Helper()
	id := ids.New()
	w.exec(t, `INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at) VALUES (?,?,?,1,1)`, id, []byte("x"), []byte("[]"))
	return id
}

func isCode(err error, code string) bool {
	var me *model.Error
	return errors.As(err, &me) && me.Code == code
}

func TestAliasCreateRules(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	v, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: w.identity})
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != "active" || v.Policy != "unrestricted" || !v.Forward || !v.KeepCopy || v.DestinationID != w.dest || !strings.HasSuffix(v.Address, "@cf.example") || v.Format != "words" {
		t.Errorf("view = %+v", v)
	}
	if v.Backend.CFRuleID == "" || v.Backend.SyncedAt == 0 || v.Backend.Error != "" {
		t.Errorf("backend state = %+v", v.Backend)
	}
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: w.identity}); !isCode(err, "alias_exists") {
		t.Errorf("second alias: %v", err)
	}
	id2 := w.newIdentity(t)
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: id2, DestinationID: w.badDest}); !isCode(err, "destination_unverified") {
		t.Errorf("unverified: %v", err)
	}
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: id2, LocalPart: "postmaster"}); !isCode(err, "reserved_local_part") {
		t.Errorf("reserved: %v", err)
	}
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: id2, LocalPart: "Bad Part"}); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("invalid: %v", err)
	}
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: id2, LocalPart: v.Address[:strings.Index(v.Address, "@")]}); !isCode(err, "local_part_taken") {
		t.Errorf("taken: %v", err)
	}
	store.BurnAddress(ctx, w.st.DB, "burned@cf.example", 1)
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: id2, LocalPart: "burned"}); !isCode(err, "local_part_taken") {
		t.Errorf("burned: %v", err)
	}
	f := false
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: id2, Forward: &f}); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("forward off on rules domain: %v", err)
	}
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: "missing"}); !errors.Is(err, model.ErrNotFound) {
		t.Errorf("missing identity: %v", err)
	}
	// Custom on native domain with forwarding off, no backend push.
	v2, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: id2, DomainID: w.native, LocalPart: "Custom.Name", Forward: &f, Policy: "approval"})
	if err != nil {
		t.Fatal(err)
	}
	if v2.Address != "custom.name@native.example" || v2.Forward || v2.Policy != "approval" || v2.Format != "custom" || v2.Backend.SyncedAt == 0 {
		t.Errorf("native view = %+v", v2)
	}
	// Backend failure: row kept, error recorded, job queued.
	w.be.failing = true
	id3 := w.newIdentity(t)
	v3, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: id3})
	if err != nil {
		t.Fatal(err)
	}
	if v3.Backend.Error != "cf down" || v3.Backend.SyncedAt != 0 || len(w.jobs.kinds) != 1 || w.jobs.kinds[0] != model.JobCFSyncAlias {
		t.Errorf("failed push: %+v jobs=%v", v3.Backend, w.jobs.kinds)
	}
	w.be.failing = false
	synced, err := w.svc.Sync(ctx, v3.ID)
	if err != nil || synced.Backend.Error != "" || synced.Backend.CFRuleID == "" {
		t.Errorf("sync: %+v %v", synced.Backend, err)
	}
	// Backend cap (3 on the fake).
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: w.newIdentity(t)}); err != nil {
		t.Fatalf("third: %v", err)
	}
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: w.newIdentity(t)}); !isCode(err, "alias_limit") {
		t.Errorf("limit: %v", err)
	}
	list, _ := w.svc.List(ctx, model.AliasQuery{DomainID: w.cfDomain})
	if len(list) != 3 {
		t.Errorf("list = %d", len(list))
	}
	local, addr, err := w.svc.Preview(ctx, w.native, "site", "https://www.Shop.Example.com/x")
	if err != nil || !strings.HasPrefix(local, "example.") || addr != local+"@native.example" {
		t.Errorf("preview = %q %q %v", local, addr, err)
	}
}

func TestAliasUpdateDeleteRestore(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	v, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: w.identity})
	if err != nil {
		t.Fatal(err)
	}
	dis, name, pol := "disabled", "My Shop", "locked"
	v, err = w.svc.Update(ctx, v.ID, model.AliasPatch{Status: &dis, FromName: &name, Policy: &pol})
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != "disabled" || v.FromName != "My Shop" || v.Policy != "locked" {
		t.Errorf("updated = %+v", v)
	}
	a, _ := store.GetAlias(ctx, w.st.DB, v.ID)
	if !strings.HasPrefix(string(a.FromNameSenc), "S|alias:"+a.ID+":from_name_senc|") {
		t.Errorf("from_name_senc = %q", a.FromNameSenc)
	}
	if !strings.Contains(strings.Join(w.be.calls, ";"), "update "+v.Address+" disabled") {
		t.Errorf("backend calls = %v", w.be.calls)
	}
	del := "deleted"
	if _, err := w.svc.Update(ctx, v.ID, model.AliasPatch{Status: &del}); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("PATCH deleted: %v", err)
	}
	f := false
	if _, err := w.svc.Update(ctx, v.ID, model.AliasPatch{Forward: &f}); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("forward on rules domain: %v", err)
	}
	bad := w.badDest
	if _, err := w.svc.Update(ctx, v.ID, model.AliasPatch{DestinationID: &bad}); !isCode(err, "destination_unverified") {
		t.Errorf("unverified destination: %v", err)
	}
	if err := w.svc.Delete(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	a, _ = store.GetAlias(ctx, w.st.DB, v.ID)
	if a.Status != "deleted" || a.DeletedAt != w.now.Unix() || a.PurgeAfter != w.now.Add(PurgeAfter).Unix() {
		t.Errorf("deleted = %+v", a)
	}
	if !strings.Contains(strings.Join(w.be.calls, ";"), "delete "+v.Address) {
		t.Errorf("backend calls = %v", w.be.calls)
	}
	if err := w.svc.Delete(ctx, v.ID); !isCode(err, "status_transition") {
		t.Errorf("double delete: %v", err)
	}
	act := "active"
	if _, err := w.svc.Update(ctx, v.ID, model.AliasPatch{Status: &act}); !isCode(err, "alias_deleted") {
		t.Errorf("patch a deleted alias: %v", err)
	}
	// The identity may get a fresh alias while the old one is deleted.
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: w.identity, DomainID: w.native}); err != nil {
		t.Errorf("new alias after delete: %v", err)
	}
	r, err := w.svc.Restore(ctx, v.ID)
	if err != nil || r.Status != "active" || r.DeletedAt != 0 {
		t.Errorf("restore = %+v %v", r, err)
	}
	// Purge burns and refuses restore afterwards.
	if err := w.svc.Delete(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	a, _ = store.GetAlias(ctx, w.st.DB, v.ID)
	if err := w.svc.Purge(ctx, a); err != nil {
		t.Fatal(err)
	}
	if burned, _ := store.IsBurned(ctx, w.st.DB, v.Address); !burned {
		t.Error("purge must burn")
	}
	if _, err := w.svc.Get(ctx, v.ID); !errors.Is(err, model.ErrNotFound) {
		t.Errorf("purged alias still there: %v", err)
	}
	if !strings.Contains(strings.Join(w.be.calls, ";"), "purge "+v.Address) {
		t.Errorf("backend calls = %v", w.be.calls)
	}
	if err := w.svc.Purge(ctx, &model.Alias{Status: "active"}); !errors.Is(err, ErrTransition) {
		t.Errorf("purge active: %v", err)
	}
}

func TestContactsAndRequests(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	v, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: w.identity, DomainID: w.native})
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.svc.CreateContact(ctx, v.ID, "Jane@Store.Example", "Jane")
	if err != nil {
		t.Fatal(err)
	}
	if c.Address != "jane@store.example" || c.Status != "approved" || c.Name != "Jane" || !strings.HasPrefix(c.ReverseAlias, "ra+") || !strings.HasSuffix(c.ReverseAlias, "@reply.native.example") {
		t.Errorf("contact = %+v", c)
	}
	if _, err := w.svc.CreateContact(ctx, v.ID, "not-an-address", ""); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("bad address: %v", err)
	}
	// Same address again updates instead of duplicating.
	c2, err := w.svc.CreateContact(ctx, v.ID, "jane@store.example", "Jane D")
	if err != nil || c2.ID != c.ID || c2.Name != "Jane D" {
		t.Errorf("dup contact = %+v %v", c2, err)
	}
	// Pending contact with held messages shows as a request.
	pend := &model.Contact{ID: ids.New(), AliasID: v.ID, Address: "p@x.example", ReverseToken: strings.Repeat("a", 20), Status: "pending", FirstSeenAt: 2}
	if err := store.InsertContact(ctx, w.st.DB, pend); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		m := &model.Message{ID: ids.New(), AliasID: v.ID, ContactID: pend.ID, Channel: "email", Direction: "in", Status: "held", Source: "smtp", ReceivedAt: int64(10 + i),
			SubjectEnc: []byte("V|message:" + "x" + ":subject_enc|Held " + string(rune('1'+i)))}
		m.SubjectEnc = []byte("V|message:" + m.ID + ":subject_enc|Held " + string(rune('1'+i)))
		if err := store.InsertMessage(ctx, w.st.DB, m); err != nil {
			t.Fatal(err)
		}
	}
	reqs, err := w.svc.Requests(ctx)
	if err != nil || len(reqs) != 1 || reqs[0].HeldCount != 2 || reqs[0].LatestSubject != "Held 2" || reqs[0].LatestAt != 11 || reqs[0].Contact.ID != pend.ID {
		t.Errorf("requests = %+v %v", reqs, err)
	}
	if len(reqs) == 1 && (reqs[0].AliasID != v.ID || reqs[0].AliasAddress != v.Address) {
		t.Errorf("request alias = %q %q, want %q %q", reqs[0].AliasID, reqs[0].AliasAddress, v.ID, v.Address)
	}
	// The identity label is filled when it decrypts (the fixture label is
	// opaque, so it stays empty), never an error.
	w.exec(t, `UPDATE identity SET label_enc = ? WHERE id = (SELECT identity_id FROM alias WHERE id = ?)`, []byte("V|identity:"+v.IdentityID+":label_enc|Shop"), v.ID)
	if reqs, _ := w.svc.Requests(ctx); len(reqs) != 1 || reqs[0].IdentityLabel != "Shop" {
		t.Errorf("identity label = %+v", reqs)
	}
	w.settings[model.SettingReverseAliasIncludeSender] = "1"
	list, _ := w.svc.Contacts(ctx, v.ID, "pending")
	if len(list) != 1 || list[0].ReverseAlias != "ra+"+pend.ReverseToken+"+p_at_x.example@reply.native.example" {
		t.Errorf("pending list = %+v", list)
	}
	if _, err := w.svc.Contacts(ctx, v.ID, "weird"); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("bad status filter: %v", err)
	}
	if err := w.svc.Approve(ctx, pend.ID); err != nil {
		t.Fatal(err)
	}
	if len(w.held.released) != 1 || w.held.released[0] != pend.ID {
		t.Errorf("released = %v", w.held.released)
	}
	if got, _ := store.GetContact(ctx, w.st.DB, pend.ID); got.Status != "approved" {
		t.Error("not approved")
	}
	if reqs, _ := w.svc.Requests(ctx); len(reqs) != 0 {
		t.Error("approved contact still listed")
	}
	if err := w.svc.Block(ctx, pend.ID); err != nil {
		t.Fatal(err)
	}
	if len(w.held.discarded) != 1 {
		t.Errorf("discarded = %v", w.held.discarded)
	}
	// Same status again is a no-op for side effects.
	w.svc.Block(ctx, pend.ID)
	if len(w.held.discarded) != 1 {
		t.Error("duplicate block triggered discard twice")
	}
	bad := "nope"
	if _, err := w.svc.UpdateContact(ctx, pend.ID, model.ContactPatch{Status: &bad}); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("bad status: %v", err)
	}
	if err := w.svc.DeleteContact(ctx, pend.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.svc.DeleteContact(ctx, pend.ID); !errors.Is(err, model.ErrNotFound) {
		t.Errorf("double delete: %v", err)
	}
	if err := w.svc.Approve(ctx, "missing"); err == nil {
		t.Error("approve missing")
	}
}

func TestAliasCreateDerivesDefaults(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	// No settings at all: the oldest domain and the is_default destination
	// are used (the documented setup flow never writes the settings).
	delete(w.settings, model.SettingDefaultDomainID)
	delete(w.settings, model.SettingDefaultDestinationID)
	w.exec(t, `UPDATE domain SET created_at=0 WHERE id=?`, w.cfDomain)
	v, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: w.identity})
	if err != nil {
		t.Fatalf("create with derived defaults: %v", err)
	}
	if v.DestinationID != w.dest || !strings.HasSuffix(v.Address, "@cf.example") {
		t.Errorf("view = %+v", v)
	}
	if local, addr, err := w.svc.Preview(ctx, "", "chars", ""); err != nil || addr != local+"@cf.example" {
		t.Errorf("preview with derived domain = %q %q %v", local, addr, err)
	}
	// Only destination, unverified and not flagged default: it is still the
	// default so the user sees destination_unverified, not "no default".
	w.exec(t, `DELETE FROM alias`)
	w.exec(t, `UPDATE destination SET is_default=0`)
	w.exec(t, `DELETE FROM destination WHERE id=?`, w.dest)
	if _, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: w.newIdentity(t)}); !isCode(err, "destination_unverified") {
		t.Errorf("single unverified destination: %v", err)
	}
	// Several verified destinations and no default: a real 422.
	w.exec(t, `UPDATE destination SET verified_at=1`)
	w.exec(t, `INSERT INTO destination (id, kind, address, verified_at, is_default, created_at) VALUES (?,?,?,?,0,2)`, ids.New(), "email", "two@gmail.example", 1)
	_, err = w.svc.Create(ctx, model.AliasCreate{IdentityID: w.newIdentity(t)})
	var me *model.Error
	if !errors.As(err, &me) || me.Fields["destination_id"] != "no default destination is configured" {
		t.Errorf("ambiguous destinations: %v", err)
	}
	// No domain at all: the message the API maps to 409 no_domain.
	w.exec(t, `DELETE FROM alias`)
	w.exec(t, `DELETE FROM domain`)
	_, err = w.svc.Create(ctx, model.AliasCreate{IdentityID: w.newIdentity(t), DestinationID: w.badDest})
	if !errors.As(err, &me) || !strings.Contains(me.Fields["domain_id"], "no default domain") {
		t.Errorf("no domain: %v", err)
	}
}

func TestSyncJobDoesNotRequeueItself(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	uj := uniqueFakeJobs{w.jobs}
	w.svc.d.Jobs = uj
	w.be.failing = true
	v, err := w.svc.Create(ctx, model.AliasCreate{IdentityID: w.identity})
	if err != nil {
		t.Fatal(err)
	}
	// The API push queued exactly one job; a second failing API push for the
	// same alias does not add another while it is pending.
	pol := "approval"
	if _, err := w.svc.Update(ctx, v.ID, model.AliasPatch{Policy: &pol}); err != nil {
		t.Fatal(err)
	}
	if len(w.jobs.kinds) != 1 {
		t.Fatalf("jobs after two failing API pushes = %v", w.jobs.kinds)
	}
	// The job handler calls Sync: the failure is returned for the runner's
	// backoff and no new job is queued, so jobs never multiply.
	for i := 0; i < 3; i++ {
		view, err := w.svc.Sync(ctx, v.ID)
		if err == nil || !strings.Contains(err.Error(), "cf down") {
			t.Fatalf("sync %d: err = %v", i, err)
		}
		if view == nil || view.Backend.Error != "cf down" {
			t.Fatalf("sync %d: view = %+v", i, view)
		}
	}
	if len(w.jobs.kinds) != 1 {
		t.Errorf("jobs after failing syncs = %v", w.jobs.kinds)
	}
	w.be.failing = false
	if view, err := w.svc.Sync(ctx, v.ID); err != nil || view.Backend.Error != "" || view.Backend.CFRuleID == "" {
		t.Errorf("sync after recovery: %+v %v", view, err)
	}
}

func TestRequestsSweepsApprovedHeld(t *testing.T) {
	w := newWorld(t)
	if _, err := w.svc.Requests(context.Background()); err != nil {
		t.Fatal(err)
	}
	if w.held.sweeps != 1 {
		t.Errorf("ReleaseApproved calls = %d, want 1", w.held.sweeps)
	}
}
