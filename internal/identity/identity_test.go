package identity

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/gen"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

var testParams = crypto.Params{MemKiB: crypto.MinMemKiB, Time: crypto.MinTime, Par: 1}

type env struct {
	st  *store.Store
	v   *vault.Vault
	svc *Service
	set *Settings
	ctx context.Context
	now int64
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenDir(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sk, _ := crypto.NewKey()
	v, err := vault.New(vault.Options{Store: st, ServiceKey: sk})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Init(ctx, []byte("correct horse battery"), testParams); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Lock)
	e := &env{st: st, v: v, svc: New(st, v, nil), set: NewSettings(st, v, nil), ctx: ctx, now: 1_700_000_000}
	e.svc.now = func() int64 { return e.now }
	return e
}

func ptr[T any](v T) *T { return &v }

func TestCreateWithWant(t *testing.T) {
	e := newEnv(t)
	d, err := e.svc.Create(e.ctx, model.IdentityCreate{
		Host: "https://Accounts.GitHub.com/login", Want: []string{WantEmail, WantUsername, WantPassword},
		Sites: []string{"github.com", "accounts.github.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Label != "github.com" {
		t.Fatalf("label = %q", d.Label)
	}
	if len(d.Sites) != 2 || d.Sites[0] != "accounts.github.com" || d.Sites[1] != "github.com" {
		t.Fatalf("sites = %v", d.Sites)
	}
	if !regexp.MustCompile(`^[a-z]+[0-9]{2}$`).MatchString(d.Username) {
		t.Fatalf("username = %q", d.Username)
	}
	if len(d.Password) != gen.DefaultLength || gen.CountClass(d.Password, gen.Symbols) < 1 {
		t.Fatalf("password = %q", d.Password)
	}
	if d.Alias != nil || d.TOTP != nil || len(d.Fields) != 0 || len(d.PasswordHistory) != 0 {
		t.Fatalf("unexpected extras: %+v", d)
	}
	if d.CreatedAt != e.now || d.UpdatedAt != e.now || d.DeletedAt != 0 {
		t.Fatalf("timestamps %+v", d)
	}
	// Site index: host lookup finds it by registrable domain.
	if got := e.v.SiteLookup("github.com"); len(got) != 1 || got[0] != d.ID {
		t.Fatalf("index = %v", got)
	}
	// Minimal create: no want, no host.
	m, err := e.svc.Create(e.ctx, model.IdentityCreate{})
	if err != nil {
		t.Fatal(err)
	}
	if m.Label != "New identity" || m.Username != "" || m.Password != "" || len(m.Sites) != 0 {
		t.Fatalf("minimal = %+v", m)
	}
	// Bad want and bad site are 422 with fields.
	_, err = e.svc.Create(e.ctx, model.IdentityCreate{Want: []string{"phone"}})
	var me *model.Error
	if !errors.As(err, &me) || me.Status != 422 || me.Fields["want"] == "" {
		t.Fatalf("bad want = %v", err)
	}
	_, err = e.svc.Create(e.ctx, model.IdentityCreate{Sites: []string{"not a host"}})
	if !errors.As(err, &me) || me.Fields["sites"] == "" {
		t.Fatalf("bad site = %v", err)
	}
	// Password options and settings defaults.
	p, err := e.svc.Create(e.ctx, model.IdentityCreate{Want: []string{WantPassword},
		PasswordOptions: &model.PasswordOptions{Passphrase: &model.PassphraseOptions{Words: 4}}})
	if err != nil || len(strings.Split(p.Password, "-")) != 4 {
		t.Fatalf("passphrase = %q %v", p.Password, err)
	}
	if _, err := e.set.Set(e.ctx, map[string]string{model.SettingPasswordLength: "32", model.SettingPasswordSymbols: "0"}); err != nil {
		t.Fatal(err)
	}
	p, err = e.svc.Create(e.ctx, model.IdentityCreate{Want: []string{WantPassword}})
	if err != nil || len(p.Password) != 32 || gen.CountClass(p.Password, gen.Symbols) != 0 {
		t.Fatalf("settings defaults = %q %v", p.Password, err)
	}
}

func TestListFiltersAndCursor(t *testing.T) {
	e := newEnv(t)
	var ids []string
	for i, h := range []string{"github.com", "shop.example.co.uk", "mail.google.com", "news.example.org"} {
		e.now++
		d, err := e.svc.Create(e.ctx, model.IdentityCreate{Host: h, Want: []string{WantUsername}})
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			if _, err := e.svc.Update(e.ctx, d.ID, model.IdentityPatch{Favorite: ptr(true), Label: ptr("My Shop")}); err != nil {
				t.Fatal(err)
			}
		}
		ids = append(ids, d.ID)
	}
	items, next, err := e.svc.List(e.ctx, model.IdentityQuery{})
	if err != nil || len(items) != 4 || next != "" {
		t.Fatalf("all = %d %q %v", len(items), next, err)
	}
	if items[0].ID != ids[3] || items[3].ID != ids[0] {
		t.Fatal("not newest first")
	}
	if !items[0].Match.Allowed || items[0].Match.Reason != "" {
		t.Fatalf("match = %+v", items[0].Match)
	}
	// q on label (case insensitive) and on site.
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Q: "my shop"})
	if len(items) != 1 || items[0].ID != ids[1] || items[0].Label != "My Shop" {
		t.Fatalf("q label = %+v", items)
	}
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Q: "EXAMPLE"})
	if len(items) != 2 {
		t.Fatalf("q site = %d", len(items))
	}
	// host matches by registrable domain, with the cross origin verdict.
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Host: "www.example.co.uk", TopHost: "example.co.uk"})
	if len(items) != 1 || items[0].ID != ids[1] || !items[0].Match.Allowed {
		t.Fatalf("host = %+v", items)
	}
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Host: "accounts.google.com", TopHost: "evil.example"})
	if len(items) != 1 || items[0].Match.Allowed || items[0].Match.Reason != MatchCrossOrigin {
		t.Fatalf("cross origin = %+v", items)
	}
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Favorite: ptr(true)})
	if len(items) != 1 || !items[0].Favorite {
		t.Fatalf("favorite = %+v", items)
	}
	// Pagination.
	items, next, _ = e.svc.List(e.ctx, model.IdentityQuery{Limit: 3})
	if len(items) != 3 || next != items[2].ID {
		t.Fatalf("page 1 = %d %q", len(items), next)
	}
	items, next, _ = e.svc.List(e.ctx, model.IdentityQuery{Limit: 3, Cursor: next})
	if len(items) != 1 || next != "" || items[0].ID != ids[0] {
		t.Fatalf("page 2 = %+v %q", items, next)
	}
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Cursor: "nonexistent"})
	if len(items) != 4 {
		t.Fatal("unknown cursor must start over")
	}
	// Trash is separate.
	if err := e.svc.Delete(e.ctx, ids[0], false); err != nil {
		t.Fatal(err)
	}
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{})
	if len(items) != 3 {
		t.Fatal("deleted still listed")
	}
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Deleted: true})
	if len(items) != 1 || items[0].DeletedAt == 0 {
		t.Fatalf("trash = %+v", items)
	}
}

// TestListUsesSiteIndexAndPagesInSQL: the host path resolves ids through
// the vault site index instead of decrypting every row, the plain list
// pages by (created_at, id) in SQL with the favorite filter applied there,
// and the trash filtered by host still falls back to a scan because
// deleted identities leave the index.
func TestListUsesSiteIndexAndPagesInSQL(t *testing.T) {
	e := newEnv(t)
	var ids []string
	for i := 0; i < 7; i++ {
		e.now++
		d, err := e.svc.Create(e.ctx, model.IdentityCreate{Host: "shop.example", Want: []string{WantUsername}})
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 {
			if _, err := e.svc.Update(e.ctx, d.ID, model.IdentityPatch{Favorite: ptr(true)}); err != nil {
				t.Fatal(err)
			}
		}
		ids = append(ids, d.ID)
	}
	// Two identities share a created_at so the keyset tie break on id is
	// exercised.
	if _, err := e.st.DB.Exec("UPDATE identity SET created_at = (SELECT created_at FROM identity WHERE id = ?) WHERE id = ?", ids[6], ids[5]); err != nil {
		t.Fatal(err)
	}

	// Walk every page: each id exactly once, newest first, no duplicates.
	var seen []string
	cursor := ""
	for pages := 0; ; pages++ {
		items, next, err := e.svc.List(e.ctx, model.IdentityQuery{Limit: 3, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			seen = append(seen, it.ID)
		}
		if next == "" {
			if len(items) == 3 {
				t.Fatal("full last page must not claim more")
			}
			break
		}
		if len(items) != 3 || next != items[2].ID {
			t.Fatalf("page %d = %d items next %q", pages, len(items), next)
		}
		cursor = next
		if pages > 5 {
			t.Fatal("pagination did not terminate")
		}
	}
	if len(seen) != 7 {
		t.Fatalf("walked %d ids: %v", len(seen), seen)
	}
	uniq := map[string]bool{}
	for i, id := range seen {
		if uniq[id] {
			t.Fatalf("duplicate id %s at %d", id, i)
		}
		uniq[id] = true
	}
	for i := 1; i < len(seen); i++ {
		var a, b int64
		e.st.DB.QueryRow("SELECT created_at FROM identity WHERE id = ?", seen[i-1]).Scan(&a)
		e.st.DB.QueryRow("SELECT created_at FROM identity WHERE id = ?", seen[i]).Scan(&b)
		if a < b || (a == b && seen[i-1] > seen[i]) {
			t.Fatalf("order broken at %d: %v", i, seen)
		}
	}

	// Favorite filter in SQL, paged.
	items, next, err := e.svc.List(e.ctx, model.IdentityQuery{Favorite: ptr(true), Limit: 2})
	if err != nil || len(items) != 2 || next == "" || !items[0].Favorite || !items[1].Favorite {
		t.Fatalf("favorites page 1 = %+v %q %v", items, next, err)
	}
	items, next, err = e.svc.List(e.ctx, model.IdentityQuery{Favorite: ptr(true), Limit: 2, Cursor: next})
	if err != nil || len(items) != 2 || next != "" || !items[0].Favorite || !items[1].Favorite {
		t.Fatalf("favorites page 2 = %+v %q %v", items, next, err)
	}

	// Host path reads the index: hide one identity from the index only and
	// it disappears from the host list, while the plain list still has it.
	// ids[5] and ids[6] share a created_at, so the first row is whichever
	// of the two has the smaller id (newest first, then id ascending, the
	// same order as the SQL keyset page).
	first := ids[6]
	if ids[5] < ids[6] {
		first = ids[5]
	}
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Host: "www.shop.example"})
	if len(items) != 7 || items[0].ID != first {
		t.Fatalf("host all = %d first %s want %s", len(items), items[0].ID, first)
	}
	e.v.SiteSet(ids[3], nil)
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Host: "www.shop.example"})
	if len(items) != 6 {
		t.Fatalf("host after index removal = %d, the site index is not being read", len(items))
	}
	for _, it := range items {
		if it.ID == ids[3] {
			t.Fatal("removed id still matched by host")
		}
	}
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{})
	if len(items) != 7 {
		t.Fatalf("plain list = %d", len(items))
	}
	e.v.SiteSet(ids[3], []string{"shop.example"})
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Host: "shop.example", Favorite: ptr(true), Limit: 2})
	if len(items) != 2 || !items[0].Favorite || !items[1].Favorite {
		t.Fatalf("host + favorite = %+v", items)
	}

	// Host while locked is 423, not an empty page.
	e.v.Lock()
	if _, _, err := e.svc.List(e.ctx, model.IdentityQuery{Host: "shop.example"}); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("host while locked = %v", err)
	}
	if err := e.v.Unlock(e.ctx, []byte("correct horse battery")); err != nil {
		t.Fatal(err)
	}

	// Trash by host scans, since deleted identities leave the index.
	if err := e.svc.Delete(e.ctx, ids[0], false); err != nil {
		t.Fatal(err)
	}
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Host: "shop.example"})
	if len(items) != 6 {
		t.Fatalf("host after delete = %d", len(items))
	}
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Host: "shop.example", Deleted: true})
	if len(items) != 1 || items[0].ID != ids[0] {
		t.Fatalf("trash by host = %+v", items)
	}
	// Restore puts it back in the index.
	if _, err := e.svc.Restore(e.ctx, ids[0]); err != nil {
		t.Fatal(err)
	}
	items, _, _ = e.svc.List(e.ctx, model.IdentityQuery{Host: "shop.example"})
	if len(items) != 7 {
		t.Fatalf("host after restore = %d", len(items))
	}
}

func TestUpdateHistoryAndDefault(t *testing.T) {
	e := newEnv(t)
	a, _ := e.svc.Create(e.ctx, model.IdentityCreate{Host: "a.example", Want: []string{WantPassword}})
	b, _ := e.svc.Create(e.ctx, model.IdentityCreate{Host: "b.example"})
	first := a.Password
	for i := 1; i <= 7; i++ {
		e.now++
		d, err := e.svc.Update(e.ctx, a.ID, model.IdentityPatch{Password: ptr("pw" + strings.Repeat("x", i))})
		if err != nil {
			t.Fatal(err)
		}
		if d.UpdatedAt != e.now {
			t.Fatal("updated_at not stamped")
		}
	}
	hist, err := e.svc.History(e.ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != HistoryMax || hist[0].Password != "pwxxxxxx" || hist[4].Password != "pwxx" {
		t.Fatalf("history = %+v", hist)
	}
	for _, h := range hist {
		if h.Password == first {
			t.Fatal("oldest entry should have fallen off")
		}
	}
	if hist[0].ReplacedAt <= hist[4].ReplacedAt {
		t.Fatal("not newest first")
	}
	// Same password again: no history entry.
	e.svc.Update(e.ctx, a.ID, model.IdentityPatch{Password: ptr("pwxxxxxxx")})
	hist, _ = e.svc.History(e.ctx, a.ID)
	if hist[0].Password != "pwxxxxxx" {
		t.Fatal("unchanged password pushed to history")
	}

	// Default moves between identities.
	if _, err := e.svc.Update(e.ctx, a.ID, model.IdentityPatch{IsDefault: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	d, err := e.svc.Update(e.ctx, b.ID, model.IdentityPatch{IsDefault: ptr(true)})
	if err != nil || !d.IsDefault {
		t.Fatalf("set default b = %v", err)
	}
	ga, _ := e.svc.Get(e.ctx, a.ID)
	if ga.IsDefault {
		t.Fatal("a still default")
	}
	// Sites patch updates the index; notes, username, label round trip.
	d, err = e.svc.Update(e.ctx, a.ID, model.IdentityPatch{Sites: ptr([]string{"https://new.example.org/x", "new.example.org"}),
		Notes: ptr("some notes"), Username: ptr("alice"), Label: ptr("  Alice  ")})
	if err != nil {
		t.Fatal(err)
	}
	if d.Label != "Alice" || d.Notes != "some notes" || d.Username != "alice" || len(d.Sites) != 1 || d.Sites[0] != "new.example.org" {
		t.Fatalf("patched = %+v", d)
	}
	if e.v.SiteLookup("a.example") != nil || len(e.v.SiteLookup("example.org")) != 1 {
		t.Fatal("index not updated")
	}
	if _, err := e.svc.Update(e.ctx, a.ID, model.IdentityPatch{Label: ptr("  ")}); !errors.Is(err, model.ErrInvalid) {
		t.Fatalf("empty label = %v", err)
	}
	if _, err := e.svc.Update(e.ctx, "nope", model.IdentityPatch{}); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
}

func TestDeleteRestorePurge(t *testing.T) {
	e := newEnv(t)
	d, _ := e.svc.Create(e.ctx, model.IdentityCreate{Host: "shop.example", Want: []string{WantPassword}})
	e.svc.Update(e.ctx, d.ID, model.IdentityPatch{IsDefault: ptr(true)})
	e.svc.AddField(e.ctx, d.ID, model.FieldInput{Kind: "text", Label: "Member no", Value: "123"})
	if err := e.svc.Delete(e.ctx, d.ID, false); err != nil {
		t.Fatal(err)
	}
	g, err := e.svc.Get(e.ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if g.DeletedAt != e.now || g.IsDefault {
		t.Fatalf("after delete %+v", g)
	}
	var purgeAfter int64
	e.st.DB.QueryRow("SELECT purge_after FROM identity WHERE id = ?", d.ID).Scan(&purgeAfter)
	if purgeAfter != e.now+30*86400 {
		t.Fatalf("purge_after = %d", purgeAfter)
	}
	if e.v.SiteLookup("shop.example") != nil {
		t.Fatal("deleted identity still indexed")
	}
	if err := e.svc.Delete(e.ctx, d.ID, false); err != nil {
		t.Fatalf("second soft delete = %v", err)
	}
	if _, err := e.svc.Update(e.ctx, d.ID, model.IdentityPatch{IsDefault: ptr(true)}); err == nil {
		t.Fatal("deleted identity became default")
	}
	// Not yet due for purge.
	if n, _ := e.svc.Purge(e.ctx); n != 0 {
		t.Fatal("purged early")
	}
	r, err := e.svc.Restore(e.ctx, d.ID)
	if err != nil || r.DeletedAt != 0 || r.Password != d.Password || len(r.Fields) != 1 {
		t.Fatalf("restore = %+v %v", r, err)
	}
	if len(e.v.SiteLookup("shop.example")) != 1 {
		t.Fatal("restored identity not indexed")
	}
	if _, err := e.svc.Restore(e.ctx, d.ID); err != nil {
		t.Fatal("restore of live identity must be a no-op")
	}
	// Purge through the job path.
	e.svc.Delete(e.ctx, d.ID, false)
	e.now += 31 * 86400
	if n, err := e.svc.Purge(e.ctx); err != nil || n != 1 {
		t.Fatalf("purge = %d %v", n, err)
	}
	if _, err := e.svc.Get(e.ctx, d.ID); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("after purge = %v", err)
	}
	var fields int
	e.st.DB.QueryRow("SELECT count(*) FROM custom_field").Scan(&fields)
	if fields != 0 {
		t.Fatal("fields not cascaded")
	}
	// Immediate purge of a live identity.
	d2, _ := e.svc.Create(e.ctx, model.IdentityCreate{Host: "x.example"})
	if err := e.svc.Delete(e.ctx, d2.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Get(e.ctx, d2.ID); !errors.Is(err, model.ErrNotFound) {
		t.Fatal("immediate purge left the row")
	}
	if err := e.svc.Delete(e.ctx, "missing", false); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("delete missing = %v", err)
	}
}

func TestGenerateAndFill(t *testing.T) {
	e := newEnv(t)
	d, _ := e.svc.Create(e.ctx, model.IdentityCreate{Host: "a.example", Want: []string{WantUsername, WantPassword}})
	if _, err := e.svc.Generate(e.ctx, d.ID, model.GenerateRequest{Field: "email"}); !errors.Is(err, ErrAliasField) {
		t.Fatalf("email = %v", err)
	}
	u, err := e.svc.Generate(e.ctx, d.ID, model.GenerateRequest{Field: "username"})
	if err != nil || u == d.Username || u == "" {
		t.Fatalf("username = %q %v", u, err)
	}
	p, err := e.svc.Generate(e.ctx, d.ID, model.GenerateRequest{Field: "password", Options: json.RawMessage(`{"length":40,"lower":true}`)})
	if err != nil || len(p) != 40 || gen.CountClass(p, gen.Lower) != 40 {
		t.Fatalf("password = %q %v", p, err)
	}
	g, _ := e.svc.Get(e.ctx, d.ID)
	if g.Username != u || g.Password != p || len(g.PasswordHistory) != 1 || g.PasswordHistory[0].Password != d.Password {
		t.Fatalf("stored = %+v", g)
	}
	if _, err := e.svc.Generate(e.ctx, d.ID, model.GenerateRequest{Field: "password", Options: json.RawMessage(`{"length":2}`)}); !errors.Is(err, model.ErrInvalid) {
		t.Fatalf("bad options = %v", err)
	}
	if _, err := e.svc.Generate(e.ctx, d.ID, model.GenerateRequest{Field: "password", Options: json.RawMessage(`[1]`)}); !errors.Is(err, model.ErrInvalid) {
		t.Fatalf("not an object = %v", err)
	}
	if _, err := e.svc.Generate(e.ctx, d.ID, model.GenerateRequest{Field: "phone"}); !errors.Is(err, model.ErrInvalid) {
		t.Fatalf("bad field = %v", err)
	}
	if _, err := e.svc.GeneratePassword(model.PasswordOptions{Length: 3}); !errors.Is(err, model.ErrInvalid) {
		t.Fatal("GeneratePassword validation")
	}
	if v, err := e.svc.GeneratePassword(model.PasswordOptions{}); err != nil || len(v) != gen.DefaultLength {
		t.Fatalf("GeneratePassword = %q %v", v, err)
	}
	if v, err := e.svc.GenerateUsername(); err != nil || v == "" {
		t.Fatal("GenerateUsername")
	}
	f, err := e.svc.Fill(e.ctx, d.ID)
	if err != nil || f.Username != u || f.Password != p || f.Email != "" || f.TOTP != nil {
		t.Fatalf("fill = %+v %v", f, err)
	}
}

func TestTOTP(t *testing.T) {
	e := newEnv(t)
	d, _ := e.svc.Create(e.ctx, model.IdentityCreate{Host: "a.example"})
	if _, err := e.svc.TOTPCode(e.ctx, d.ID); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("no totp = %v", err)
	}
	c, err := e.svc.SetTOTP(e.ctx, d.ID, model.TOTPSet{Secret: "jbsw y3dp ehpk 3pxp", Issuer: "Example", Digits: 8, Period: 60, Algorithm: "sha256"})
	if err != nil || len(c.Code) != 8 || c.Period != 60 || c.Digits != 8 || c.SecondsLeft < 1 || c.SecondsLeft > 60 {
		t.Fatalf("set = %+v %v", c, err)
	}
	g, _ := e.svc.Get(e.ctx, d.ID)
	if g.TOTP == nil || g.TOTP.Issuer != "Example" || g.TOTP.Digits != 8 || g.TOTP.Period != 60 || g.TOTP.Algorithm != "SHA256" ||
		!strings.HasPrefix(g.TOTP.URI, "otpauth://totp/Example:?") {
		t.Fatalf("info = %+v", g.TOTP)
	}
	c2, err := e.svc.TOTPCode(e.ctx, d.ID)
	if err != nil || len(c2.Code) != 8 {
		t.Fatalf("code = %+v %v", c2, err)
	}
	f, _ := e.svc.Fill(e.ctx, d.ID)
	if f.TOTP == nil || len(f.TOTP.Code) != 8 {
		t.Fatalf("fill totp = %+v", f.TOTP)
	}
	items, _, _ := e.svc.List(e.ctx, model.IdentityQuery{})
	if !items[0].HasTOTP {
		t.Fatal("has_totp")
	}
	// From a URI.
	c, err = e.svc.SetTOTP(e.ctx, d.ID, model.TOTPSet{OTPAuthURI: "otpauth://totp/Site:bob?secret=JBSWY3DPEHPK3PXP"})
	if err != nil || len(c.Code) != 6 || c.Period != 30 {
		t.Fatalf("uri set = %+v %v", c, err)
	}
	var me *model.Error
	_, err = e.svc.SetTOTP(e.ctx, d.ID, model.TOTPSet{Secret: "1890!"})
	if !errors.As(err, &me) || me.Fields["secret"] == "" {
		t.Fatalf("bad secret = %v", err)
	}
	_, err = e.svc.SetTOTP(e.ctx, d.ID, model.TOTPSet{OTPAuthURI: "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP"})
	if !errors.As(err, &me) || me.Fields["otpauth_uri"] == "" {
		t.Fatalf("hotp = %v", err)
	}
	_, err = e.svc.SetTOTP(e.ctx, d.ID, model.TOTPSet{})
	if !errors.Is(err, model.ErrInvalid) {
		t.Fatalf("empty = %v", err)
	}
	if err := e.svc.ClearTOTP(e.ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	g, _ = e.svc.Get(e.ctx, d.ID)
	if g.TOTP != nil {
		t.Fatal("totp not cleared")
	}
	if err := e.svc.ClearTOTP(e.ctx, d.ID); err != nil {
		t.Fatal("clear twice")
	}
}

func TestFields(t *testing.T) {
	e := newEnv(t)
	d, _ := e.svc.Create(e.ctx, model.IdentityCreate{Host: "a.example"})
	f1, err := e.svc.AddField(e.ctx, d.ID, model.FieldInput{Kind: "text", Label: " Member ", Value: "123", Sensitive: true})
	if err != nil || f1.Label != "Member" || f1.Position != 0 || !f1.Sensitive {
		t.Fatalf("f1 = %+v %v", f1, err)
	}
	f2, err := e.svc.AddField(e.ctx, d.ID, model.FieldInput{Kind: "date", Label: "Birthday", Value: "1990-04-01"})
	if err != nil || f2.Position != 1 {
		t.Fatalf("f2 = %+v %v", f2, err)
	}
	var me *model.Error
	_, err = e.svc.AddField(e.ctx, d.ID, model.FieldInput{Kind: "date", Label: "Bad", Value: "01/04/1990"})
	if !errors.As(err, &me) || me.Fields["value"] == "" {
		t.Fatalf("bad date = %v", err)
	}
	_, err = e.svc.AddField(e.ctx, d.ID, model.FieldInput{Kind: "phone", Label: "", Value: "x"})
	if !errors.As(err, &me) || me.Fields["kind"] == "" || me.Fields["label"] == "" {
		t.Fatalf("bad kind and label = %v", err)
	}
	if _, err := e.svc.AddField(e.ctx, "missing", model.FieldInput{Kind: "text", Label: "x", Value: "y"}); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("missing identity = %v", err)
	}
	list, err := e.svc.Fields(e.ctx, d.ID)
	if err != nil || len(list) != 2 || list[0].ID != f1.ID || list[1].Value != "1990-04-01" {
		t.Fatalf("list = %+v %v", list, err)
	}
	g, _ := e.svc.Get(e.ctx, d.ID)
	if len(g.Fields) != 2 || g.Fields[0].Value != "123" {
		t.Fatalf("detail fields = %+v", g.Fields)
	}
	u, err := e.svc.UpdateField(e.ctx, f2.ID, model.FieldPatch{Value: ptr("1991-05-02"), Position: ptr(0), Sensitive: ptr(true), Label: ptr("DOB")})
	if err != nil || u.Value != "1991-05-02" || u.Position != 0 || !u.Sensitive || u.Label != "DOB" {
		t.Fatalf("update = %+v %v", u, err)
	}
	if _, err := e.svc.UpdateField(e.ctx, f2.ID, model.FieldPatch{Value: ptr("soon")}); !errors.Is(err, model.ErrInvalid) {
		t.Fatalf("bad date patch = %v", err)
	}
	if _, err := e.svc.UpdateField(e.ctx, f2.ID, model.FieldPatch{Position: ptr(-1)}); !errors.Is(err, model.ErrInvalid) {
		t.Fatal("negative position")
	}
	if _, err := e.svc.UpdateField(e.ctx, "nope", model.FieldPatch{}); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("missing field = %v", err)
	}
	if err := e.svc.DeleteField(e.ctx, f1.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteField(e.ctx, f1.ID); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("delete twice = %v", err)
	}
	list, _ = e.svc.Fields(e.ctx, d.ID)
	if len(list) != 1 || list[0].ID != f2.ID {
		t.Fatalf("after delete = %+v", list)
	}
}

func TestLockedReturnsErrLocked(t *testing.T) {
	e := newEnv(t)
	d, _ := e.svc.Create(e.ctx, model.IdentityCreate{Host: "a.example", Want: []string{WantPassword}})
	e.v.Lock()
	if _, err := e.svc.Get(e.ctx, d.ID); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("Get = %v", err)
	}
	if _, _, err := e.svc.List(e.ctx, model.IdentityQuery{}); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("List = %v", err)
	}
	if _, err := e.svc.Update(e.ctx, d.ID, model.IdentityPatch{Notes: ptr("x")}); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("Update = %v", err)
	}
	if _, err := e.svc.Fill(e.ctx, d.ID); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("Fill = %v", err)
	}
	// Create while locked writes M class label and sites (catch-all path);
	// they read back after unlock.
	m, err := e.svc.Create(e.ctx, model.IdentityCreate{Label: "auto: shop", Sites: []string{"shop.example"}})
	if err != nil || m.Label != "auto: shop" || len(m.Sites) != 1 {
		t.Fatalf("Create while locked = %+v %v", m, err)
	}
	var lab []byte
	e.st.DB.QueryRow("SELECT label_enc FROM identity WHERE id = ?", m.ID).Scan(&lab)
	if lab[0] != byte(crypto.ClassM) {
		t.Fatalf("locked create class = %d", lab[0])
	}
	if err := e.v.Unlock(e.ctx, []byte("correct horse battery")); err != nil {
		t.Fatal(err)
	}
	e.v.WaitSweep()
	items, _, err := e.svc.List(e.ctx, model.IdentityQuery{Q: "auto"})
	if err != nil || len(items) != 1 || items[0].Label != "auto: shop" {
		t.Fatalf("after unlock = %+v %v", items, err)
	}
	if got := e.v.SiteLookup("shop.example"); len(got) != 1 || got[0] != m.ID {
		t.Fatalf("locked-created identity not indexed at unlock: %v", got)
	}
	e.st.DB.QueryRow("SELECT label_enc FROM identity WHERE id = ?", m.ID).Scan(&lab)
	if lab[0] != byte(crypto.ClassV) {
		t.Fatal("sweep did not upgrade the locked-created row")
	}
	// Secrets work while locked.
	e.v.Lock()
	if err := e.set.SetSecret(e.ctx, model.SecretRelayPassword, "hunter22"); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := e.set.Secret(e.ctx, model.SecretRelayPassword); err != nil || !ok || v != "hunter22" {
		t.Fatalf("secret while locked = %q %v %v", v, ok, err)
	}
}

func TestSettings(t *testing.T) {
	e := newEnv(t)
	all, err := e.set.All(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != len(Defaults) || all[model.SettingIdleLockSeconds] != "43200" || all[model.SettingDefaultAliasFormat] != "words" {
		t.Fatalf("defaults = %v", all)
	}
	if v, err := e.set.Get(e.ctx, model.SettingRelayPort); err != nil || v != "587" {
		t.Fatalf("Get default = %q %v", v, err)
	}
	if _, err := e.set.Get(e.ctx, "bogus"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("unknown Get = %v", err)
	}
	all, err = e.set.Set(e.ctx, map[string]string{
		model.SettingIdleLockSeconds: "900", model.SettingDefaultForward: "false", model.SettingRelayHost: "smtp.example.com",
		model.SettingEgressMode: "relay", model.SettingPasswordLength: " 24 ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if all[model.SettingIdleLockSeconds] != "900" || all[model.SettingDefaultForward] != "0" || all[model.SettingPasswordLength] != "24" {
		t.Fatalf("after set = %v", all)
	}
	if e.v.IdleLock() != 900*time.Second {
		t.Fatalf("vault idle lock = %v", e.v.IdleLock())
	}
	// Reset to default with "".
	all, _ = e.set.Set(e.ctx, map[string]string{model.SettingIdleLockSeconds: ""})
	if all[model.SettingIdleLockSeconds] != "43200" || e.v.IdleLock() != 43200*time.Second {
		t.Fatal("reset to default")
	}
	var me *model.Error
	_, err = e.set.Set(e.ctx, map[string]string{
		model.SettingIdleLockSeconds: "30", model.SettingEgressMode: "direct", model.SettingDefaultPolicy: "open",
		model.SettingRelayPort: "70000", "nope": "1", model.SettingDefaultDomainID: "x",
	})
	if !errors.As(err, &me) || len(me.Fields) != 6 {
		t.Fatalf("validation = %v", err)
	}
	// Nothing from a failed batch is written.
	if v, _ := e.set.Get(e.ctx, model.SettingEgressMode); v != "relay" {
		t.Fatalf("partial write: %q", v)
	}

	// Secrets.
	list, _ := e.set.Secrets(e.ctx)
	if len(list) != len(SecretKeys) {
		t.Fatalf("secrets = %+v", list)
	}
	for _, s := range list {
		if s.Set {
			t.Fatal("nothing set yet")
		}
	}
	if err := e.set.SetSecret(e.ctx, model.SecretCFAPIToken, "cf-token"); err != nil {
		t.Fatal(err)
	}
	if err := e.set.SetSecret(e.ctx, "bogus", "x"); !errors.Is(err, model.ErrInvalid) {
		t.Fatal("unknown secret accepted")
	}
	if err := e.set.SetSecret(e.ctx, model.SecretCFAPIToken, " "); !errors.Is(err, model.ErrInvalid) {
		t.Fatal("empty secret accepted")
	}
	list, _ = e.set.Secrets(e.ctx)
	for _, s := range list {
		if s.Key == model.SecretCFAPIToken && (!s.Set || s.UpdatedAt == 0) {
			t.Fatalf("cf token not reported set: %+v", s)
		}
	}
	var blob []byte
	e.st.DB.QueryRow("SELECT value_senc FROM secret WHERE key = ?", model.SecretCFAPIToken).Scan(&blob)
	if blob[0] != byte(crypto.ClassS) || strings.Contains(string(blob), "cf-token") {
		t.Fatal("secret not S class")
	}
	if v, ok, _ := e.set.Secret(e.ctx, model.SecretCFAPIToken); !ok || v != "cf-token" {
		t.Fatalf("Secret = %q %v", v, ok)
	}
	if err := e.set.DeleteSecret(e.ctx, model.SecretCFAPIToken); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := e.set.Secret(e.ctx, model.SecretCFAPIToken); ok {
		t.Fatal("secret not deleted")
	}
	if err := e.set.DeleteSecret(e.ctx, "bogus"); !errors.Is(err, model.ErrInvalid) {
		t.Fatal("unknown delete accepted")
	}
}

func TestWantsEmail(t *testing.T) {
	if !WantsEmail([]string{"username", "email"}) || WantsEmail([]string{"password"}) || WantsEmail(nil) {
		t.Fatal("WantsEmail")
	}
}
