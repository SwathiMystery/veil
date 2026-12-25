package httpapi

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

func createIdentity(t *testing.T, e *env, body map[string]any) map[string]any {
	t.Helper()
	rr := e.do("POST", "/v1/identities", body, asSession, nil)
	if rr.Code != 201 {
		t.Fatalf("create: %d %s", rr.Code, rr.Body.String())
	}
	return decodeBody(t, rr)
}

// TestIdentityCreateWithEmail checks the alias orchestration of POST
// /v1/identities: the alias service is called with the identity id and the
// request's domain, format and destination; a failure removes the identity
// and the "no domain" validation becomes 409 no_domain.
func TestIdentityCreateWithEmail(t *testing.T) {
	e := newEnv(t)
	b := createIdentity(t, e, map[string]any{
		"label": "Shop", "host": "shop.example", "want": []string{"email", "username", "password"},
		"domain_id": "dom1", "alias_format": "site", "destination_id": "dest1",
	})
	if len(e.alias.created) != 1 {
		t.Fatalf("alias create calls %d", len(e.alias.created))
	}
	req := e.alias.created[0]
	if req.IdentityID != b["id"] || req.DomainID != "dom1" || req.Format != "site" || req.DestinationID != "dest1" {
		t.Fatalf("alias create request %+v", req)
	}

	e.alias.createErr = model.Invalid(map[string]string{"domain_id": "no default domain is configured"})
	rr := e.do("POST", "/v1/identities", map[string]any{"host": "two.example", "want": []string{"email"}}, asSession, nil)
	if rr.Code != 409 || errCode(t, rr) != "no_domain" {
		t.Fatalf("no domain: %d %s", rr.Code, rr.Body.String())
	}
	e.alias.createErr = model.Conflict("destination_unverified", "Verify the destination before using it.")
	rr = e.do("POST", "/v1/identities", map[string]any{"host": "three.example", "want": []string{"email"}}, asSession, nil)
	if rr.Code != 409 || errCode(t, rr) != "destination_unverified" {
		t.Fatalf("unverified: %d %s", rr.Code, rr.Body.String())
	}
	e.alias.createErr = nil
	// The failed creations left nothing behind.
	rr = e.do("GET", "/v1/identities", nil, asSession, nil)
	if n := len(decodeBody(t, rr)["items"].([]any)); n != 1 {
		t.Fatalf("identities after failed creates: %d", n)
	}
	rr = e.do("GET", "/v1/identities?deleted=1", nil, asSession, nil)
	if n := len(decodeBody(t, rr)["items"].([]any)); n != 0 {
		t.Fatalf("trash after failed creates: %d", n)
	}

	// Validation of want.
	rr = e.do("POST", "/v1/identities", map[string]any{"want": []string{"phone"}}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("bad want: %d %s", rr.Code, rr.Body.String())
	}
}

// TestIdentityCreateTypedCredentials covers the extension's autosave shape:
// want [] with username and password supplied.
func TestIdentityCreateTypedCredentials(t *testing.T) {
	e := newEnv(t)
	b := createIdentity(t, e, map[string]any{"host": "https://news.example/signup", "want": []string{}, "username": "bob", "password": "typed secret"})
	if b["label"] != "news.example" || b["username"] != "bob" || b["password"] != "typed secret" {
		t.Fatalf("typed credentials %v", b)
	}
	if len(e.alias.created) != 0 {
		t.Fatal("alias created without want email")
	}
	rr := e.do("GET", "/v1/identities?host=news.example", nil, asSession, nil)
	items := decodeBody(t, rr)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["match"].(map[string]any)["allowed"] != true {
		t.Fatalf("host match %v", items)
	}
	rr = e.do("GET", "/v1/identities?host=news.example&top_host=other.example", nil, asSession, nil)
	items = decodeBody(t, rr)["items"].([]any)
	if m := items[0].(map[string]any)["match"].(map[string]any); m["allowed"] != false || m["reason"] != "cross_origin_frame" {
		t.Fatalf("cross origin match %v", m)
	}
}

// TestIdentityGenerateEmail regenerates the alias: the old one is deleted
// and burned at once, the new one inherits domain, destination and format.
func TestIdentityGenerateEmail(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	b := createIdentity(t, e, map[string]any{"label": "Acme", "want": []string{"password"}})
	id := b["id"].(string)
	old, err := e.alias.Create(ctx, model.AliasCreate{IdentityID: id, DomainID: "dom1", Format: "chars", DestinationID: "dest9"})
	if err != nil {
		t.Fatal(err)
	}
	rr := e.do("POST", "/v1/identities/"+id+"/generate", map[string]any{"field": "email"}, asExt, nil)
	if rr.Code != 200 {
		t.Fatalf("generate email: %d %s", rr.Code, rr.Body.String())
	}
	value := decodeBody(t, rr)["value"].(string)
	if value == old.Address || value == "" {
		t.Fatalf("new address %q", value)
	}
	if len(e.alias.deleted) != 1 || e.alias.deleted[0] != old.ID {
		t.Fatalf("old alias not deleted: %v", e.alias.deleted)
	}
	last := e.alias.created[len(e.alias.created)-1]
	if last.IdentityID != id || last.Format != "chars" || last.DestinationID != "dest9" || last.Forward == nil || !*last.Forward {
		t.Fatalf("recreate request %+v", last)
	}
	if burned, _ := store.IsBurned(ctx, e.st.DB, old.Address); !burned {
		t.Fatal("old address not burned")
	}
	// Options override the inherited choices.
	rr = e.do("POST", "/v1/identities/"+id+"/generate", map[string]any{"field": "email", "options": map[string]any{"format": "uuid", "domain_id": "dom2"}}, asSession, nil)
	if rr.Code != 200 {
		t.Fatalf("generate with options: %d %s", rr.Code, rr.Body.String())
	}
	last = e.alias.created[len(e.alias.created)-1]
	if last.Format != "uuid" || last.DomainID != "dom2" {
		t.Fatalf("options ignored %+v", last)
	}
	// Other fields stay with the identity service.
	rr = e.do("POST", "/v1/identities/"+id+"/generate", map[string]any{"field": "username"}, asSession, nil)
	if rr.Code != 200 || decodeBody(t, rr)["value"] == "" {
		t.Fatalf("generate username: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("POST", "/v1/identities/"+id+"/generate", map[string]any{"field": "phone"}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("generate phone: %d", rr.Code)
	}
	rr = e.do("POST", "/v1/identities/nosuchid/generate", map[string]any{"field": "password"}, asSession, nil)
	if rr.Code != 404 {
		t.Fatalf("generate unknown: %d", rr.Code)
	}
}

// TestIdentityDeleteRestorePurge covers the alias side of delete and
// restore and the session only purge.
func TestIdentityDeleteRestorePurge(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	id := createIdentity(t, e, map[string]any{"label": "Acme", "want": []string{"password"}})["id"].(string)
	al, _ := e.alias.Create(ctx, model.AliasCreate{IdentityID: id, DomainID: "dom1"})

	rr := e.do("DELETE", "/v1/identities/"+id, nil, asCLI, nil)
	if rr.Code != 204 {
		t.Fatalf("delete: %d %s", rr.Code, rr.Body.String())
	}
	if len(e.alias.deleted) != 1 || e.alias.deleted[0] != al.ID {
		t.Fatalf("alias not deleted: %v", e.alias.deleted)
	}
	rr = e.do("GET", "/v1/identities/"+id, nil, asSession, nil)
	if rr.Code != 200 || decodeBody(t, rr)["deleted_at"].(float64) == 0 {
		t.Fatalf("deleted detail: %d %s", rr.Code, rr.Body.String())
	}
	if n := len(decodeBody(t, e.do("GET", "/v1/identities?deleted=1", nil, asSession, nil))["items"].([]any)); n != 1 {
		t.Fatalf("trash %d", n)
	}
	// Deleting again is a no-op on both sides.
	if rr = e.do("DELETE", "/v1/identities/"+id, nil, asSession, nil); rr.Code != 204 {
		t.Fatalf("delete twice: %d %s", rr.Code, rr.Body.String())
	}

	rr = e.do("POST", "/v1/identities/"+id+"/restore", nil, asCLI, nil)
	if rr.Code != 200 || decodeBody(t, rr)["deleted_at"].(float64) != 0 {
		t.Fatalf("restore: %d %s", rr.Code, rr.Body.String())
	}
	if len(e.alias.restored) != 1 || e.alias.restored[0] != al.ID {
		t.Fatalf("alias not restored: %v", e.alias.restored)
	}

	// Purge is for sessions only.
	rr = e.do("DELETE", "/v1/identities/"+id+"?purge=1", nil, asCLI, nil)
	if rr.Code != 403 || errCode(t, rr) != "forbidden" {
		t.Fatalf("cli purge: %d %s", rr.Code, rr.Body.String())
	}
	// The alias row exists in the store too, so the purge can hand the
	// backend aware alias purge the real row.
	insertAliasRow(t, e, id, al)
	rr = e.do("DELETE", "/v1/identities/"+id+"?purge=1", nil, asSession, nil)
	if rr.Code != 204 {
		t.Fatalf("purge: %d %s", rr.Code, rr.Body.String())
	}
	if rr = e.do("GET", "/v1/identities/"+id, nil, asSession, nil); rr.Code != 404 {
		t.Fatalf("purged detail: %d", rr.Code)
	}
	if rr = e.do("DELETE", "/v1/identities/"+id, nil, asSession, nil); rr.Code != 404 {
		t.Fatalf("delete unknown: %d", rr.Code)
	}
	if len(e.alias.purged) != 1 || e.alias.purged[0].ID != al.ID || e.alias.purged[0].Address != al.Address {
		t.Fatalf("alias purge not run through the alias service: %+v", e.alias.purged)
	}

	// An identity whose alias was soft deleted earlier is purged the same
	// way: the deleted alias is found and purged before the identity goes.
	id2 := createIdentity(t, e, map[string]any{"label": "Beta", "want": []string{"password"}})["id"].(string)
	al2, _ := e.alias.Create(ctx, model.AliasCreate{IdentityID: id2, DomainID: "dom1"})
	insertAliasRow(t, e, id2, al2)
	if rr = e.do("DELETE", "/v1/identities/"+id2, nil, asSession, nil); rr.Code != 204 {
		t.Fatalf("soft delete: %d %s", rr.Code, rr.Body.String())
	}
	if rr = e.do("DELETE", "/v1/identities/"+id2+"?purge=1", nil, asSession, nil); rr.Code != 204 {
		t.Fatalf("purge deleted: %d %s", rr.Code, rr.Body.String())
	}
	if len(e.alias.purged) != 2 || e.alias.purged[1].ID != al2.ID {
		t.Fatalf("deleted alias not purged: %+v", e.alias.purged)
	}
	// An identity without any alias row purges cleanly.
	id3 := createIdentity(t, e, map[string]any{"label": "Gamma", "want": []string{"password"}})["id"].(string)
	if rr = e.do("DELETE", "/v1/identities/"+id3+"?purge=1", nil, asSession, nil); rr.Code != 204 {
		t.Fatalf("purge without alias: %d %s", rr.Code, rr.Body.String())
	}
}

// insertAliasRow stores the domain, destination and alias rows behind an
// aAlias view so store.GetAlias finds them; the fake service alone keeps
// no rows.
func insertAliasRow(t *testing.T, e *env, identityID string, al *model.AliasView) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().Unix()
	if _, err := store.GetDomain(ctx, e.st.DB, "dom1"); err != nil {
		dom := &model.Domain{ID: "dom1", Name: "fake.test", ReplyDomain: "fake.test", Backend: model.BackendNativeSMTP, CatchAll: model.CatchAllReject, CreatedAt: now}
		if err := store.InsertDomain(ctx, e.st.DB, dom); err != nil {
			t.Fatal(err)
		}
		dest := &model.Destination{ID: "d1", Kind: model.DestinationEmail, Address: "me@example.com", VerifiedAt: now, CreatedAt: now}
		if err := store.InsertDestination(ctx, e.st.DB, dest); err != nil {
			t.Fatal(err)
		}
	}
	local, _, _ := strings.Cut(al.Address, "@")
	row := &model.Alias{ID: al.ID, IdentityID: identityID, DomainID: "dom1", LocalPart: local, Address: al.Address,
		Format: al.Format, Status: al.Status, Policy: al.Policy, Forward: true, KeepCopy: true, AllowExtensions: true,
		DestinationID: "d1", CreatedAt: now, UpdatedAt: now}
	if err := store.InsertAlias(ctx, e.st.DB, row); err != nil {
		t.Fatal(err)
	}
}

// TestIdentityFillAndTOTP checks the fill audit event and the TOTP routes'
// error paths.
func TestIdentityFillAndTOTP(t *testing.T) {
	e := newEnv(t)
	id := createIdentity(t, e, map[string]any{"label": "Acme", "want": []string{"username", "password"}})["id"].(string)

	rr := e.do("GET", "/v1/identities/"+id+"/totp", nil, asSession, nil)
	if rr.Code != 404 {
		t.Fatalf("totp before enrol: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("PUT", "/v1/identities/"+id+"/totp", map[string]any{}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("empty totp body: %d", rr.Code)
	}
	rr = e.do("PUT", "/v1/identities/"+id+"/totp", map[string]any{"otpauth_uri": "otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&issuer=Acme"}, asSession, nil)
	if rr.Code != 200 {
		t.Fatalf("enrol: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("GET", "/v1/identities/"+id+"/fill", nil, asExt, nil)
	if rr.Code != 200 {
		t.Fatalf("fill: %d %s", rr.Code, rr.Body.String())
	}
	fill := decodeBody(t, rr)
	if fill["username"] == "" || fill["password"] == "" || fill["totp"] == nil {
		t.Fatalf("fill body %v", fill)
	}
	found := false
	for _, it := range decodeBody2(t, e.do("GET", "/v1/audit", nil, asSession, nil)) {
		if it["event"] == eventFill && it["actor"] != "system" {
			found = true
		}
	}
	if !found {
		t.Fatal("fill was not audited")
	}
	if rr = e.do("DELETE", "/v1/identities/"+id+"/totp", nil, asSession, nil); rr.Code != 204 {
		t.Fatalf("clear totp: %d", rr.Code)
	}
	if rr = e.do("GET", "/v1/identities/"+id+"/totp", nil, asSession, nil); rr.Code != 404 {
		t.Fatalf("totp after clear: %d", rr.Code)
	}
}
