package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/backend/native"
	"github.com/SwathiMystery/veil/internal/dns"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

const (
	testToken = "tok-123"
	zoneA     = "zone-a"
	acctA     = "acct-a"
)

type env struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	fake  *fakeCF
	now   time.Time
	egr   native.Egress
	stub  *dns.Stub
	rules *Service
	wrk   *Service
	v     *vault.Vault
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), store.DBFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	fake := newFakeCF(testToken)
	t.Cleanup(fake.srv.Close)
	fake.addZone(zoneA, "example.com", acctA, true)
	fake.addZone("zone-b", "other.example", acctA, false)

	v, err := vault.New(vault.Options{Store: st, ServiceKey: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, ctx: ctx, st: st, fake: fake, now: time.Unix(1_800_000_000, 0), stub: dns.NewStub(), v: v}
	e.egr = native.Egress{Mode: dns.EgressNone}
	opts := Options{
		Store:     st,
		Vault:     v,
		Token:     StaticToken(testToken),
		AccountID: func(context.Context) (string, error) { return "", nil }, // force the zones fallback
		HTTP:      fake.srv.Client(),
		BaseURL:   fake.srv.URL,
		Prober:    dns.NewProber(e.stub, time.Second, -1),
		PublicURL: "",
		Egress:    func(context.Context) (native.Egress, error) { return e.egr, nil },
		Now:       func() time.Time { return e.now },
	}
	reg := backend.NewRegistry()
	e.rules, e.wrk, err = Register(reg, opts)
	if err != nil {
		t.Fatal(err)
	}
	if names := reg.Names(); strings.Join(names, ",") != "cloudflare_rules,cloudflare_worker" {
		t.Fatalf("registry %v", names)
	}
	return e
}

func (e *env) domain(id, name, mode string) *model.Domain {
	e.t.Helper()
	d := &model.Domain{ID: id, Name: name, Backend: mode, CFZoneID: zoneA}
	if err := store.InsertDomain(e.ctx, e.st.DB, d); err != nil {
		e.t.Fatal(err)
	}
	return d
}

func (e *env) destination(id, address string, cfVerified bool) *model.Destination {
	e.t.Helper()
	d := &model.Destination{ID: id, Kind: model.DestinationEmail, Address: address}
	if cfVerified {
		d.CFVerifiedAt = e.now.Unix()
		d.VerifiedAt = e.now.Unix()
		d.CFAddressID = "addr-pre-" + id
	}
	if err := store.InsertDestination(e.ctx, e.st.DB, d); err != nil {
		e.t.Fatal(err)
	}
	if cfVerified {
		e.fake.mu.Lock()
		e.fake.addresses[acctA] = append(e.fake.addresses[acctA], Address{ID: d.CFAddressID, Email: address, Verified: "2026-01-01T00:00:00Z"})
		e.fake.mu.Unlock()
	}
	return d
}

func (e *env) alias(id, domainID, destID, address, status string) *model.Alias {
	e.t.Helper()
	now := e.now.Unix()
	if _, err := e.st.DB.ExecContext(e.ctx, `INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at) VALUES (?, X'00', X'00', ?, ?)`, "i-"+id, now, now); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.DB.ExecContext(e.ctx, `INSERT INTO alias (id, identity_id, domain_id, local_part, address, format, status, destination_id, created_at, updated_at)
		VALUES (?,?,?,?,?,'words',?,?,?,?)`, id, "i-"+id, domainID, strings.Split(address, "@")[0], address, status, destID, now, now); err != nil {
		e.t.Fatal(err)
	}
	return &model.Alias{ID: id, IdentityID: "i-" + id, DomainID: domainID, LocalPart: strings.Split(address, "@")[0], Address: address, Status: status, DestinationID: destID}
}

func (e *env) ruleID(aliasID string) string {
	e.t.Helper()
	var id string
	if err := e.st.DB.QueryRowContext(e.ctx, `SELECT COALESCE(cf_rule_id, '') FROM alias WHERE id = ?`, aliasID).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *env) setCatchAll(r Rule) {
	e.fake.mu.Lock()
	e.fake.catchAll[zoneA] = r
	e.fake.mu.Unlock()
}

func TestClientZonesAndErrors(t *testing.T) {
	e := newEnv(t)
	c := e.rules.Client()
	zones, err := c.Zones(e.ctx)
	if err != nil || len(zones) != 2 || zones[0].Account.ID != acctA {
		t.Fatalf("zones %v %+v", err, zones)
	}
	mz, err := e.rules.Zones(e.ctx)
	if err != nil || len(mz) != 2 || !mz[0].EmailRoutingEnabled || mz[1].EmailRoutingEnabled || mz[0].ZoneID != zoneA {
		t.Fatalf("model zones %v %+v", err, mz)
	}

	// Bad token: APIError 401.
	bad := NewClient(e.fake.srv.URL, e.fake.srv.Client(), StaticToken("nope"))
	_, err = bad.Zones(e.ctx)
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 401 || !ae.HasCode(10000) || !strings.Contains(ae.Error(), "HTTP 401") {
		t.Fatalf("401: %v", err)
	}
	// Missing token: ErrTokenMissing (409 cf_token_missing).
	none := NewClient(e.fake.srv.URL, e.fake.srv.Client(), StaticToken(" "))
	_, err = none.Zones(e.ctx)
	var me *model.Error
	if !errors.Is(err, ErrTokenMissing) || !errors.As(err, &me) || me.Code != "cf_token_missing" || me.Status != 409 {
		t.Fatalf("token missing: %v", err)
	}
	// 404 maps to ErrNotFound.
	if _, err := c.GetRule(e.ctx, zoneA, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("404: %v", err)
	}
	// 429 with Retry-After seconds.
	e.fake.mu.Lock()
	e.fake.rateLimit, e.fake.retryAfter = 1, "17"
	e.fake.mu.Unlock()
	_, err = c.Zones(e.ctx)
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("429: %v", err)
	}
	if d, ok := RetryAfter(err); !ok || d != 17*time.Second {
		t.Fatalf("retry after %v %v", d, ok)
	}
	// 429 without header: default.
	e.fake.mu.Lock()
	e.fake.rateLimit, e.fake.retryAfter = 1, ""
	e.fake.mu.Unlock()
	_, err = c.Zones(e.ctx)
	if d, ok := RetryAfter(err); !ok || d != DefaultRetry {
		t.Fatalf("default retry %v %v", d, ok)
	}
	if _, ok := RetryAfter(errors.New("x")); ok {
		t.Fatal("non api error")
	}
	// Routing DNS object shape decodes.
	recs, err := c.RoutingDNS(e.ctx, zoneA)
	if err != nil || len(recs) != 4 || recs[0].Content != "route1.mx.cloudflare.net" {
		t.Fatalf("routing dns %v %+v", err, recs)
	}
	// Enable routing on zone-b.
	st, err := e.rules.EnsureRouting(e.ctx, "zone-b")
	if err != nil || !st.Enabled {
		t.Fatalf("enable %v %+v", err, st)
	}
	if e.fake.callCount("POST /zones/zone-b/email/routing/enable") != 1 {
		t.Fatal("enable not called once")
	}
	if _, err := e.rules.EnsureRouting(e.ctx, "zone-b"); err != nil {
		t.Fatal(err)
	}
	if e.fake.callCount("POST /zones/zone-b/email/routing/enable") != 1 {
		t.Fatal("enable called again although enabled")
	}
}

func TestPagination(t *testing.T) {
	e := newEnv(t)
	e.fake.mu.Lock()
	for i := 0; i < 123; i++ {
		e.fake.rules[zoneA] = append(e.fake.rules[zoneA], Rule{ID: fmt.Sprintf("r%d", i), Name: fmt.Sprintf("foreign %d", i),
			Matchers: []Matcher{{Type: "literal", Field: "to", Value: fmt.Sprintf("x%d@example.com", i)}}, Actions: []Action{{Type: "forward", Value: []string{"a@b.c"}}}})
	}
	e.fake.mu.Unlock()
	rules, err := e.rules.Client().ListRules(e.ctx, zoneA)
	if err != nil || len(rules) != 123 || rules[122].ID != "r122" {
		t.Fatalf("paged rules %v %d", err, len(rules))
	}
	if n := e.fake.callCount("GET /zones/zone-a/email/routing/rules"); n != 3 {
		t.Fatalf("expected 3 pages, got %d calls", n)
	}
}

func TestRulesModeLifecycle(t *testing.T) {
	e := newEnv(t)
	dom := e.domain("dom1", "example.com", backend.CloudflareRules)
	verified := e.destination("dst-ok", "me@gmail.com", true)
	unverified := e.destination("dst-no", "other@gmail.com", false)
	b := e.rules
	if c := b.Caps(); c.Inbox || c.MaxAliases != 200 {
		t.Fatalf("caps %+v", c)
	}

	// Unverified destination: 409 before any API call; the fake would 400.
	a0 := e.alias("al0", dom.ID, unverified.ID, "al0@example.com", model.AliasActive)
	if _, err := b.CreateAlias(e.ctx, a0, unverified); !errors.Is(err, ErrDestinationUnverified) {
		t.Fatalf("unverified: %v", err)
	}
	if e.fake.callCount("POST /zones/zone-a/email/routing/rules") != 0 {
		t.Fatal("rule call made for unverified destination")
	}
	// Bypassing the guard, Cloudflare's own 400 surfaces as APIError 400.
	_, err := b.Client().CreateRule(e.ctx, zoneA, ForwardRule("x", "x@example.com", "other@gmail.com"))
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 400 || !ae.HasCode(2004) {
		t.Fatalf("cloudflare 400: %v", err)
	}

	// Create.
	a1 := e.alias("al1", dom.ID, verified.ID, "al1@example.com", model.AliasActive)
	ref, err := b.CreateAlias(e.ctx, a1, verified)
	if err != nil || ref == "" {
		t.Fatalf("create %v %q", err, ref)
	}
	a1.CFRuleID = ref
	r, ok := e.fake.ruleByID(zoneA, ref)
	if !ok || r.Name != "veil:al1" || !r.Enabled || r.Matchers[0].Value != "al1@example.com" || r.Actions[0].Type != "forward" || r.Actions[0].Value[0] != "me@gmail.com" {
		t.Fatalf("rule body %+v", r)
	}

	// Disable: PUT drop.
	a1.Status = model.AliasDisabled
	if err := b.UpdateAlias(e.ctx, a1, verified); err != nil {
		t.Fatal(err)
	}
	r, _ = e.fake.ruleByID(zoneA, ref)
	if r.Name != "veil:al1" || r.Actions[0].Type != "drop" || len(r.Actions[0].Value) != 0 {
		t.Fatalf("disabled rule %+v", r)
	}
	// Re-enable: PUT forward; active with unverified destination refused.
	a1.Status = model.AliasActive
	if err := b.UpdateAlias(e.ctx, a1, unverified); !errors.Is(err, ErrDestinationUnverified) {
		t.Fatalf("update unverified: %v", err)
	}
	if err := b.UpdateAlias(e.ctx, a1, verified); err != nil {
		t.Fatal(err)
	}
	r, _ = e.fake.ruleByID(zoneA, ref)
	if r.Actions[0].Type != "forward" {
		t.Fatalf("re-enabled rule %+v", r)
	}

	// Update when the rule vanished at Cloudflare: re-created and stored.
	e.fake.mu.Lock()
	e.fake.rules[zoneA] = nil
	e.fake.mu.Unlock()
	if err := b.UpdateAlias(e.ctx, a1, verified); err != nil {
		t.Fatal(err)
	}
	if a1.CFRuleID == ref || a1.CFRuleID == "" || e.ruleID("al1") != a1.CFRuleID {
		t.Fatalf("recreate: struct %q store %q old %q", a1.CFRuleID, e.ruleID("al1"), ref)
	}
	// Update with no rule id at all creates one.
	a2 := e.alias("al2", dom.ID, verified.ID, "al2@example.com", model.AliasActive)
	if err := b.UpdateAlias(e.ctx, a2, verified); err != nil || a2.CFRuleID == "" || e.ruleID("al2") != a2.CFRuleID {
		t.Fatalf("update without rule %v %q", err, a2.CFRuleID)
	}

	// Soft delete with each catch-all state.
	cases := []struct {
		name      string
		catchAll  Rule
		wantGone  bool
		wantDrop  bool
		wantNamed string
	}{
		{"disabled", Rule{Enabled: false, Matchers: []Matcher{{Type: "all"}}, Actions: []Action{{Type: "forward", Value: []string{"x@y.z"}}}}, true, false, ""},
		{"drop", Rule{Enabled: true, Matchers: []Matcher{{Type: "all"}}, Actions: []Action{{Type: "drop"}}}, true, false, ""},
		{"forward", Rule{Enabled: true, Matchers: []Matcher{{Type: "all"}}, Actions: []Action{{Type: "forward", Value: []string{"x@y.z"}}}}, false, true, "veil:al3:deleted"},
		{"worker", CatchAllWorker(), false, true, "veil:al3:deleted"},
	}
	for _, c := range cases {
		t.Run("softdelete_"+c.name, func(t *testing.T) {
			e.setCatchAll(c.catchAll)
			// Fresh alias row and rule each round.
			_, _ = e.st.DB.ExecContext(e.ctx, `DELETE FROM alias WHERE id = 'al3'`)
			_, _ = e.st.DB.ExecContext(e.ctx, `DELETE FROM identity WHERE id = 'i-al3'`)
			a3 := e.alias("al3", dom.ID, verified.ID, "al3@example.com", model.AliasActive)
			ref, err := b.CreateAlias(e.ctx, a3, verified)
			if err != nil {
				t.Fatal(err)
			}
			a3.CFRuleID = ref
			_ = store.SetAliasBackendRef(e.ctx, e.st.DB, "al3", ref, e.now.Unix())
			a3.Status = model.AliasDeleted
			if err := b.DeleteAlias(e.ctx, a3, false); err != nil {
				t.Fatal(err)
			}
			r, exists := e.fake.ruleByID(zoneA, ref)
			if c.wantGone {
				if exists || a3.CFRuleID != "" || e.ruleID("al3") != "" {
					t.Fatalf("rule should be deleted: exists=%v struct=%q store=%q", exists, a3.CFRuleID, e.ruleID("al3"))
				}
			} else {
				if !exists || r.Name != c.wantNamed || r.Actions[0].Type != "drop" || a3.CFRuleID != ref {
					t.Fatalf("rule should be a named drop: %+v exists=%v", r, exists)
				}
				// Restore re-points it.
				a3.Status = model.AliasActive
				if err := b.UpdateAlias(e.ctx, a3, verified); err != nil {
					t.Fatal(err)
				}
				r, _ = e.fake.ruleByID(zoneA, ref)
				if r.Name != "veil:al3" || r.Actions[0].Type != "forward" {
					t.Fatalf("restore %+v", r)
				}
				a3.Status = model.AliasDeleted
				if err := b.DeleteAlias(e.ctx, a3, false); err != nil {
					t.Fatal(err)
				}
				// Purge deletes.
				if err := b.DeleteAlias(e.ctx, a3, true); err != nil {
					t.Fatal(err)
				}
				if _, exists := e.fake.ruleByID(zoneA, ref); exists || a3.CFRuleID != "" {
					t.Fatal("purge did not delete the rule")
				}
			}
			// Deleting again (no rule id) is a no-op; purge of a vanished rule is fine too.
			if err := b.DeleteAlias(e.ctx, a3, true); err != nil {
				t.Fatal(err)
			}
			a3.CFRuleID = "ghost"
			if err := b.DeleteAlias(e.ctx, a3, true); err != nil {
				t.Fatalf("purge ghost: %v", err)
			}
		})
	}

	// Restore when the rule is gone entirely: UpdateAlias re-creates.
	a4 := e.alias("al4", dom.ID, verified.ID, "al4@example.com", model.AliasActive)
	if err := b.UpdateAlias(e.ctx, a4, verified); err != nil || a4.CFRuleID == "" {
		t.Fatalf("restore create %v", err)
	}

	// 429 on create is reported for requeue.
	e.fake.mu.Lock()
	e.fake.rateLimit, e.fake.retryAfter = 1, "30"
	e.fake.mu.Unlock()
	a5 := e.alias("al5", dom.ID, verified.ID, "al5@example.com", model.AliasActive)
	_, err = b.CreateAlias(e.ctx, a5, verified)
	if d, ok := RetryAfter(err); !ok || d != 30*time.Second || !errors.Is(err, ErrRateLimited) {
		t.Fatalf("429 create: %v", err)
	}

	// Zone missing on the domain.
	noZone := &model.Domain{ID: "dom-nz", Name: "nozone.example", Backend: backend.CloudflareRules}
	if err := store.InsertDomain(e.ctx, e.st.DB, noZone); err != nil {
		t.Fatal(err)
	}
	a6 := e.alias("al6", noZone.ID, verified.ID, "al6@nozone.example", model.AliasActive)
	if _, err := b.CreateAlias(e.ctx, a6, verified); !errors.Is(err, ErrZoneMissing) {
		t.Fatalf("zone missing: %v", err)
	}
	if _, err := b.CreateAlias(e.ctx, nil, verified); err == nil {
		t.Fatal("nil alias")
	}
}

func TestReconcileRulesMode(t *testing.T) {
	e := newEnv(t)
	dom := e.domain("dom1", "example.com", backend.CloudflareRules)
	verified := e.destination("dst-ok", "me@gmail.com", true)
	unverified := e.destination("dst-no", "other@gmail.com", false)
	b := e.rules

	managed := e.alias("al1", dom.ID, verified.ID, "al1@example.com", model.AliasActive)
	ref, err := b.CreateAlias(e.ctx, managed, verified)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.SetAliasBackendRef(e.ctx, e.st.DB, "al1", ref, e.now.Unix())
	// Managed rule whose id the row lost (bookkeeping repair, not counted).
	lost := e.alias("al2", dom.ID, verified.ID, "al2@example.com", model.AliasDisabled)
	ref2, err := b.CreateAlias(e.ctx, lost, verified)
	if err != nil {
		t.Fatal(err)
	}
	// Missing: active alias without a rule (re-created), disabled without a
	// rule (drop re-created), active with unverified destination (error set).
	e.alias("al3", dom.ID, verified.ID, "al3@example.com", model.AliasActive)
	e.alias("al4", dom.ID, verified.ID, "al4@example.com", model.AliasDisabled)
	e.alias("al5", dom.ID, unverified.ID, "al5@example.com", model.AliasActive)
	// Deleted alias without a rule: left alone.
	e.alias("al6", dom.ID, verified.ID, "al6@example.com", model.AliasDeleted)
	// Unmanaged: foreign rule. A veil rule for an alias that no longer
	// exists is a leak from a failed purge and is deleted (repaired).
	e.fake.mu.Lock()
	e.fake.rules[zoneA] = append(e.fake.rules[zoneA],
		Rule{ID: "foreign-1", Name: "my rule", Enabled: true, Matchers: []Matcher{{Type: "literal", Field: "to", Value: "hello@example.com"}}, Actions: []Action{{Type: "forward", Value: []string{"me@gmail.com"}}}},
		Rule{ID: "orphan-1", Name: "veil:gone", Enabled: true, Matchers: []Matcher{{Type: "literal", Field: "to", Value: "gone@example.com"}}, Actions: []Action{{Type: "drop"}}},
	)
	e.fake.mu.Unlock()

	rep, err := b.Reconcile(e.ctx, dom)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Managed != 4 { // al1, al2, al3 (repaired), al4 (repaired)
		t.Fatalf("managed %d: %+v", rep.Managed, rep)
	}
	if len(rep.Unmanaged) != 1 || rep.Unmanaged[0].RuleID != "foreign-1" || rep.Unmanaged[0].Matcher != "hello@example.com" || rep.Unmanaged[0].Actions[0] != "forward:me@gmail.com" {
		t.Fatalf("unmanaged %+v", rep.Unmanaged)
	}
	if _, exists := e.fake.ruleByID(zoneA, "orphan-1"); exists {
		t.Fatal("orphaned veil rule not deleted")
	}
	if strings.Join(rep.Missing, ",") != "al3,al4,al5" {
		t.Fatalf("missing %v", rep.Missing)
	}
	if rep.Repaired != 3 { // al3, al4 re-created, orphan-1 removed
		t.Fatalf("repaired %d", rep.Repaired)
	}
	if e.ruleID("al2") != ref2 {
		t.Fatal("lost rule id not repaired on the row")
	}
	if e.ruleID("al3") == "" || e.ruleID("al4") == "" {
		t.Fatal("re-created rules not stored")
	}
	r3, _ := e.fake.ruleByID(zoneA, e.ruleID("al3"))
	r4, _ := e.fake.ruleByID(zoneA, e.ruleID("al4"))
	if r3.Actions[0].Type != "forward" || r4.Actions[0].Type != "drop" {
		t.Fatalf("re-created bodies %+v %+v", r3, r4)
	}
	var be string
	_ = e.st.DB.QueryRowContext(e.ctx, `SELECT COALESCE(backend_error,'') FROM alias WHERE id='al5'`).Scan(&be)
	if be == "" {
		t.Fatal("al5 backend_error not set")
	}
	got, _ := store.GetDomain(e.ctx, e.st.DB, dom.ID)
	if got.CFRulesCount != 5 || got.ReconciledAt != e.now.Unix() { // 2 pre + 1 unmanaged + 2 repaired
		t.Fatalf("rules count %d reconciled %d", got.CFRulesCount, got.ReconciledAt)
	}

	// Second run: stable.
	rep, err = b.Reconcile(e.ctx, dom)
	if err != nil || rep.Managed != 4 || len(rep.Missing) != 1 || rep.Repaired != 0 || len(rep.Unmanaged) != 1 {
		t.Fatalf("second reconcile %v %+v", err, rep)
	}

	// Duplicate rules for one alias are collapsed to the stored one.
	e.fake.mu.Lock()
	e.fake.rules[zoneA] = append(e.fake.rules[zoneA], Rule{ID: "dup-al1", Name: "veil:al1", Enabled: true, Matchers: []Matcher{{Type: "literal", Field: "to", Value: "al1@example.com"}}, Actions: []Action{{Type: "drop"}}})
	e.fake.mu.Unlock()
	rep, err = b.Reconcile(e.ctx, dom)
	if err != nil || rep.Repaired != 1 || rep.Managed != 4 {
		t.Fatalf("dup reconcile %v %+v", err, rep)
	}
	if _, exists := e.fake.ruleByID(zoneA, "dup-al1"); exists || e.ruleID("al1") != ref {
		t.Fatal("duplicate not removed or wrong rule kept")
	}

	// 429 mid-way is surfaced.
	e.fake.mu.Lock()
	e.fake.rateLimit = 1
	e.fake.mu.Unlock()
	if _, err := b.Reconcile(e.ctx, dom); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("429 reconcile: %v", err)
	}
	if _, err := b.Reconcile(e.ctx, &model.Domain{ID: "x", Name: "x"}); !errors.Is(err, ErrZoneMissing) {
		t.Fatal("zone missing")
	}
}

func TestWorkerMode(t *testing.T) {
	e := newEnv(t)
	dom := e.domain("dom1", "example.com", backend.CloudflareWorker)
	verified := e.destination("dst-ok", "me@gmail.com", true)
	b := e.wrk
	if c := b.Caps(); !c.Inbox || !c.ReverseAlias || !c.Policy || !c.CatchAll || c.MaxAliases != 0 {
		t.Fatalf("caps %+v", c)
	}
	// Alias calls make no rules.
	a1 := e.alias("al1", dom.ID, verified.ID, "al1@example.com", model.AliasActive)
	if ref, err := b.CreateAlias(e.ctx, a1, nil); err != nil || ref != "" {
		t.Fatalf("worker create %v %q", err, ref)
	}
	if err := b.UpdateAlias(e.ctx, a1, nil); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteAlias(e.ctx, a1, true); err != nil {
		t.Fatal(err)
	}
	if len(e.fake.rulesOf(zoneA)) != 0 {
		t.Fatal("worker mode created rules")
	}

	// Leftover rules from rules mode plus a foreign one; routing off.
	e.fake.mu.Lock()
	e.fake.routing[zoneA] = false
	e.fake.rules[zoneA] = []Rule{
		{ID: "old-1", Name: "veil:al1", Matchers: []Matcher{{Type: "literal", Field: "to", Value: "al1@example.com"}}, Actions: []Action{{Type: "forward", Value: []string{"me@gmail.com"}}}},
		{ID: "old-2", Name: "veil:al9:deleted", Matchers: []Matcher{{Type: "literal", Field: "to", Value: "al9@example.com"}}, Actions: []Action{{Type: "drop"}}},
		{ID: "keep-1", Name: "mine", Matchers: []Matcher{{Type: "literal", Field: "to", Value: "hello@example.com"}}, Actions: []Action{{Type: "forward", Value: []string{"me@gmail.com"}}}},
	}
	e.fake.mu.Unlock()
	_ = store.SetAliasBackendRef(e.ctx, e.st.DB, "al1", "old-1", e.now.Unix())

	removed, err := b.SetupWorker(e.ctx, dom)
	if err != nil || removed != 2 {
		t.Fatalf("setup worker %v %d", err, removed)
	}
	e.fake.mu.Lock()
	ca := e.fake.catchAll[zoneA]
	routing := e.fake.routing[zoneA]
	e.fake.mu.Unlock()
	if !IsWorkerCatchAll(&ca) || !routing {
		t.Fatalf("catch-all %+v routing %v", ca, routing)
	}
	rules := e.fake.rulesOf(zoneA)
	if len(rules) != 1 || rules[0].ID != "keep-1" {
		t.Fatalf("leftover rules %+v", rules)
	}
	if e.ruleID("al1") != "" {
		t.Fatal("alias rule id not cleared")
	}
	got, _ := store.GetDomain(e.ctx, e.st.DB, dom.ID)
	if got.CFRulesCount != 1 {
		t.Fatalf("rules count %d", got.CFRulesCount)
	}

	// Reconcile: foreign unmanaged, catch-all intact.
	rep, err := b.Reconcile(e.ctx, dom)
	if err != nil || rep.Managed != 0 || len(rep.Unmanaged) != 1 || rep.Repaired != 0 || len(rep.Missing) != 0 {
		t.Fatalf("worker reconcile %v %+v", err, rep)
	}
	// Someone changed the catch-all and a stale veil rule appeared.
	e.setCatchAll(Rule{Enabled: true, Matchers: []Matcher{{Type: "all"}}, Actions: []Action{{Type: "forward", Value: []string{"x@y.z"}}}})
	e.fake.mu.Lock()
	e.fake.rules[zoneA] = append(e.fake.rules[zoneA], Rule{ID: "stale", Name: "veil:al1", Matchers: []Matcher{{Type: "literal", Field: "to", Value: "al1@example.com"}}, Actions: []Action{{Type: "drop"}}})
	e.fake.mu.Unlock()
	rep, err = b.Reconcile(e.ctx, dom)
	if err != nil || rep.Repaired != 2 {
		t.Fatalf("worker repair %v %+v", err, rep)
	}
	e.fake.mu.Lock()
	ca = e.fake.catchAll[zoneA]
	e.fake.mu.Unlock()
	if !IsWorkerCatchAll(&ca) || len(e.fake.rulesOf(zoneA)) != 1 {
		t.Fatal("worker catch-all not repaired or stale rule kept")
	}

	// Bundle and secret.
	bundle := b.Bundle(dom)
	if bundle.SecretSet || !strings.Contains(bundle.Script, "x-veil-sig") || !strings.Contains(bundle.WranglerToml, `name = "veil-shim"`) || !strings.Contains(bundle.WranglerToml, "https://veil.example.com") {
		t.Fatalf("bundle %+v", bundle)
	}
	shown, err := b.RotateWorkerSecret(e.ctx, dom)
	if err != nil || shown == "" || len(dom.WorkerSecretSenc) == 0 {
		t.Fatalf("rotate %v %q", err, shown)
	}
	raw, err := b.WorkerSecret(dom)
	if err != nil || len(raw) != WorkerSecretLen || SecretString(raw) != shown || string(WorkerHMACKey(raw)) != shown {
		t.Fatalf("worker secret %v", err)
	}
	got, _ = store.GetDomain(e.ctx, e.st.DB, dom.ID)
	if string(got.WorkerSecretSenc) != string(dom.WorkerSecretSenc) || !b.Bundle(got).SecretSet {
		t.Fatal("secret not stored")
	}
	if _, err := b.WorkerSecret(&model.Domain{ID: "x"}); err == nil {
		t.Fatal("no secret")
	}

	// Switch back to rules: creates rules, disables catch-all; 200 limit.
	e.alias("al2", dom.ID, verified.ID, "al2@example.com", model.AliasDisabled)
	e.alias("al3", dom.ID, verified.ID, "al3@example.com", model.AliasDeleted)
	unv := e.destination("dst-no", "nv@gmail.com", false)
	e.alias("al4", dom.ID, unv.ID, "al4@example.com", model.AliasActive)
	created, skipped, err := e.rules.SetupRules(e.ctx, dom)
	if err != nil || created != 2 || skipped != 1 {
		t.Fatalf("setup rules %v created %d skipped %d", err, created, skipped)
	}
	rules = e.fake.rulesOf(zoneA)
	if len(rules) != 3 { // keep-1 + al1 + al2
		t.Fatalf("rules after switch %+v", rules)
	}
	e.fake.mu.Lock()
	ca = e.fake.catchAll[zoneA]
	e.fake.mu.Unlock()
	if ca.Enabled || IsWorkerCatchAll(&ca) {
		t.Fatalf("catch-all after switch %+v", ca)
	}
	if e.ruleID("al1") == "" || e.ruleID("al2") == "" || e.ruleID("al3") != "" || e.ruleID("al4") != "" {
		t.Fatal("rule ids after switch")
	}
	// Idempotent.
	created, skipped, err = e.rules.SetupRules(e.ctx, dom)
	if err != nil || created != 0 || skipped != 1 {
		t.Fatalf("second setup rules %v %d %d", err, created, skipped)
	}
	// Over the limit.
	e.fake.mu.Lock()
	for i := 0; i < 198; i++ {
		e.fake.rules[zoneA] = append(e.fake.rules[zoneA], Rule{ID: fmt.Sprintf("f%d", i), Name: fmt.Sprintf("foreign %d", i), Matchers: []Matcher{{Type: "literal", Field: "to", Value: fmt.Sprintf("f%d@example.com", i)}}, Actions: []Action{{Type: "drop"}}})
	}
	e.fake.mu.Unlock()
	if _, _, err := e.rules.SetupRules(e.ctx, dom); !errors.Is(err, ErrRulesLimit) {
		t.Fatalf("limit: %v", err)
	}
}

func TestDestinationsAndPolling(t *testing.T) {
	e := newEnv(t)
	b := e.rules
	d := &model.Destination{ID: "d1", Kind: model.DestinationEmail, Address: "me@gmail.com"}
	if err := store.InsertDestination(e.ctx, e.st.DB, d); err != nil {
		t.Fatal(err)
	}
	if err := b.RegisterDestination(e.ctx, d); err != nil {
		t.Fatal(err)
	}
	if d.CFAddressID == "" || d.CFPollUntil != e.now.Add(PollWindow).Unix() || d.CFVerifiedAt != 0 {
		t.Fatalf("registered %+v", d)
	}
	got, _ := store.GetDestination(e.ctx, e.st.DB, "d1")
	if got.CFAddressID != d.CFAddressID || got.CFPollUntil != d.CFPollUntil {
		t.Fatalf("stored %+v", got)
	}
	// Account resolved through the zones fallback.
	if e.fake.callCount("GET /zones") == 0 {
		t.Fatal("zones fallback not used")
	}
	ok, err := b.DestinationVerified(e.ctx, d)
	if err != nil || ok {
		t.Fatalf("verified too early %v %v", err, ok)
	}
	// Poll: not yet, then verified.
	res, err := b.PollDestination(e.ctx, d)
	if err != nil || res.Verified || res.Expired {
		t.Fatalf("poll pending %v %+v", err, res)
	}
	e.fake.setVerified(acctA, "me@gmail.com", true)
	checked, verified, err := b.PollPending(e.ctx)
	if err != nil || checked != 1 || verified != 1 {
		t.Fatalf("poll pending %v %d %d", err, checked, verified)
	}
	got, _ = store.GetDestination(e.ctx, e.st.DB, "d1")
	if got.CFVerifiedAt != e.now.Unix() || got.VerifiedAt != e.now.Unix() || got.CFPollUntil != 0 {
		t.Fatalf("after verify %+v", got)
	}
	ok, err = b.DestinationVerified(e.ctx, got)
	if err != nil || !ok {
		t.Fatal("verified")
	}
	if VerificationExpired(got) {
		t.Fatal("verified is not expired")
	}

	// Resend re-registers: existing address at Cloudflare is reused (409 path).
	d2 := &model.Destination{ID: "d2", Kind: model.DestinationEmail, Address: "two@gmail.com"}
	if err := store.InsertDestination(e.ctx, e.st.DB, d2); err != nil {
		t.Fatal(err)
	}
	if err := b.RegisterDestination(e.ctx, d2); err != nil {
		t.Fatal(err)
	}
	first := d2.CFAddressID
	if err := b.RegisterDestination(e.ctx, d2); err != nil || d2.CFAddressID != first {
		t.Fatalf("resend reuse %v %q %q", err, first, d2.CFAddressID)
	}
	// Already verified at Cloudflare on register: marked right away.
	e.fake.mu.Lock()
	e.fake.addresses[acctA] = append(e.fake.addresses[acctA], Address{ID: "pre", Email: "pre@gmail.com", Verified: "2026-01-01T00:00:00Z"})
	e.fake.mu.Unlock()
	d3 := &model.Destination{ID: "d3", Kind: model.DestinationEmail, Address: "pre@gmail.com"}
	if err := store.InsertDestination(e.ctx, e.st.DB, d3); err != nil {
		t.Fatal(err)
	}
	if err := b.RegisterDestination(e.ctx, d3); err != nil || d3.CFAddressID != "pre" || d3.CFVerifiedAt == 0 || d3.VerifiedAt == 0 {
		t.Fatalf("pre-verified %v %+v", err, d3)
	}

	// Expiry: window passes without verification.
	e.now = e.now.Add(PollWindow + time.Minute)
	res, err = b.PollDestination(e.ctx, d2)
	if err != nil || !res.Expired || res.Verified {
		t.Fatalf("expired %v %+v", err, res)
	}
	got, _ = store.GetDestination(e.ctx, e.st.DB, "d2")
	if got.CFPollUntil != 0 || got.CFVerifiedAt != 0 || !VerificationExpired(got) {
		t.Fatalf("expired row %+v", got)
	}
	// Resend restarts the window.
	if err := b.RegisterDestination(e.ctx, got); err != nil || got.CFPollUntil != e.now.Add(PollWindow).Unix() {
		t.Fatalf("resend after expiry %v %+v", err, got)
	}
	// Address removed at Cloudflare: polling stops.
	e.fake.mu.Lock()
	e.fake.addresses[acctA] = nil
	e.fake.mu.Unlock()
	res, err = b.PollDestination(e.ctx, got)
	if err != nil || !res.Expired {
		t.Fatalf("removed address %v %+v", err, res)
	}
	// Phone destinations have no Cloudflare side.
	ref, err := b.AddDestination(e.ctx, &model.Destination{ID: "p", Kind: model.DestinationPhone, Address: "+15555550100"})
	if err != nil || ref != "" {
		t.Fatal("phone")
	}
	// Rate limit propagates from PollPending.
	d4 := &model.Destination{ID: "d4", Kind: model.DestinationEmail, Address: "four@gmail.com"}
	_ = store.InsertDestination(e.ctx, e.st.DB, d4)
	_ = store.SetDestinationCF(e.ctx, e.st.DB, "d4", "addr-x", e.now.Add(time.Hour).Unix())
	e.fake.mu.Lock()
	e.fake.rateLimit = 5
	e.fake.mu.Unlock()
	if _, _, err := b.PollPending(e.ctx); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("poll 429: %v", err)
	}
	e.fake.mu.Lock()
	e.fake.rateLimit = 0
	e.fake.mu.Unlock()
	// Remove destination at Cloudflare.
	if err := b.RemoveDestination(e.ctx, &model.Destination{ID: "x", CFAddressID: "ghost"}); err != nil {
		t.Fatalf("remove ghost: %v", err)
	}
}

func TestDNSChecks(t *testing.T) {
	e := newEnv(t)
	e.stub.MXs["example.com"] = []*net.MX{{Host: "route1.mx.cloudflare.net.", Pref: 69}, {Host: "route2.mx.cloudflare.net.", Pref: 45}, {Host: "route3.mx.cloudflare.net.", Pref: 4}}
	e.stub.TXTs["example.com"] = []string{"v=spf1 include:_spf.mx.cloudflare.net include:sendgrid.net ~all"}
	e.stub.TXTs["_dmarc.example.com"] = []string{"v=DMARC1; p=none"}
	e.stub.TXTs["veil1._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=AAAA"}
	e.egr = native.Egress{Mode: dns.EgressRelay, RelayInclude: "sendgrid.net"}

	dom := e.domain("dom1", "example.com", backend.CloudflareRules)
	checks, err := e.rules.DNSChecks(e.ctx, dom)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, c := range checks {
		names = append(names, c.Name)
		if !c.OK {
			t.Errorf("rules mode check failed: %+v", c)
		}
	}
	if strings.Join(names, ",") != "cf_routing,mx,spf,dmarc" {
		t.Fatalf("rules checks %v", names)
	}
	if !dns.AllOK(checks, e.rules.Required(dom)) {
		t.Fatal("dns_ok")
	}
	// MX expectation came from the API record list.
	if checks[1].Expected != "route1.mx.cloudflare.net, route2.mx.cloudflare.net, route3.mx.cloudflare.net" {
		t.Fatalf("mx expected %q", checks[1].Expected)
	}

	// Worker mode: catch-all and reachability rows; public URL served by a stub.
	reach := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ingress/cloudflare" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer reach.Close()
	e.wrk.opts.PublicURL = reach.URL + "/"
	dom.DKIMSelector, dom.DKIMPubTXT = "veil1", "v=DKIM1; k=rsa; p=AAAA"
	checks, err = e.wrk.DNSChecks(e.ctx, dom)
	if err != nil {
		t.Fatal(err)
	}
	names = names[:0]
	byName := map[string]backend.Check{}
	for _, c := range checks {
		names = append(names, c.Name)
		byName[c.Name] = c
	}
	if strings.Join(names, ",") != "cf_routing,mx,spf,dkim,dmarc,cf_catch_all,worker_reachable" {
		t.Fatalf("worker checks %v", names)
	}
	if byName["cf_catch_all"].OK || !strings.Contains(byName["cf_catch_all"].Found, "drop") {
		t.Fatalf("catch-all should fail before setup: %+v", byName["cf_catch_all"])
	}
	if !byName["worker_reachable"].OK || byName["worker_reachable"].Found != "HTTP 405" {
		t.Fatalf("reachable %+v", byName["worker_reachable"])
	}
	if !byName["dkim"].OK {
		t.Fatalf("dkim %+v", byName["dkim"])
	}
	if dns.AllOK(checks, e.wrk.Required(dom)) {
		t.Fatal("dns_ok must be false before worker setup")
	}
	if _, err := e.wrk.SetupWorker(e.ctx, dom); err != nil {
		t.Fatal(err)
	}
	checks, _ = e.wrk.DNSChecks(e.ctx, dom)
	if !dns.AllOK(checks, e.wrk.Required(dom)) {
		t.Fatalf("dns_ok after setup: %+v", checks)
	}
	// Unreachable public URL.
	reach.Close()
	checks, _ = e.wrk.DNSChecks(e.ctx, dom)
	for _, c := range checks {
		if c.Name == "worker_reachable" && (c.OK || !strings.Contains(c.Found, "unreachable")) {
			t.Fatalf("unreachable %+v", c)
		}
	}
	// No public URL configured.
	e.wrk.opts.PublicURL = ""
	checks, _ = e.wrk.DNSChecks(e.ctx, dom)
	if c := checks[len(checks)-1]; c.OK || !strings.Contains(c.Found, "public_url") {
		t.Fatalf("no public url %+v", c)
	}

	// Token missing: provider rows degrade, DNS rows still run.
	noTok, err := NewRules(Options{Store: e.st, Token: StaticToken(""), HTTP: e.fake.srv.Client(), BaseURL: e.fake.srv.URL,
		Prober: dns.NewProber(e.stub, time.Second, -1), Egress: func(context.Context) (native.Egress, error) { return e.egr, nil }})
	if err != nil {
		t.Fatal(err)
	}
	checks, err = noTok.DNSChecks(e.ctx, dom)
	if err != nil {
		t.Fatal(err)
	}
	if checks[0].OK || checks[0].Found != "no API token" || !strings.Contains(checks[0].Help, "API token") {
		t.Fatalf("no token routing row %+v", checks[0])
	}
	if !checks[1].OK || checks[1].Expected != strings.Join(dns.CloudflareMXHosts, ", ") {
		t.Fatalf("mx without api %+v", checks[1])
	}
	// Records for the domain.
	recs, err := e.wrk.Records(e.ctx, dom)
	if err != nil || len(recs) != 6 { // 3 MX, SPF, DKIM, DMARC
		t.Fatalf("records %v %d", err, len(recs))
	}
}

func TestSecretTokenAndSettings(t *testing.T) {
	e := newEnv(t)
	read := SecretToken(e.st, e.v)
	tok, err := read(e.ctx)
	if err != nil || tok != "" {
		t.Fatalf("missing secret %v %q", err, tok)
	}
	blob, err := e.v.EncS("secret", model.SecretCFAPIToken, "value_senc", []byte(" "+testToken+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB.ExecContext(e.ctx, `INSERT INTO secret (key, value_senc, updated_at) VALUES (?, ?, ?)`, model.SecretCFAPIToken, blob, 1); err != nil {
		t.Fatal(err)
	}
	tok, err = read(e.ctx)
	if err != nil || tok != testToken {
		t.Fatalf("secret %v %q", err, tok)
	}
	acct := SettingAccountID(e.st)
	if a, err := acct(e.ctx); err != nil || a != "" {
		t.Fatalf("account default %v %q", err, a)
	}
	if _, err := e.st.DB.ExecContext(e.ctx, `INSERT INTO setting (key, value) VALUES (?, ?)`, model.SettingCFAccountID, " acct-9 "); err != nil {
		t.Fatal(err)
	}
	if a, err := acct(e.ctx); err != nil || a != "acct-9" {
		t.Fatalf("account %v %q", err, a)
	}
	// Service with defaults from store and vault.
	s, err := NewRules(Options{Store: e.st, Vault: e.v, BaseURL: e.fake.srv.URL, HTTP: e.fake.srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Client().Zones(e.ctx); err != nil {
		t.Fatalf("defaults %v", err)
	}
	if _, err := NewRules(Options{}); err == nil {
		t.Fatal("store required")
	}
	if _, err := NewWorker(Options{Store: e.st}); err == nil {
		t.Fatal("token or vault required")
	}
	// Account from settings is used for addresses.
	d := &model.Destination{ID: "d", Kind: model.DestinationEmail, Address: "a@b.c"}
	_ = store.InsertDestination(e.ctx, e.st.DB, d)
	if _, err := s.AddDestination(e.ctx, d); err != nil {
		t.Fatal(err)
	}
	if e.fake.callCount("POST /accounts/acct-9/email/routing/addresses") != 1 {
		t.Fatal("configured account not used")
	}
}

func TestRuleNaming(t *testing.T) {
	for name, want := range map[string][3]any{
		"veil:abc":          {"abc", false, true},
		"veil:abc:deleted":  {"abc", true, true},
		"veil:":             {"", false, false},
		"veil:a:b":          {"", false, false},
		"mine":              {"", false, false},
		"veil:x:deleted:y":  {"", false, false},
		"veil::deleted":     {"", false, false},
		"veil:abc:deletedx": {"", false, false},
	} {
		id, del, ok := ParseRuleName(name)
		if id != want[0] || del != want[1] || ok != want[2] {
			t.Errorf("ParseRuleName(%q) = %q %v %v", name, id, del, ok)
		}
	}
	a := &model.Alias{ID: "al", Address: "al@example.com", Status: model.AliasActive}
	if r := RuleFor(a, "me@x.y"); r.Name != "veil:al" || r.Actions[0].Type != "forward" || r.Actions[0].Value[0] != "me@x.y" || r.Matchers[0].Field != "to" {
		t.Fatalf("active %+v", r)
	}
	a.Status = model.AliasDisabled
	if r := RuleFor(a, "me@x.y"); r.Name != "veil:al" || r.Actions[0].Type != "drop" {
		t.Fatalf("disabled %+v", r)
	}
	a.Status = model.AliasDeleted
	if r := RuleFor(a, ""); r.Name != "veil:al:deleted" || r.Actions[0].Type != "drop" {
		t.Fatalf("deleted %+v", r)
	}
	if CatchAllShields(nil) || CatchAllShields(&Rule{Enabled: true, Actions: []Action{{Type: "drop"}}}) || CatchAllShields(&Rule{Enabled: false, Actions: []Action{{Type: "worker", Value: []string{"x"}}}}) {
		t.Fatal("shield false cases")
	}
	if !CatchAllShields(&Rule{Enabled: true, Actions: []Action{{Type: "forward", Value: []string{"x"}}}}) {
		t.Fatal("shield forward")
	}
	w := CatchAllWorker()
	if !IsWorkerCatchAll(&w) || IsWorkerCatchAll(&Rule{Enabled: true, Actions: []Action{{Type: "worker", Value: []string{"other"}}}}) {
		t.Fatal("worker catch-all")
	}
	raw, shown, err := NewWorkerSecret()
	if err != nil || len(raw) != 32 || SecretString(raw) != shown {
		t.Fatal("secret")
	}
	if !strings.Contains(WranglerTOML("example.com", ""), "https://veil.example.com") {
		t.Fatal("wrangler default url")
	}
}
