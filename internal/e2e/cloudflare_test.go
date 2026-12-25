package e2e

// The two Cloudflare paths of docs/SPEC.md section 15 (Integration): the
// worker ingress fed by a fake Email Worker signing requests the way
// deploy/cloudflare/worker.js does, and rules mode end to end against the
// fake Cloudflare API (fakecf_test.go) including destination verification
// through the cf_verify_poll job.

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	gosmtp "github.com/emersion/go-smtp"

	cfbackend "github.com/SwathiMystery/veil/internal/backend/cloudflare"
	"github.com/SwathiMystery/veil/internal/jobs"
	cfingress "github.com/SwathiMystery/veil/internal/mail/ingress/cloudflare"
	"github.com/SwathiMystery/veil/internal/model"
)

// workerPost sends one request the way the Email Worker does: raw body,
// x-veil-ts, x-veil-from, x-veil-to and the HMAC over them with the
// base64 secret the API showed once.
func (h *harness) workerPost(secret, ts, from, to string, raw []byte) (int, string) {
	h.t.Helper()
	req, err := http.NewRequestWithContext(h.ctx, http.MethodPost, h.url+"/ingress/cloudflare", bytes.NewReader(raw))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "message/rfc822")
	req.Header.Set("X-Veil-Ts", ts)
	req.Header.Set("X-Veil-From", from)
	req.Header.Set("X-Veil-To", to)
	req.Header.Set("X-Veil-Sig", cfingress.SignHex([]byte(secret), ts, from, to, raw))
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatalf("ingress: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(body))
}

func nowTS() string { return strconv.FormatInt(time.Now().Unix(), 10) }

func TestCloudflareWorkerIngress(t *testing.T) {
	h := newHarness(t)
	h.setupAndLogin()
	h.configureRelay()

	const (
		domainName = "cf.e2e.test"
		zone       = "zone-1"
		account    = "acct-1"
		owner      = "owner@gmail.e2e.test"
		shop       = "jane@store.e2e.test"
	)
	h.cf.addZone(zone, domainName, account, false)
	h.call(http.MethodPut, "/v1/secrets/cf_api_token", map[string]string{"value": h.cf.token}, http.StatusNoContent, nil)

	var zones []struct {
		ZoneID              string `json:"zone_id"`
		Name                string `json:"name"`
		AccountID           string `json:"account_id"`
		EmailRoutingEnabled bool   `json:"email_routing_enabled"`
	}
	h.call(http.MethodGet, "/v1/cloudflare/zones", nil, http.StatusOK, &zones)
	if len(zones) != 1 || zones[0].ZoneID != zone || zones[0].AccountID != account || zones[0].EmailRoutingEnabled {
		t.Fatalf("zones: %+v", zones)
	}

	dom := h.addDomain(domainName, "cloudflare_worker")
	secret := dom.WorkerSecret
	if raw, err := base64.StdEncoding.DecodeString(secret); err != nil || len(raw) < 16 {
		t.Fatalf("worker secret %q is not base64 of a key: %v", secret, err)
	}
	if !h.cf.routingEnabled(zone) {
		t.Error("creating the domain must enable Email Routing on the zone")
	}
	ca := h.cf.catchAllOf(zone)
	if !ca.Enabled || len(ca.Matchers) != 1 || ca.Matchers[0].Type != "all" || len(ca.Actions) != 1 || ca.Actions[0].Type != cfbackend.ActionWorker {
		t.Errorf("catch-all after worker setup: %+v", ca)
	}
	var bundle struct {
		Script       string `json:"script"`
		WranglerToml string `json:"wrangler_toml"`
		SecretSet    bool   `json:"secret_set"`
	}
	h.call(http.MethodGet, "/v1/domains/"+dom.Domain.ID+"/worker", nil, http.StatusOK, &bundle)
	if !strings.Contains(bundle.Script, "/ingress/cloudflare") || !strings.Contains(bundle.WranglerToml, domainName) || !bundle.SecretSet {
		t.Errorf("worker bundle: secret_set=%v script has ingress=%v toml has domain=%v", bundle.SecretSet, strings.Contains(bundle.Script, "/ingress/cloudflare"), strings.Contains(bundle.WranglerToml, domainName))
	}

	dest := h.createDestination(owner)
	if addrs := h.cf.addressesOf(account); len(addrs) != 1 || !strings.EqualFold(addrs[0].Email, owner) {
		t.Errorf("Cloudflare addresses after adding a destination: %+v", addrs)
	}
	dest = h.verifyDestinationByMail(dest)
	it := h.createIdentity("news.example", dom.Domain.ID, dest.ID)
	alias, aliasID := it.Alias.Address, it.Alias.ID
	if it.Alias.DomainBackend != "cloudflare_worker" {
		t.Errorf("alias backend %q", it.Alias.DomainBackend)
	}
	if rules := h.cf.rulesOf(zone); len(rules) != 0 {
		t.Errorf("worker mode must not create per alias rules: %+v", rules)
	}

	// 1. The worker posts an inbound message.
	const subject = "Welcome to the newsletter"
	raw := storeMail(alias, "cf-1@store.e2e.test", subject)
	status, body := h.workerPost(secret, nowTS(), "bounce-1@mail.store.e2e.test", alias, raw)
	if status != http.StatusOK || body != "accepted" {
		t.Fatalf("ingress: %d %q", status, body)
	}
	msgs := h.messages(aliasID)
	if len(msgs) != 1 || msgs[0].Subject != subject || msgs[0].Contact == nil || msgs[0].Contact.Address != shop {
		t.Fatalf("messages after the worker post: %+v", msgs)
	}
	fwd := h.relay.wait(t, func(m relayMsg) bool {
		return len(m.To) == 1 && m.To[0] == owner && bytes.Contains(m.Data, []byte("X-Veil-Alias:"))
	})
	jane := h.contactFor(aliasID, shop)
	p := parseMessage(t, fwd.Data)
	if f := p.address(t, "From"); f.Address != jane.ReverseAlias || f.Name != "Jane Doe (jane at store.e2e.test)" {
		t.Errorf("forward From %q <%s>", f.Name, f.Address)
	}
	if got := p.header.Get("X-Veil-Alias"); got != alias {
		t.Errorf("X-Veil-Alias %q", got)
	}
	if recv := p.header["Received"]; len(recv) != 2 || !strings.HasPrefix(recv[0], "from cloudflare by "+publicHostName) {
		t.Errorf("Received trail %q", recv)
	}
	if !bytes.Equal(p.body, bodyOf(raw)) {
		t.Error("forwarded body differs from the original")
	}
	h.verifyDKIM(fwd.Data, domainName)

	// 2. A worker retry with the same bytes is a duplicate; nothing new is
	// stored or queued.
	status, body = h.workerPost(secret, nowTS(), "bounce-1@mail.store.e2e.test", alias, raw)
	if status != http.StatusOK || body != "duplicate" {
		t.Errorf("retry: %d %q, want 200 duplicate", status, body)
	}
	if n := len(h.messages(aliasID)); n != 1 {
		t.Errorf("%d messages after the duplicate, want 1", n)
	}
	forwards := 0
	for _, row := range h.outbox() {
		if row.Kind == "forward" {
			forwards++
		}
	}
	if forwards != 1 {
		t.Errorf("%d forward rows after the duplicate, want 1", forwards)
	}

	// 3. Refusals: bad secret, stale timestamp, unknown recipient, and a
	// domain that is not in worker mode.
	other := storeMail(alias, "cf-2@store.e2e.test", subject)
	if status, body = h.workerPost("not-the-secret", nowTS(), "x@store.e2e.test", alias, other); status != http.StatusUnauthorized {
		t.Errorf("bad signature: %d %q", status, body)
	}
	stale := strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10)
	if status, body = h.workerPost(secret, stale, "x@store.e2e.test", alias, other); status != http.StatusUnauthorized {
		t.Errorf("stale timestamp: %d %q", status, body)
	}
	if status, body = h.workerPost(secret, nowTS(), "x@store.e2e.test", "nobody@"+domainName, other); status != 550 {
		t.Errorf("unknown recipient: %d %q, want 550", status, body)
	}
	if status, body = h.workerPost(secret, nowTS(), "x@store.e2e.test", "someone@elsewhere.e2e.test", other); status != http.StatusUnauthorized {
		t.Errorf("foreign domain: %d %q, want 401", status, body)
	}
	if n := len(h.messages(aliasID)); n != 1 {
		t.Errorf("%d messages after the refusals, want 1", n)
	}
	// The port 25 listener does not accept mail for a Cloudflare domain.
	res := h.smtpSend("x@store.e2e.test", []string{alias}, other)
	if res.Stage != "rcpt" || res.Code != 550 || res.Enh != (gosmtp.EnhancedCode{5, 7, 1}) {
		t.Errorf("SMTP RCPT for a worker domain: stage %q code %d enh %v, want 550 5.7.1", res.Stage, res.Code, res.Enh)
	}

	// 4. The owner replies through the worker, DKIM signed; veil relays it.
	gmail := h.newDKIMKey("gmail.e2e.test", "g1")
	reply := gmail.sign(t, gmailReply(owner, jane.ReverseAlias, "cf-1@store.e2e.test", "cf-reply-1@gmail.e2e.test"))
	status, body = h.workerPost(secret, nowTS(), owner, jane.ReverseAlias, reply)
	if status != http.StatusOK || body != "accepted" {
		t.Fatalf("reply through the worker: %d %q", status, body)
	}
	relayed := h.relay.wait(t, func(m relayMsg) bool { return len(m.To) == 1 && m.To[0] == shop })
	rp := parseMessage(t, relayed.Data)
	if f := rp.address(t, "From"); f.Address != alias {
		t.Errorf("relayed From %q, want %s", f.Address, alias)
	}
	if to := rp.address(t, "To"); to.Address != shop {
		t.Errorf("relayed To %q", to.Address)
	}
	if got := rp.header.Get("In-Reply-To"); got != "<cf-1@store.e2e.test>" {
		t.Errorf("relayed In-Reply-To %q", got)
	}
	rp.absent(t, "Received", "X-Mailer", "Authentication-Results", "Return-Path")
	h.verifyDKIM(relayed.Data, domainName)
	if text := textBody(t, rp); !strings.Contains(text, "You wrote to "+shop) || strings.Contains(text, owner) {
		t.Errorf("relayed body:\n%s", text)
	}

	// 5. An unsigned reply through the worker is accepted (200) and
	// discarded: the worker path never answers 550 for an authorization
	// failure, and nothing reaches the outbox.
	rows := len(h.outbox())
	unsigned := gmailReply(owner, jane.ReverseAlias, "cf-1@store.e2e.test", "cf-reply-2@gmail.e2e.test")
	status, body = h.workerPost(secret, nowTS(), owner, jane.ReverseAlias, unsigned)
	if status != http.StatusOK {
		t.Errorf("unsigned reply through the worker: %d %q, want 200", status, body)
	}
	if n := len(h.outbox()); n != rows {
		t.Errorf("unsigned reply reached the outbox: %d rows, had %d", n, rows)
	}
	system := 0
	for _, m := range h.messages(aliasID) {
		if m.Channel == "system" && strings.Contains(m.Subject, "Reply not relayed") {
			system++
		}
	}
	if system != 1 {
		t.Errorf("%d system notices about the rejected reply, want 1", system)
	}
}

// pollVerify runs the cf_verify_poll scheduler and the due jobs once, the
// work the ticker does every minute.
func (h *harness) pollVerify() {
	h.t.Helper()
	if err := h.svcs.Jobs.RunPeriodic(h.ctx, jobs.TaskCFVerifyPoll); err != nil {
		h.t.Fatalf("verify poll schedule: %v", err)
	}
	if _, err := h.svcs.Jobs.RunOnce(h.ctx); err != nil {
		h.t.Fatalf("job run: %v", err)
	}
}

// destinations lists GET /v1/destinations.
func (h *harness) destinations() []destination {
	h.t.Helper()
	var out []destination
	h.call(http.MethodGet, "/v1/destinations", nil, http.StatusOK, &out)
	return out
}

func TestCloudflareRulesMode(t *testing.T) {
	h := newHarness(t)
	h.setupAndLogin()
	// No egress on purpose: rules mode needs none (section 3).

	const (
		domainName = "rules.e2e.test"
		zone       = "zone-2"
		account    = "acct-2"
		owner      = "owner@gmail.e2e.test"
	)
	h.cf.addZone(zone, domainName, account, true)
	h.call(http.MethodPut, "/v1/secrets/cf_api_token", map[string]string{"value": h.cf.token}, http.StatusNoContent, nil)

	dom := h.addDomain(domainName, "cloudflare_rules")
	if dom.WorkerSecret != "" {
		t.Error("rules mode must not hand out a worker secret")
	}
	var view struct {
		Caps struct {
			Inbox        bool `json:"inbox"`
			ReverseAlias bool `json:"reverse_alias"`
			Policy       bool `json:"policy"`
			MaxAliases   int  `json:"max_aliases"`
		} `json:"caps"`
		CFRulesLimit int `json:"cf_rules_limit"`
	}
	h.call(http.MethodGet, "/v1/domains/"+dom.Domain.ID, nil, http.StatusOK, &view)
	if view.Caps.Inbox || view.Caps.ReverseAlias || view.Caps.Policy || view.Caps.MaxAliases != 200 || view.CFRulesLimit != 200 {
		t.Errorf("rules mode caps: %+v", view)
	}

	// The destination is registered at Cloudflare and polled until the
	// user clicks Cloudflare's mail (the fake flips verified).
	dest := h.createDestination(owner)
	addrs := h.cf.addressesOf(account)
	if len(addrs) != 1 || !strings.EqualFold(addrs[0].Email, owner) || addrs[0].Verified != "" {
		t.Fatalf("Cloudflare addresses: %+v", addrs)
	}
	if code := h.errorCode(http.MethodPost, "/v1/identities", map[string]any{
		"host": "rules.example", "want": []string{"email"}, "domain_id": dom.Domain.ID, "destination_id": dest.ID,
	}, http.StatusConflict); code != "destination_unverified" {
		t.Errorf("alias on an unverified destination: %q, want destination_unverified", code)
	}
	h.pollVerify()
	if ds := h.destinations(); len(ds) != 1 || ds[0].VerifiedAt != 0 || ds[0].CFVerifiedAt != 0 {
		t.Fatalf("destination verified before Cloudflare said so: %+v", ds)
	}
	polls := h.cf.callCount("GET /accounts/" + account + "/email/routing/addresses/")
	if polls == 0 {
		t.Error("the poll job never asked Cloudflare about the address")
	}
	h.cf.setVerified(account, owner, true)
	waitFor(t, "destination verified by polling", func() bool {
		h.pollVerify()
		ds := h.destinations()
		return len(ds) == 1 && ds[0].VerifiedAt != 0 && ds[0].CFVerifiedAt != 0
	})
	dest = h.destinations()[0]
	if !dest.IsDefault {
		t.Error("the first destination should be the default")
	}

	// Alias creation writes the literal forward rule.
	it := h.createIdentity("rules.example", dom.Domain.ID, dest.ID)
	alias, aliasID := it.Alias.Address, it.Alias.ID
	rule, ok := h.cf.ruleNamed(zone, cfbackend.RuleName(aliasID))
	if !ok {
		t.Fatalf("no rule veil:%s at Cloudflare: %+v", aliasID, h.cf.rulesOf(zone))
	}
	if !rule.Enabled || len(rule.Matchers) != 1 || rule.Matchers[0].Type != "literal" || rule.Matchers[0].Field != "to" || rule.Matchers[0].Value != alias ||
		len(rule.Actions) != 1 || rule.Actions[0].Type != cfbackend.ActionForward || len(rule.Actions[0].Value) != 1 || rule.Actions[0].Value[0] != owner {
		t.Errorf("forward rule: %+v", rule)
	}
	var av struct {
		Status  string `json:"status"`
		Backend struct {
			SyncedAt int64  `json:"synced_at"`
			Error    string `json:"error"`
			CFRuleID string `json:"cf_rule_id"`
		} `json:"backend"`
	}
	h.call(http.MethodGet, "/v1/aliases/"+aliasID, nil, http.StatusOK, &av)
	if av.Backend.CFRuleID != rule.ID || av.Backend.Error != "" || av.Backend.SyncedAt == 0 {
		t.Errorf("alias backend state: %+v", av.Backend)
	}
	var domView struct {
		CFRulesCount int `json:"cf_rules_count"`
	}
	h.call(http.MethodPost, "/v1/domains/"+dom.Domain.ID+"/reconcile", nil, http.StatusOK, nil)
	h.call(http.MethodGet, "/v1/domains/"+dom.Domain.ID, nil, http.StatusOK, &domView)
	if domView.CFRulesCount != 1 {
		t.Errorf("cf_rules_count %d after one alias", domView.CFRulesCount)
	}

	// The forward toggle is not offered in rules mode; disable and enable
	// rewrite the rule's action.
	if code := h.errorCode(http.MethodPatch, "/v1/aliases/"+aliasID, map[string]any{"forward": false}, http.StatusUnprocessableEntity); code != "invalid" {
		t.Errorf("forward toggle: %q, want invalid", code)
	}
	h.call(http.MethodPatch, "/v1/aliases/"+aliasID, map[string]any{"status": "disabled"}, http.StatusOK, nil)
	if r, _ := h.cf.ruleNamed(zone, cfbackend.RuleName(aliasID)); len(r.Actions) != 1 || r.Actions[0].Type != cfbackend.ActionDrop {
		t.Errorf("rule after disable: %+v", r)
	}
	h.call(http.MethodPatch, "/v1/aliases/"+aliasID, map[string]any{"status": "active"}, http.StatusOK, nil)
	if r, _ := h.cf.ruleNamed(zone, cfbackend.RuleName(aliasID)); len(r.Actions) != 1 || r.Actions[0].Type != cfbackend.ActionForward {
		t.Errorf("rule after enable: %+v", r)
	}

	// A 429 from Cloudflare does not fail the request: the alias shows the
	// error and a cf_sync_alias job is queued; an explicit sync repairs it.
	h.cf.rateLimitNext(1, "1")
	h.call(http.MethodPatch, "/v1/aliases/"+aliasID, map[string]any{"status": "disabled"}, http.StatusOK, &av)
	if av.Status != "disabled" || av.Backend.Error == "" {
		t.Errorf("alias after a rate limited push: %+v", av)
	}
	if r, _ := h.cf.ruleNamed(zone, cfbackend.RuleName(aliasID)); r.Actions[0].Type != cfbackend.ActionForward {
		t.Errorf("rule should be unchanged after the 429: %+v", r)
	}
	pending, err := h.svcs.Jobs.Jobs(h.ctx, model.JobCFSyncAlias, false, 10)
	if err != nil || len(pending) != 1 {
		t.Errorf("cf_sync_alias jobs: %d (%v), want 1", len(pending), err)
	}
	h.call(http.MethodPost, "/v1/aliases/"+aliasID+"/sync", nil, http.StatusOK, &av)
	if av.Backend.Error != "" {
		t.Errorf("alias after sync: %+v", av.Backend)
	}
	if r, _ := h.cf.ruleNamed(zone, cfbackend.RuleName(aliasID)); r.Actions[0].Type != cfbackend.ActionDrop {
		t.Errorf("rule after sync: %+v", r)
	}
	h.call(http.MethodPatch, "/v1/aliases/"+aliasID, map[string]any{"status": "active"}, http.StatusOK, nil)

	// Reconcile reports a rule veil does not own.
	h.cf.mu.Lock()
	h.cf.rules[zone] = append(h.cf.rules[zone], cfbackend.Rule{ID: "rule-manual", Name: "manual", Enabled: true,
		Matchers: []cfbackend.Matcher{{Type: "literal", Field: "to", Value: "hand@" + domainName}},
		Actions:  []cfbackend.Action{{Type: cfbackend.ActionForward, Value: []string{owner}}}})
	h.cf.mu.Unlock()
	var report struct {
		Managed   int `json:"managed"`
		Unmanaged []struct {
			RuleID  string `json:"rule_id"`
			Matcher string `json:"matcher"`
		} `json:"unmanaged"`
		Missing  []string `json:"missing"`
		Repaired int      `json:"repaired"`
	}
	h.call(http.MethodPost, "/v1/domains/"+dom.Domain.ID+"/reconcile", nil, http.StatusOK, &report)
	if report.Managed != 1 || len(report.Unmanaged) != 1 || report.Unmanaged[0].RuleID != "rule-manual" || len(report.Missing) != 0 || report.Repaired != 0 {
		t.Errorf("reconcile: %+v", report)
	}
	// A rule that vanished at Cloudflare is recreated.
	h.cf.mu.Lock()
	kept := h.cf.rules[zone][:0]
	for _, r := range h.cf.rules[zone] {
		if r.Name != cfbackend.RuleName(aliasID) {
			kept = append(kept, r)
		}
	}
	h.cf.rules[zone] = kept
	h.cf.mu.Unlock()
	h.call(http.MethodPost, "/v1/domains/"+dom.Domain.ID+"/reconcile", nil, http.StatusOK, &report)
	if report.Repaired != 1 || len(report.Missing) != 1 || report.Missing[0] != aliasID {
		t.Errorf("reconcile after a vanished rule: %+v", report)
	}
	if _, ok := h.cf.ruleNamed(zone, cfbackend.RuleName(aliasID)); !ok {
		t.Error("reconcile did not recreate the rule")
	}

	// Port 25 never accepts mail for a Cloudflare domain.
	res := h.smtpSend("x@store.e2e.test", []string{alias}, storeMail(alias, "r-1@store.e2e.test", "hi"))
	if res.Stage != "rcpt" || res.Code != 550 || res.Enh != (gosmtp.EnhancedCode{5, 7, 1}) {
		t.Errorf("SMTP RCPT for a rules domain: stage %q code %d enh %v, want 550 5.7.1", res.Stage, res.Code, res.Enh)
	}

	// Soft delete: the catch-all is disabled, so the rule is deleted and
	// the slot freed.
	h.call(http.MethodDelete, "/v1/identities/"+it.ID, nil, http.StatusNoContent, nil)
	if _, ok := h.cf.ruleNamed(zone, cfbackend.RuleName(aliasID)); ok {
		t.Error("soft delete with a disabled catch-all must delete the rule")
	}
	if _, ok := h.cf.ruleNamed(zone, cfbackend.DeletedRuleName(aliasID)); ok {
		t.Error("no named drop rule is needed while the catch-all is disabled")
	}
	h.call(http.MethodGet, "/v1/aliases/"+aliasID, nil, http.StatusOK, &av)
	if av.Status != "deleted" || av.Backend.CFRuleID != "" {
		t.Errorf("alias after soft delete: status %q backend %+v", av.Status, av.Backend)
	}
	// Restore recreates it.
	h.call(http.MethodPost, "/v1/identities/"+it.ID+"/restore", nil, http.StatusOK, nil)
	if r, ok := h.cf.ruleNamed(zone, cfbackend.RuleName(aliasID)); !ok || r.Actions[0].Type != cfbackend.ActionForward {
		t.Errorf("rule after restore: %+v (found %v)", r, ok)
	}

	// Without egress the verification code mail stays parked, not failed.
	waitFor(t, "verify mail parked on missing egress", func() bool {
		for _, row := range h.outbox() {
			if row.Kind == "verify" && row.Status == "queued" && strings.Contains(row.LastError, "egress: not configured") {
				return true
			}
		}
		return false
	})
}
