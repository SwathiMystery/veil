package httpapi

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/backend/cloudflare"
	"github.com/SwathiMystery/veil/internal/backend/native"
	"github.com/SwathiMystery/veil/internal/dns"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/mail/egress"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/ratelimit"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// fbQueue records enqueued outbox items.
type fbQueue struct {
	items []egress.Item
	err   error
}

func (q *fbQueue) Enqueue(_ context.Context, it egress.Item) (string, error) {
	if q.err != nil {
		return "", q.err
	}
	q.items = append(q.items, it)
	return ids.New(), nil
}

type fbSvcEnv struct {
	svc   *BackendService
	st    *store.Store
	v     *vault.Vault
	queue *fbQueue
	ctx   context.Context
}

func fbNewService(t *testing.T) *fbSvcEnv {
	t.Helper()
	v, st := fbUnlockedVault(t)
	nat, err := native.New(native.Options{Store: st, SMTPHostname: "mx.veil.example", Prober: dns.NewProber(dns.NewStub(), time.Second, -1)})
	if err != nil {
		t.Fatal(err)
	}
	reg := backend.NewRegistry()
	reg.Register(backend.NativeSMTP, nat)
	q := &fbQueue{}
	svc, err := NewBackendService(BackendOptions{Store: st, Vault: v, Registry: reg, Native: nat, Outbox: q, Limits: ratelimit.Default()})
	if err != nil {
		t.Fatal(err)
	}
	return &fbSvcEnv{svc: svc, st: st, v: v, queue: q, ctx: context.Background()}
}

func fbCode(t *testing.T, err error) string {
	t.Helper()
	var me *model.Error
	if !errors.As(err, &me) {
		t.Fatalf("not a model error: %v", err)
	}
	return me.Code
}

func TestNewBackendServiceRequiresDeps(t *testing.T) {
	v, st := fbUnlockedVault(t)
	if _, err := NewBackendService(BackendOptions{}); err == nil {
		t.Fatal("empty options accepted")
	}
	if _, err := NewBackendService(BackendOptions{Store: st}); err == nil {
		t.Fatal("missing vault accepted")
	}
	if _, err := NewBackendService(BackendOptions{Store: st, Vault: v}); err == nil {
		t.Fatal("missing registry accepted")
	}
}

func TestNormalizeDomainName(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"Mail.Example.", "mail.example", true},
		{"  example.com ", "example.com", true},
		{"bücher.example", "xn--bcher-kva.example", true},
		{"localhost", "localhost", false},
		{"not a domain", "not a domain", false},
		{"-bad.example", "-bad.example", false},
		{"", "", false},
		{"a..b", "a..b", false},
	}
	for _, c := range cases {
		got, ok := NormalizeDomainName(c.in)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%q: got %q %v want %q %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestBackendServiceDomains(t *testing.T) {
	e := fbNewService(t)
	ctx := e.ctx

	// Cloudflare without a token or service.
	if _, err := e.svc.Zones(ctx); fbCode(t, err) != "cf_token_missing" {
		t.Fatalf("zones: %v", err)
	}
	if _, err := e.svc.CreateDomain(ctx, model.DomainCreate{Name: "cf.example", Backend: model.BackendCloudflareWorker}); err == nil {
		t.Fatal("cloudflare domain created without a service")
	}

	// Validation.
	if _, err := e.svc.CreateDomain(ctx, model.DomainCreate{Name: "nope", Backend: model.BackendNativeSMTP}); fbCode(t, err) != "invalid" {
		t.Fatalf("bad name: %v", err)
	}
	if _, err := e.svc.CreateDomain(ctx, model.DomainCreate{Name: "mail.example", Backend: "pigeon"}); fbCode(t, err) != "invalid" {
		t.Fatalf("bad backend: %v", err)
	}
	if _, err := e.svc.CreateDomain(ctx, model.DomainCreate{Name: "mail.example", Backend: model.BackendNativeSMTP, CatchAll: "maybe"}); fbCode(t, err) != "invalid" {
		t.Fatalf("bad catch_all: %v", err)
	}

	created, err := e.svc.CreateDomain(ctx, model.DomainCreate{Name: "Mail.Example", Backend: model.BackendNativeSMTP, CatchAll: model.CatchAllAutoCreate})
	if err != nil {
		t.Fatal(err)
	}
	d := created.Domain
	if d.Name != "mail.example" || d.ReplyDomain != "mail.example" || d.Backend != model.BackendNativeSMTP || d.CatchAll != model.CatchAllAutoCreate {
		t.Fatalf("domain view %+v", d)
	}
	if d.DKIMSelector != "veil1" || created.DKIMRecord == nil || created.DKIMRecord.Name != "veil1._domainkey.mail.example" || !strings.HasPrefix(created.DKIMRecord.Value, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("dkim %+v %+v", d, created.DKIMRecord)
	}
	if created.WorkerSecret != "" {
		t.Fatal("native domain returned a worker secret")
	}
	if !d.Caps.Inbox || d.Caps.MaxAliases != 0 || d.CFRulesLimit != 0 {
		t.Fatalf("caps %+v limit %d", d.Caps, d.CFRulesLimit)
	}
	// The private key is stored S class and decrypts with the right AAD.
	row, err := store.GetDomain(ctx, e.st.DB, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	der, err := e.v.DecS("domain", d.ID, "dkim_priv_senc", row.DKIMPrivSenc)
	if err != nil {
		t.Fatalf("dkim key decrypt: %v", err)
	}
	if _, err := native.ParsePrivateKey(der); err != nil {
		t.Fatalf("dkim key parse: %v", err)
	}

	// Duplicate.
	if _, err := e.svc.CreateDomain(ctx, model.DomainCreate{Name: "mail.example", Backend: model.BackendNativeSMTP}); fbCode(t, err) != "domain_exists" {
		t.Fatalf("duplicate: %v", err)
	}

	// Lists and gets.
	list, err := e.svc.Domains(ctx)
	if err != nil || len(list) != 1 || list[0].ID != d.ID {
		t.Fatalf("list %v %v", list, err)
	}
	if _, err := e.svc.Domain(ctx, "nope"); fbCode(t, err) != "not_found" {
		t.Fatalf("get missing: %v", err)
	}

	// Updates.
	re := "^shop-"
	upd, err := e.svc.UpdateDomain(ctx, d.ID, model.DomainPatch{CatchAllRegex: &re})
	if err != nil || upd.CatchAllRegex != re {
		t.Fatalf("regex update: %+v %v", upd, err)
	}
	bad := "("
	if _, err := e.svc.UpdateDomain(ctx, d.ID, model.DomainPatch{CatchAllRegex: &bad}); fbCode(t, err) != "invalid" {
		t.Fatalf("bad regex: %v", err)
	}
	cf := model.BackendCloudflareWorker
	if _, err := e.svc.UpdateDomain(ctx, d.ID, model.DomainPatch{Backend: &cf}); fbCode(t, err) != "invalid" {
		t.Fatalf("family switch: %v", err)
	}
	reply := "Reply.Example"
	upd, err = e.svc.UpdateDomain(ctx, d.ID, model.DomainPatch{ReplyDomain: &reply})
	if err != nil || upd.ReplyDomain != "reply.example" {
		t.Fatalf("reply domain: %+v %v", upd, err)
	}

	// DNS checks run against the stub resolver (everything missing) and stamp
	// the row.
	checks, err := e.svc.DNS(ctx, d.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) == 0 || checks[0].Check != "mx" {
		t.Fatalf("checks %+v", checks)
	}
	for _, c := range checks {
		if c.OK {
			t.Fatalf("check %s passed against an empty resolver", c.Check)
		}
	}
	row, _ = store.GetDomain(ctx, e.st.DB, d.ID)
	if row.DNSCheckedAt == 0 || row.DNSOK {
		t.Fatalf("dns stamp %+v", row)
	}
	if _, err := e.svc.DNS(ctx, "nope", false); fbCode(t, err) != "not_found" {
		t.Fatalf("dns missing: %v", err)
	}

	// Reconcile on native reports routable aliases.
	rep, err := e.svc.Reconcile(ctx, d.ID)
	if err != nil || rep.Managed != 0 || rep.Unmanaged == nil || rep.Missing == nil {
		t.Fatalf("reconcile %+v %v", rep, err)
	}

	// Worker routes refuse a native domain.
	if _, err := e.svc.Worker(ctx, d.ID); fbCode(t, err) != "not_worker_mode" {
		t.Fatalf("worker: %v", err)
	}
	if _, err := e.svc.RotateWorkerSecret(ctx, d.ID); fbCode(t, err) != "not_worker_mode" {
		t.Fatalf("rotate: %v", err)
	}

	// Delete blocked by an alias, then allowed.
	dest, err := e.svc.CreateDestination(ctx, model.DestinationEmail, "me@example.com")
	if err != nil {
		t.Fatal(err)
	}
	fbInsertAlias(t, e.st, d.ID, dest.ID, "shop@mail.example")
	if err := e.svc.DeleteDomain(ctx, d.ID); fbCode(t, err) != "aliases_exist" {
		t.Fatalf("delete with alias: %v", err)
	}
	if err := e.svc.DeleteDestination(ctx, dest.ID); fbCode(t, err) != "in_use" {
		t.Fatalf("delete destination in use: %v", err)
	}
	if _, err := e.st.DB.ExecContext(ctx, `DELETE FROM alias`); err != nil {
		t.Fatal(err)
	}
	// The default_domain_id setting goes with the row; another value stays.
	if err := store.SetSetting(ctx, e.st.DB, model.SettingDefaultDomainID, d.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteDomain(ctx, d.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok, _ := store.GetSetting(ctx, e.st.DB, model.SettingDefaultDomainID); ok {
		t.Fatal("default_domain_id still names the deleted domain")
	}
	if err := store.SetSetting(ctx, e.st.DB, model.SettingDefaultDomainID, "otherdomain"); err != nil {
		t.Fatal(err)
	}
	d2, err := e.svc.CreateDomain(ctx, model.DomainCreate{Name: "second.example", Backend: model.BackendNativeSMTP})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteDomain(ctx, d2.Domain.ID); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := store.GetSetting(ctx, e.st.DB, model.SettingDefaultDomainID); !ok || v != "otherdomain" {
		t.Fatalf("unrelated default_domain_id touched: %q %v", v, ok)
	}
	if err := e.svc.DeleteDomain(ctx, d.ID); fbCode(t, err) != "not_found" {
		t.Fatalf("delete twice: %v", err)
	}
}

// fbInsertAlias writes an identity and an alias row directly.
func fbInsertAlias(t *testing.T, st *store.Store, domainID, destID, address string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().Unix()
	idn := &model.Identity{ID: ids.New(), LabelEnc: []byte{1}, SitesEnc: []byte{1}, CreatedAt: now, UpdatedAt: now}
	if err := store.InsertIdentity(ctx, st.DB, idn); err != nil {
		t.Fatal(err)
	}
	a := &model.Alias{ID: ids.New(), IdentityID: idn.ID, DomainID: domainID, LocalPart: strings.Split(address, "@")[0], Address: address,
		Format: model.AliasFormatCustom, Status: model.AliasActive, Policy: model.PolicyUnrestricted, Forward: true, KeepCopy: true, AllowExtensions: true,
		DestinationID: destID, CreatedAt: now, UpdatedAt: now}
	if err := store.InsertAlias(ctx, st.DB, a); err != nil {
		t.Fatal(err)
	}
}

var fbCodeRe = regexp.MustCompile(`Your verification code: (\d{6})`)

func TestBackendServiceDestinations(t *testing.T) {
	e := fbNewService(t)
	ctx := e.ctx

	// Before any domain exists the destination is created but no code can
	// be mailed.
	early, err := e.svc.CreateDestination(ctx, model.DestinationEmail, "Early@Example.com")
	if err != nil {
		t.Fatal(err)
	}
	if early.Address != "early@example.com" || !early.IsDefault || early.VerifiedAt != 0 {
		t.Fatalf("early %+v", early)
	}
	if len(e.queue.items) != 0 {
		t.Fatalf("code mailed without a domain: %+v", e.queue.items)
	}
	if err := e.svc.ResendDestination(ctx, early.ID); fbCode(t, err) != "no_domain" {
		t.Fatalf("resend without domain: %v", err)
	}
	if _, err := e.svc.CreateDestination(ctx, model.DestinationPhone, "+15550100"); fbCode(t, err) != "not_implemented" {
		t.Fatalf("phone: %v", err)
	}
	if _, err := e.svc.CreateDestination(ctx, "fax", "x@y.io"); fbCode(t, err) != "invalid" {
		t.Fatalf("kind: %v", err)
	}
	if _, err := e.svc.CreateDestination(ctx, model.DestinationEmail, "not an address"); fbCode(t, err) != "invalid" {
		t.Fatalf("address: %v", err)
	}
	if _, err := e.svc.CreateDestination(ctx, model.DestinationEmail, "EARLY@example.com"); fbCode(t, err) != "destination_exists" {
		t.Fatalf("duplicate: %v", err)
	}

	if _, err := e.svc.CreateDomain(ctx, model.DomainCreate{Name: "mail.example", Backend: model.BackendNativeSMTP}); err != nil {
		t.Fatal(err)
	}

	// Second destination: not default, code mailed through the outbox.
	dest, err := e.svc.CreateDestination(ctx, model.DestinationEmail, "me@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if dest.IsDefault {
		t.Fatal("second destination became default")
	}
	if len(e.queue.items) != 1 {
		t.Fatalf("queue %d items", len(e.queue.items))
	}
	it := e.queue.items[0]
	if it.Kind != model.OutboxVerify || it.DestinationID != dest.ID || it.Envelope.From != "noreply@mail.example" || len(it.Envelope.To) != 1 || it.Envelope.To[0] != "me@example.com" || !it.Sign {
		t.Fatalf("item %+v", it)
	}
	m := fbCodeRe.FindSubmatch(it.Raw)
	if m == nil {
		t.Fatalf("no code in %s", it.Raw)
	}
	code := string(m[1])
	if !strings.Contains(string(it.Raw), "Subject: Your veil verification code is "+code) {
		t.Fatalf("subject missing code: %s", it.Raw)
	}

	// Wrong code: 422 with attempts counted; right code verifies.
	wrong := "000000"
	if wrong == code {
		wrong = "000001"
	}
	if _, err := e.svc.VerifyDestination(ctx, dest.ID, wrong); fbCode(t, err) != "code_invalid" {
		t.Fatalf("wrong code: %v", err)
	}
	row, _ := store.GetDestination(ctx, e.st.DB, dest.ID)
	if row.VerifyAttempts != 1 {
		t.Fatalf("attempts %d after a wrong code (the increment must survive)", row.VerifyAttempts)
	}
	verified, err := e.svc.VerifyDestination(ctx, dest.ID, code)
	if err != nil || verified.VerifiedAt == 0 {
		t.Fatalf("verify: %+v %v", verified, err)
	}
	if _, err := e.svc.VerifyDestination(ctx, dest.ID, code); fbCode(t, err) != "already_verified" {
		t.Fatalf("verify twice: %v", err)
	}
	if err := e.svc.ResendDestination(ctx, dest.ID); fbCode(t, err) != "already_verified" {
		t.Fatalf("resend verified: %v", err)
	}
	if _, err := e.svc.VerifyDestination(ctx, "nope", code); fbCode(t, err) != "not_found" {
		t.Fatalf("verify missing: %v", err)
	}

	// Default: unverified refused, verified accepted and exclusive.
	if _, err := e.svc.SetDefaultDestination(ctx, early.ID); fbCode(t, err) != "destination_unverified" {
		t.Fatalf("default unverified: %v", err)
	}
	def, err := e.svc.SetDefaultDestination(ctx, dest.ID)
	if err != nil || !def.IsDefault {
		t.Fatalf("default: %+v %v", def, err)
	}
	list, _ := e.svc.Destinations(ctx)
	defaults := 0
	for _, d := range list {
		if d.IsDefault {
			defaults++
		}
	}
	if len(list) != 2 || defaults != 1 || list[0].ID != dest.ID {
		t.Fatalf("list %+v", list)
	}

	// Resend: the code is rate limited to 3 sends per hour per address.
	e.queue.items = nil
	for i := 0; i < 3; i++ {
		if err := e.svc.ResendDestination(ctx, early.ID); err != nil {
			t.Fatalf("resend %d: %v", i, err)
		}
	}
	err = e.svc.ResendDestination(ctx, early.ID)
	if fbCode(t, err) != "rate_limited" {
		t.Fatalf("fourth resend: %v", err)
	}
	var me *model.Error
	errors.As(err, &me)
	if me.RetryAfter <= 0 {
		t.Fatalf("rate limit without Retry-After: %+v", me)
	}
	if len(e.queue.items) != 3 {
		t.Fatalf("queue %d after resends", len(e.queue.items))
	}
	// The latest code wins.
	latest := string(fbCodeRe.FindSubmatch(e.queue.items[2].Raw)[1])
	if v2, err := e.svc.VerifyDestination(ctx, early.ID, latest); err != nil || v2.VerifiedAt == 0 {
		t.Fatalf("verify latest: %+v %v", v2, err)
	}

	// Burn after five wrong attempts on a fresh destination.
	third, err := e.svc.CreateDestination(ctx, model.DestinationEmail, "third@example.com")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := e.svc.VerifyDestination(ctx, third.ID, "999999"); fbCode(t, err) != "code_invalid" {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := e.svc.VerifyDestination(ctx, third.ID, "999999"); fbCode(t, err) != "code_burned" {
		t.Fatalf("fifth attempt: %v", err)
	}
	if _, err := e.svc.VerifyDestination(ctx, third.ID, "999999"); fbCode(t, err) != "code_burned" {
		t.Fatalf("after burn: %v", err)
	}

	// Health: a destination with bounces is cleared by the hook or the store.
	if _, _, err := store.RecordDestinationHardBounce(ctx, e.st.DB, dest.ID, time.Now().Unix(), 1); err != nil {
		t.Fatal(err)
	}
	row, _ = store.GetDestination(ctx, e.st.DB, dest.ID)
	if row.UnhealthyAt == 0 {
		t.Fatalf("destination not unhealthy: %+v", row)
	}
	if err := e.svc.MarkDestinationHealthy(ctx, dest.ID); err != nil {
		t.Fatal(err)
	}
	row, _ = store.GetDestination(ctx, e.st.DB, dest.ID)
	if row.UnhealthyAt != 0 || row.HardBounces != 0 {
		t.Fatalf("still unhealthy: %+v", row)
	}
	called := ""
	e.svc.o.Healthy = func(_ context.Context, id string) error { called = id; return nil }
	if err := e.svc.MarkDestinationHealthy(ctx, dest.ID); err != nil || called != dest.ID {
		t.Fatalf("hook: %q %v", called, err)
	}
	if err := e.svc.MarkDestinationHealthy(ctx, "nope"); fbCode(t, err) != "not_found" {
		t.Fatalf("heal missing: %v", err)
	}

	// Delete. The default_destination_id setting named the deleted row, so
	// it moves to the remaining verified is_default destination (dest).
	if err := store.SetSetting(ctx, e.st.DB, model.SettingDefaultDestinationID, third.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteDestination(ctx, third.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteDestination(ctx, third.ID); fbCode(t, err) != "not_found" {
		t.Fatalf("delete twice: %v", err)
	}
	if v, ok, _ := store.GetSetting(ctx, e.st.DB, model.SettingDefaultDestinationID); !ok || v != dest.ID {
		t.Fatalf("default_destination_id after delete: %q %v (want %s)", v, ok, dest.ID)
	}
	// Without an is_default survivor the setting is simply cleared.
	if _, err := e.st.DB.ExecContext(ctx, `UPDATE destination SET is_default = 0`); err != nil {
		t.Fatal(err)
	}
	fourth, err := e.svc.CreateDestination(ctx, model.DestinationEmail, "fourth@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, e.st.DB, model.SettingDefaultDestinationID, fourth.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteDestination(ctx, fourth.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := store.GetSetting(ctx, e.st.DB, model.SettingDefaultDestinationID); ok {
		t.Fatal("default_destination_id still names a deleted destination")
	}

	// An outbox failure is reported by resend but does not block create.
	e.queue.err = errors.New("relay down")
	fourth, err = e.svc.CreateDestination(ctx, model.DestinationEmail, "fourth@example.com")
	if err != nil {
		t.Fatalf("create with failing outbox: %v", err)
	}
	if err := e.svc.ResendDestination(ctx, fourth.ID); err == nil || !strings.Contains(err.Error(), "relay down") {
		t.Fatalf("resend with failing outbox: %v", err)
	}

	// Without an outbox nothing is issued.
	e.svc.o.Outbox = nil
	e.queue.err = nil
	fifth, err := e.svc.CreateDestination(ctx, model.DestinationEmail, "fifth@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.VerifyDestination(ctx, fifth.ID, "123456"); fbCode(t, err) != "code_missing" {
		t.Fatalf("verify without code: %v", err)
	}
}

func TestCFErrorMapping(t *testing.T) {
	err := cfError(&cloudflare.APIError{Status: 429, RetryAfter: 90 * time.Second})
	var me *model.Error
	if !errors.As(err, &me) || me.Status != 429 || me.RetryAfter != 90 {
		t.Fatalf("429 mapping: %v", err)
	}
	if cfError(cloudflare.ErrTokenMissing) != cloudflare.ErrTokenMissing {
		t.Fatal("model errors must pass through")
	}
	plain := errors.New("boom")
	if cfError(plain) != plain {
		t.Fatal("plain errors must pass through")
	}
	// A rejected or malformed token is a 409 the CLI and UI can explain,
	// not an internal error.
	for _, ae := range []*cloudflare.APIError{
		{Status: 401, Errors: []cloudflare.Message{{Code: 10000, Message: "Authentication error"}}},
		{Status: 403, Errors: []cloudflare.Message{{Code: 9109, Message: "Invalid access token"}}},
		{Status: 400, Errors: []cloudflare.Message{{Code: 6003, Message: "Invalid request headers"}}},
	} {
		err := cfError(ae)
		if !errors.As(err, &me) || me.Status != 409 || me.Code != "cf_token_invalid" || !strings.Contains(me.Message, ae.Errors[0].Message) {
			t.Fatalf("token error %d: %v", ae.Status, err)
		}
	}
	if err := cfError(&cloudflare.APIError{Status: 500, Errors: []cloudflare.Message{{Code: 1000, Message: "oops"}}}); !errors.As(err, &me) || me.Status != 502 || me.Code != "cf_error" || !strings.Contains(me.Message, "oops") {
		t.Fatalf("other API error: %v", err)
	}
	if err := cfError(&cloudflare.APIError{Status: 404}); !errors.As(err, &me) || me.Status != 404 {
		t.Fatalf("404: %v", err)
	}
}

func TestPickZone(t *testing.T) {
	zones := []model.Zone{{ZoneID: "a", Name: "example.com"}, {ZoneID: "b", Name: "mail.example.com"}, {ZoneID: "c", Name: "other.net"}}
	if z, ok := pickZone(zones, "x.mail.example.com"); !ok || z.ZoneID != "b" {
		t.Fatalf("closest parent: %+v %v", z, ok)
	}
	if z, ok := pickZone(zones, "example.com"); !ok || z.ZoneID != "a" {
		t.Fatalf("exact: %+v %v", z, ok)
	}
	if _, ok := pickZone(zones, "nothing.org"); ok {
		t.Fatal("unrelated zone matched")
	}
}
