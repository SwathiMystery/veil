package dns

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/model"
)

func TestRelayInclude(t *testing.T) {
	cases := []struct {
		host, override, wantInc, wantProv string
	}{
		{"smtp.postmarkapp.com:587", "", "spf.mtasv.net", "postmark"},
		{"email-smtp.eu-west-1.amazonaws.com", "", "amazonses.com", "ses"},
		{"email-smtp.us-east-1.amazonaws.com:465", "", "amazonses.com", "ses"},
		{"smtp.eu.mailgun.org", "", "mailgun.org", "mailgun"},
		{"smtp.fastmail.com", "", "spf.messagingengine.com", "fastmail"},
		{"smtp-relay.gmail.com:587", "", "_spf.google.com", "gmail"},
		{"smtp.resend.com", "", "amazonses.com", "resend"},
		{"smtp-relay.brevo.com", "", "spf.brevo.com", "brevo"},
		{"smtp-relay.sendinblue.com", "", "spf.brevo.com", "brevo"},
		{"smtp.sendgrid.net", "", "sendgrid.net", "sendgrid"},
		{"mail.example.net", "", "", ""},
		{"", "", "", ""},
		{"mail.example.net", "include:spf.example.net", "spf.example.net", "custom"},
		{"mail.example.net", "SPF.example.net", "spf.example.net", "custom"},
		{"mail.example.net", "postmark", "spf.mtasv.net", "postmark"},
		{"[2001:db8::1]:587", "", "", ""},
	}
	for _, c := range cases {
		inc, prov := RelayInclude(c.host, c.override)
		if inc != c.wantInc || prov != c.wantProv {
			t.Errorf("RelayInclude(%q,%q) = %q,%q want %q,%q", c.host, c.override, inc, prov, c.wantInc, c.wantProv)
		}
	}
	if len(Relays()) < 8 {
		t.Fatalf("relay table too short: %d", len(Relays()))
	}
}

func TestSPFBuilders(t *testing.T) {
	cases := []struct {
		name string
		spec Spec
		want string
	}{
		{"native direct", Spec{Name: "example.com", Backend: model.BackendNativeSMTP, Egress: EgressDirect, ServerIP: "203.0.113.5"}, "v=spf1 mx ip4:203.0.113.5 -all"},
		{"native direct no ip", Spec{Name: "example.com", Backend: model.BackendNativeSMTP, Egress: EgressDirect}, "v=spf1 mx -all"},
		{"native none", Spec{Name: "example.com", Backend: model.BackendNativeSMTP, Egress: EgressNone}, "v=spf1 mx -all"},
		{"native relay", Spec{Name: "example.com", Backend: model.BackendNativeSMTP, Egress: EgressRelay, RelayInclude: "spf.mtasv.net"}, "v=spf1 include:spf.mtasv.net mx -all"},
		{"cf rules none", Spec{Name: "example.com", Backend: model.BackendCloudflareRules, Egress: EgressNone}, "v=spf1 include:_spf.mx.cloudflare.net ~all"},
		{"cf worker relay", Spec{Name: "example.com", Backend: model.BackendCloudflareWorker, Egress: EgressRelay, RelayInclude: "sendgrid.net"}, "v=spf1 include:_spf.mx.cloudflare.net include:sendgrid.net ~all"},
		{"cf worker direct", Spec{Name: "example.com", Backend: model.BackendCloudflareWorker, Egress: EgressDirect, ServerIP: "203.0.113.5"}, "v=spf1 include:_spf.mx.cloudflare.net ip4:203.0.113.5 ~all"},
		{"cf worker direct v6", Spec{Name: "example.com", Backend: model.BackendCloudflareWorker, Egress: EgressDirect, ServerIP: "2001:db8::1"}, "v=spf1 include:_spf.mx.cloudflare.net ip6:2001:db8::1 ~all"},
	}
	for _, c := range cases {
		if got := SPF(c.spec); got != c.want {
			t.Errorf("%s: SPF = %q want %q", c.name, got, c.want)
		}
	}
	if DMARC("Example.COM.") != "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com; adkim=r; aspf=r" {
		t.Fatalf("DMARC: %q", DMARC("Example.COM."))
	}
	if DKIMName("", "example.com") != "veil1._domainkey.example.com" || DKIMName("veil2", "example.com") != "veil2._domainkey.example.com" {
		t.Fatal("DKIMName")
	}
}

func TestRecords(t *testing.T) {
	native := Records(Spec{Name: "example.com", Backend: model.BackendNativeSMTP, SMTPHostname: "mx.example.com", ServerIP: "203.0.113.5",
		Egress: EgressDirect, DKIMSelector: "veil1", DKIMPubTXT: "v=DKIM1; k=rsa; p=AAAA"})
	byType := map[string][]Record{}
	for _, r := range native {
		byType[r.Type+":"+r.Check] = append(byType[r.Type+":"+r.Check], r)
	}
	if mx := byType["MX:mx"]; len(mx) != 1 || mx[0].Value != "mx.example.com" || mx[0].Priority != 10 || mx[0].Name != "example.com" {
		t.Fatalf("native MX: %+v", mx)
	}
	if a := byType["A:mx"]; len(a) != 1 || a[0].Name != "mx.example.com" || a[0].Value != "203.0.113.5" {
		t.Fatalf("native A: %+v", a)
	}
	if spf := byType["TXT:spf"]; len(spf) != 1 || spf[0].Value != "v=spf1 mx ip4:203.0.113.5 -all" {
		t.Fatalf("native SPF: %+v", spf)
	}
	if d := byType["TXT:dkim"]; len(d) != 1 || d[0].Name != "veil1._domainkey.example.com" || d[0].Value != "v=DKIM1; k=rsa; p=AAAA" {
		t.Fatalf("native DKIM: %+v", d)
	}
	if d := byType["TXT:dmarc"]; len(d) != 1 || d[0].Name != "_dmarc.example.com" {
		t.Fatalf("native DMARC: %+v", d)
	}
	if p := byType["PTR:ptr"]; len(p) != 1 || p[0].Name != "203.0.113.5" || p[0].Value != "mx.example.com" || !p[0].Required {
		t.Fatalf("native PTR: %+v", p)
	}

	relay := Records(Spec{Name: "example.com", Backend: model.BackendNativeSMTP, SMTPHostname: "mx.example.com", Egress: EgressRelay, RelayInclude: "spf.mtasv.net"})
	var ptr *Record
	for i := range relay {
		if relay[i].Check == CheckPTRName {
			ptr = &relay[i]
		}
		if relay[i].Type == "A" {
			t.Fatalf("no A record without a server ip: %+v", relay[i])
		}
	}
	if ptr == nil || ptr.Required || !strings.Contains(ptr.Name, "mx.example.com") {
		t.Fatalf("relay PTR is advisory with a placeholder name: %+v", ptr)
	}

	cf := Records(Spec{Name: "example.com", Backend: model.BackendCloudflareWorker, Egress: EgressRelay, RelayInclude: "sendgrid.net"})
	mxCount := 0
	for _, r := range cf {
		switch {
		case r.Type == "MX":
			mxCount++
			if !strings.HasSuffix(r.Value, CloudflareMXSuffix) {
				t.Fatalf("cf MX: %+v", r)
			}
		case r.Check == CheckSPFName:
			if r.Value != "v=spf1 include:_spf.mx.cloudflare.net include:sendgrid.net ~all" {
				t.Fatalf("cf SPF: %+v", r)
			}
		case r.Check == CheckPTRName, r.Check == CheckDKIMName:
			t.Fatalf("unexpected record for cloudflare without dkim: %+v", r)
		}
	}
	if mxCount != 3 {
		t.Fatalf("cf MX count %d", mxCount)
	}
}

func TestParseHelpers(t *testing.T) {
	tags := ParseTags("v=DKIM1; k=rsa;  p=MIIB AAA ; ")
	if tags["v"] != "DKIM1" || tags["k"] != "rsa" || tags["p"] != "MIIB AAA" {
		t.Fatalf("tags: %+v", tags)
	}
	if !SPFCovers("v=spf1 include:_spf.mx.cloudflare.net include:sendgrid.net ip4:1.2.3.4 ~all", "v=spf1 include:_spf.mx.cloudflare.net include:sendgrid.net ~all") {
		t.Fatal("superset should cover")
	}
	if SPFCovers("v=spf1 include:sendgrid.net ~all", "v=spf1 include:_spf.mx.cloudflare.net include:sendgrid.net ~all") {
		t.Fatal("missing include should not cover")
	}
	if SPFCovers("v=spf1 mx +all", "v=spf1 mx -all") {
		t.Fatal("+all must fail")
	}
	if SPFCovers("v=spf1 mx", "v=spf1 mx -all") {
		t.Fatal("no all must fail")
	}
	if !SPFCovers("v=spf1 MX -all", "v=spf1 mx ~all") {
		t.Fatal("case insensitive, either fail qualifier")
	}
}

func newProber(s *Stub) *Prober {
	return NewProber(s, time.Second, time.Minute)
}

func TestChecksAgainstStub(t *testing.T) {
	ctx := context.Background()
	s := NewStub()
	s.MXs["good.example"] = []*net.MX{{Host: "mx.good.example.", Pref: 10}}
	s.MXs["mixed.example"] = []*net.MX{{Host: "route1.mx.cloudflare.net.", Pref: 69}, {Host: "mail.other.example.", Pref: 5}}
	s.MXs["cf.example"] = []*net.MX{{Host: "route1.mx.cloudflare.net.", Pref: 69}, {Host: "route2.mx.cloudflare.net.", Pref: 45}, {Host: "route3.mx.cloudflare.net.", Pref: 4}}
	s.TXTs["good.example"] = []string{"google-site-verification=abc", "v=spf1 mx -all"}
	s.TXTs["double.example"] = []string{"v=spf1 mx -all", "v=spf1 include:x ~all"}
	s.TXTs["weak.example"] = []string{"v=spf1 mx ?all"}
	s.TXTs["veil1._domainkey.good.example"] = []string{"v=DKIM1; k=rsa; p=MIIB" + "AAAA" + "BBBB"}
	s.TXTs["veil1._domainkey.wrong.example"] = []string{"v=DKIM1; k=rsa; p=ZZZZ"}
	s.TXTs["_dmarc.good.example"] = []string{"v=DMARC1; p=reject; rua=mailto:x@good.example"}
	s.TXTs["_dmarc.bad.example"] = []string{"v=DMARC1; sp=none"}
	s.IPs["mx.good.example"] = []net.IPAddr{{IP: net.ParseIP("2001:db8::5")}, {IP: net.ParseIP("203.0.113.5")}}
	s.PTRs["203.0.113.5"] = []string{"mx.good.example."}
	s.PTRs["203.0.113.6"] = []string{"vps-123.hosting.example."}
	s.Err["broken.example"] = errors.New("servfail")
	p := newProber(s)

	// MX
	if c := CheckMX(ctx, p, "good.example", MXWant{Hosts: []string{"mx.good.example"}}); !c.OK || c.Found != "10 mx.good.example" || c.Help != "" {
		t.Fatalf("mx good: %+v", c)
	}
	if c := CheckMX(ctx, p, "cf.example", MXWant{Suffix: CloudflareMXSuffix}); !c.OK || !strings.HasPrefix(c.Found, "4 route3") {
		t.Fatalf("mx cf: %+v", c)
	}
	if c := CheckMX(ctx, p, "mixed.example", MXWant{Suffix: CloudflareMXSuffix}); c.OK || c.Help == "" {
		t.Fatalf("mx mixed must fail: %+v", c)
	}
	if c := CheckMX(ctx, p, "missing.example", MXWant{Hosts: []string{"x"}}); c.OK || c.Found != "none" {
		t.Fatalf("mx missing: %+v", c)
	}
	if c := CheckMX(ctx, p, "broken.example", MXWant{Hosts: []string{"x"}}); c.OK || !strings.Contains(c.Found, "servfail") {
		t.Fatalf("mx broken: %+v", c)
	}

	// SPF
	if c := CheckSPF(ctx, p, "good.example", "v=spf1 mx -all"); !c.OK || c.Found != "v=spf1 mx -all" {
		t.Fatalf("spf good: %+v", c)
	}
	if c := CheckSPF(ctx, p, "good.example", "v=spf1 mx include:spf.mtasv.net -all"); c.OK {
		t.Fatalf("spf missing include must fail: %+v", c)
	}
	if c := CheckSPF(ctx, p, "double.example", "v=spf1 mx -all"); c.OK || !strings.Contains(c.Help, "More than one") {
		t.Fatalf("spf double: %+v", c)
	}
	if c := CheckSPF(ctx, p, "weak.example", "v=spf1 mx -all"); c.OK {
		t.Fatalf("spf ?all: %+v", c)
	}
	if c := CheckSPF(ctx, p, "missing.example", "v=spf1 mx -all"); c.OK || c.Found != "none" {
		t.Fatalf("spf missing: %+v", c)
	}

	// DKIM
	want := "v=DKIM1; k=rsa; p=MIIBAAAABBBB"
	if c := CheckDKIM(ctx, p, "veil1", "good.example", want); !c.OK {
		t.Fatalf("dkim good: %+v", c)
	}
	if c := CheckDKIM(ctx, p, "veil1", "wrong.example", want); c.OK || !strings.Contains(c.Help, "differs") {
		t.Fatalf("dkim wrong: %+v", c)
	}
	if c := CheckDKIM(ctx, p, "veil1", "missing.example", want); c.OK || c.Found != "none" {
		t.Fatalf("dkim missing: %+v", c)
	}

	// DMARC
	if c := CheckDMARC(ctx, p, "good.example"); !c.OK {
		t.Fatalf("dmarc good: %+v", c)
	}
	if c := CheckDMARC(ctx, p, "bad.example"); c.OK || c.Found == "none" {
		t.Fatalf("dmarc bad: %+v", c)
	}
	if c := CheckDMARC(ctx, p, "missing.example"); c.OK || c.Found != "none" {
		t.Fatalf("dmarc missing: %+v", c)
	}

	// PTR: explicit ip, resolved ip (IPv4 preferred), mismatch, none.
	if c := CheckPTR(ctx, p, "203.0.113.5", "MX.good.example."); !c.OK {
		t.Fatalf("ptr explicit: %+v", c)
	}
	if c := CheckPTR(ctx, p, "", "mx.good.example"); !c.OK || !strings.Contains(c.Found, "203.0.113.5") {
		t.Fatalf("ptr resolved: %+v", c)
	}
	if c := CheckPTR(ctx, p, "203.0.113.6", "mx.good.example"); c.OK || !strings.Contains(c.Found, "vps-123") {
		t.Fatalf("ptr mismatch: %+v", c)
	}
	if c := CheckPTR(ctx, p, "203.0.113.7", "mx.good.example"); c.OK || !strings.HasPrefix(c.Found, "none") {
		t.Fatalf("ptr none: %+v", c)
	}
	if c := CheckPTR(ctx, p, "", "nohost.example"); c.OK || !strings.Contains(c.Found, "does not resolve") {
		t.Fatalf("ptr unresolved host: %+v", c)
	}
	if c := CheckPTR(ctx, p, "not-an-ip", "mx.good.example"); c.OK || !strings.Contains(c.Found, "invalid") {
		t.Fatalf("ptr invalid ip: %+v", c)
	}

}

func TestAllOK(t *testing.T) {
	checks := []backend.Check{{Name: "mx", OK: true}, {Name: "spf", OK: true}, {Name: "ptr", OK: false}}
	if !AllOK(checks, nil) {
		t.Fatal("ptr is advisory by default")
	}
	if AllOK(checks, []string{"mx", "ptr"}) {
		t.Fatal("ptr required must fail")
	}
	checks[1].OK = false
	if AllOK(checks, nil) {
		t.Fatal("failed spf must fail")
	}
	if !AllOK(checks, []string{"mx"}) {
		t.Fatal("only mx required")
	}
}

func TestProberCacheAndTimeout(t *testing.T) {
	ctx := context.Background()
	s := NewStub()
	s.MXs["a.example"] = []*net.MX{{Host: "mx.a.example.", Pref: 10}}
	now := time.Unix(1000, 0)
	p := NewProber(s, time.Second, time.Minute)
	p.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if _, err := p.MX(ctx, "A.example."); err != nil {
			t.Fatal(err)
		}
	}
	if s.Calls != 1 {
		t.Fatalf("cache miss: %d calls", s.Calls)
	}
	// Negative answers are cached too.
	for i := 0; i < 2; i++ {
		txts, err := p.TXT(ctx, "none.example")
		if err != nil || len(txts) != 0 {
			t.Fatalf("negative: %v %v", err, txts)
		}
	}
	if s.Calls != 2 {
		t.Fatalf("negative cache miss: %d calls", s.Calls)
	}
	// Errors are not cached.
	s.Err["err.example"] = errors.New("servfail")
	for i := 0; i < 2; i++ {
		if _, err := p.TXT(ctx, "err.example"); err == nil {
			t.Fatal("expected error")
		}
	}
	if s.Calls != 4 {
		t.Fatalf("error cached: %d calls", s.Calls)
	}
	// Expiry.
	now = now.Add(2 * time.Minute)
	if _, err := p.MX(ctx, "a.example"); err != nil {
		t.Fatal(err)
	}
	if s.Calls != 5 {
		t.Fatalf("ttl not honored: %d calls", s.Calls)
	}
	// Flush.
	p.Flush()
	if _, err := p.MX(ctx, "a.example"); err != nil {
		t.Fatal(err)
	}
	if s.Calls != 6 {
		t.Fatalf("flush not honored: %d calls", s.Calls)
	}
	// Disabled cache.
	p2 := NewProber(s, time.Second, -1)
	before := s.Calls
	_, _ = p2.MX(ctx, "a.example")
	_, _ = p2.MX(ctx, "a.example")
	if s.Calls != before+2 {
		t.Fatalf("disabled cache still cached: %d", s.Calls-before)
	}

	// Timeout: a resolver that blocks until the context ends.
	slow := &slowResolver{}
	p3 := NewProber(slow, 20*time.Millisecond, -1)
	start := time.Now()
	_, err := p3.TXT(ctx, "slow.example")
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout error: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("timeout not applied")
	}
}

type slowResolver struct{}

func (slowResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (slowResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (slowResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (slowResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
