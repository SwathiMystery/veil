package native

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/dns"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

type testHasher struct{ key []byte }

func (h testHasher) HMAC(data []byte) []byte {
	m := hmac.New(sha256.New, h.key)
	m.Write(data)
	return m.Sum(nil)
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(context.Background(), filepath.Join(t.TempDir(), store.DBFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestGenerateDKIM(t *testing.T) {
	k, err := GenerateDKIM("")
	if err != nil {
		t.Fatal(err)
	}
	if k.Selector != "veil1" {
		t.Fatalf("selector %q", k.Selector)
	}
	priv, err := ParsePrivateKey(k.PrivateDER)
	if err != nil {
		t.Fatal(err)
	}
	if priv.N.BitLen() != DKIMBits {
		t.Fatalf("bits %d", priv.N.BitLen())
	}
	if !strings.HasPrefix(k.PublicTXT, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("txt %q", k.PublicTXT)
	}
	// The p= value is the PKIX encoding of the same public key.
	tags := dns.ParseTags(k.PublicTXT)
	der, err := base64.StdEncoding.DecodeString(tags["p"])
	if err != nil {
		t.Fatal(err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	pub := pubAny.(*rsa.PublicKey)
	if pub.N.Cmp(priv.N) != 0 {
		t.Fatal("public key does not match private key")
	}
	// Sign and verify once to prove the pair is usable.
	digest := sha256.Sum256([]byte("hello"))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatal(err)
	}
	if k.RecordName("Example.com") != "veil1._domainkey.example.com" {
		t.Fatalf("record name %q", k.RecordName("Example.com"))
	}
	if _, err := GenerateDKIM("bad selector"); err == nil {
		t.Fatal("invalid selector accepted")
	}
	for cur, want := range map[string]string{"veil1": "veil2", "veil9": "veil10", "": "veil1", "custom": "veil1", "veil0": "veil1"} {
		if got := NextSelector(cur); got != want {
			t.Errorf("NextSelector(%q) = %q want %q", cur, got, want)
		}
	}
	if _, err := ParsePrivateKey([]byte{1, 2, 3}); err == nil {
		t.Fatal("garbage key parsed")
	}
}

func TestVerifierFlow(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	now := time.Unix(1_700_000_000, 0)
	v := NewVerifier(testHasher{key: []byte("k")})
	v.Now = func() time.Time { return now }

	d := &model.Destination{ID: "d1", Kind: model.DestinationEmail, Address: "me@example.org"}
	if err := store.InsertDestination(ctx, st.DB, d); err != nil {
		t.Fatal(err)
	}
	if err := v.Check(ctx, st.DB, d, "123456"); !errors.Is(err, ErrNoCode) {
		t.Fatalf("no code: %v", err)
	}

	code, exp, err := v.Issue(ctx, st.DB, "d1")
	if err != nil || len(code) != CodeDigits || exp != now.Add(CodeTTL).Unix() {
		t.Fatalf("issue: %v %q %d", err, code, exp)
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			t.Fatalf("non digit in code %q", code)
		}
	}
	d, _ = store.GetDestination(ctx, st.DB, "d1")

	// Four wrong attempts, each reporting remaining attempts.
	wrong := "000000"
	if wrong == code {
		wrong = "000001"
	}
	for i := 1; i <= 4; i++ {
		err := v.Check(ctx, st.DB, d, wrong)
		var me *model.Error
		if !errors.As(err, &me) || me.Code != "code_invalid" || me.Status != 422 || me.Fields["code"] == "" {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if !strings.Contains(me.Message, string(rune('0'+CodeAttempts-i))+" attempts left") {
			t.Fatalf("attempt %d message %q", i, me.Message)
		}
	}
	// Fifth burns the code even when right afterwards.
	if err := v.Check(ctx, st.DB, d, wrong); !errors.Is(err, ErrCodeBurned) {
		t.Fatalf("burn: %v", err)
	}
	d, _ = store.GetDestination(ctx, st.DB, "d1")
	if d.VerifyCodeHMAC != nil {
		t.Fatal("code not burned in store")
	}
	if err := v.Check(ctx, st.DB, d, code); !errors.Is(err, ErrCodeBurned) {
		t.Fatalf("after burn: %v", err)
	}

	// New code, expiry.
	code, _, err = v.Issue(ctx, st.DB, "d1")
	if err != nil {
		t.Fatal(err)
	}
	d, _ = store.GetDestination(ctx, st.DB, "d1")
	if d.VerifyAttempts != 0 {
		t.Fatal("attempts not reset")
	}
	now = now.Add(CodeTTL + time.Second)
	if err := v.Check(ctx, st.DB, d, code); !errors.Is(err, ErrCodeExpired) {
		t.Fatalf("expired: %v", err)
	}
	now = now.Add(-time.Minute)
	// Whitespace tolerated, success marks verified and clears the code.
	if err := v.Check(ctx, st.DB, d, " "+code+"\n"); err != nil {
		t.Fatalf("success: %v", err)
	}
	if d.VerifiedAt != now.Unix() {
		t.Fatalf("verified_at not set on struct: %+v", d)
	}
	d, _ = store.GetDestination(ctx, st.DB, "d1")
	if d.VerifiedAt != now.Unix() || d.VerifyCodeHMAC != nil || d.VerifyExpiresAt != 0 {
		t.Fatalf("store after success: %+v", d)
	}
	if err := v.Check(ctx, st.DB, d, code); !errors.Is(err, ErrAlreadyVerified) {
		t.Fatalf("already verified: %v", err)
	}
	if !IsCodeError(ErrCodeExpired) || IsCodeError(errors.New("x")) {
		t.Fatal("IsCodeError")
	}

	msg := string(VerifyMessage("noreply@alias.example", "me@example.org", "123456\r\nX-Injected: 1", now, "abc@alias.example"))
	if strings.Contains(msg, "\r\nX-Injected") || !strings.Contains(msg, "Subject: Your veil verification code is 123456X-Injected: 1\r\n") {
		t.Fatalf("message:\n%s", msg)
	}
	if !strings.Contains(msg, "\r\n\r\nSomeone asked") || !strings.Contains(msg, "Message-ID: <abc@alias.example>") {
		t.Fatalf("message structure:\n%s", msg)
	}
}

func TestBackendChecksAndReconcile(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	stub := dns.NewStub()
	stub.MXs["example.com"] = []*net.MX{{Host: "mx.example.com.", Pref: 10}}
	stub.TXTs["example.com"] = []string{"v=spf1 include:spf.mtasv.net mx -all"}
	stub.TXTs["veil1._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=AAAA"}
	stub.TXTs["_dmarc.example.com"] = []string{"v=DMARC1; p=quarantine"}
	stub.IPs["mx.example.com"] = []net.IPAddr{{IP: net.ParseIP("203.0.113.9")}}
	stub.PTRs["203.0.113.9"] = []string{"other.example.net."}

	egress := Egress{Mode: dns.EgressRelay, RelayHost: "smtp.postmarkapp.com:587", RelayInclude: "spf.mtasv.net"}
	b, err := New(Options{Store: st, Prober: dns.NewProber(stub, time.Second, -1), SMTPHostname: "MX.example.com",
		Egress: func(context.Context) (Egress, error) { return egress, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if c := b.Caps(); !c.Inbox || !c.ReverseAlias || !c.Policy || !c.CatchAll || c.MaxAliases != 0 {
		t.Fatalf("caps %+v", c)
	}

	dom := &model.Domain{ID: "dom1", Name: "example.com", Backend: model.BackendNativeSMTP, DKIMSelector: "veil1", DKIMPubTXT: "v=DKIM1; k=rsa; p=AAAA"}
	if err := store.InsertDomain(ctx, st.DB, dom); err != nil {
		t.Fatal(err)
	}
	checks, err := b.DNSChecks(ctx, dom)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	byName := map[string]bool{}
	for _, c := range checks {
		names = append(names, c.Name)
		byName[c.Name] = c.OK
	}
	if strings.Join(names, ",") != "mx,spf,dkim,dmarc,ptr" {
		t.Fatalf("check order %v", names)
	}
	if !byName["mx"] || !byName["spf"] || !byName["dkim"] || !byName["dmarc"] || byName["ptr"] {
		t.Fatalf("check results %+v", checks)
	}
	req, _ := b.Required(ctx)
	if !dns.AllOK(checks, req) {
		t.Fatal("relay mode: ptr advisory, dns_ok should be true")
	}
	egress.Mode = dns.EgressDirect
	req, _ = b.Required(ctx)
	checks, _ = b.DNSChecks(ctx, dom)
	if dns.AllOK(checks, req) {
		t.Fatal("direct mode: failing ptr must fail dns_ok")
	}
	// Direct mode expects "mx" SPF; the published relay include record still covers it.
	for _, c := range checks {
		if c.Name == "spf" && (!c.OK || c.Expected != "v=spf1 mx -all") {
			t.Fatalf("direct spf %+v", c)
		}
	}

	// No key yet: dkim row explains.
	dom2 := &model.Domain{ID: "dom2", Name: "nokey.example", Backend: model.BackendNativeSMTP}
	checks, _ = b.DNSChecks(ctx, dom2)
	for _, c := range checks {
		if c.Name == "dkim" && (c.OK || !strings.Contains(c.Help, "dkim keygen")) {
			t.Fatalf("dkim without key %+v", c)
		}
	}

	// Missing smtp_hostname.
	b2, _ := New(Options{Store: st, Prober: dns.NewProber(stub, time.Second, -1),
		Egress: func(context.Context) (Egress, error) { return egress, nil }})
	checks, _ = b2.DNSChecks(ctx, dom)
	if checks[0].Name != "mx" || checks[0].OK || !strings.Contains(checks[0].Found, "not configured") {
		t.Fatalf("missing hostname %+v", checks[0])
	}
	if checks[len(checks)-1].Name == "ptr" {
		t.Fatal("ptr without hostname")
	}

	recs, err := b.Records(ctx, dom)
	if err != nil || len(recs) < 4 {
		t.Fatalf("records %v %+v", err, recs)
	}

	// Reconcile counts routable aliases.
	if err := store.InsertDestination(ctx, st.DB, &model.Destination{ID: "d1", Kind: "email", Address: "me@example.org"}); err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	for i, status := range []string{"active", "disabled", "deleted"} {
		id := string(rune('a' + i))
		if _, err := st.DB.ExecContext(ctx, `INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at) VALUES (?, X'00', X'00', ?, ?)`, "i"+id, now, now); err != nil {
			t.Fatal(err)
		}
		if _, err := st.DB.ExecContext(ctx, `INSERT INTO alias (id, identity_id, domain_id, local_part, address, format, status, destination_id, created_at, updated_at)
			VALUES (?,?,?,?,?,'words',?,?,?,?)`, "al"+id, "i"+id, "dom1", id, id+"@example.com", status, "d1", now, now); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := b.Reconcile(ctx, dom)
	if err != nil || rep.Managed != 2 || len(rep.Unmanaged) != 0 || len(rep.Missing) != 0 || rep.Repaired != 0 {
		t.Fatalf("reconcile %v %+v", err, rep)
	}

	// Alias methods are side-effect free.
	if ref, err := b.CreateAlias(ctx, &model.Alias{ID: "x"}, nil); err != nil || ref != "" {
		t.Fatal(err)
	}
	if _, err := b.CreateAlias(ctx, nil, nil); err == nil {
		t.Fatal("nil alias")
	}
	if err := b.UpdateAlias(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteAlias(ctx, nil, true); err != nil {
		t.Fatal(err)
	}
	if ref, err := b.AddDestination(ctx, nil); err != nil || ref != "" {
		t.Fatal(err)
	}
	ok, err := b.DestinationVerified(ctx, &model.Destination{VerifiedAt: 5})
	if err != nil || !ok {
		t.Fatal("verified")
	}
	ok, _ = b.DestinationVerified(ctx, &model.Destination{})
	if ok {
		t.Fatal("unverified")
	}
}

func TestSettingsEgress(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	read := SettingsEgress(st)
	e, err := read(ctx)
	if err != nil || e.Mode != dns.EgressNone || e.RelayInclude != "" {
		t.Fatalf("defaults %v %+v", err, e)
	}
	for k, v := range map[string]string{model.SettingEgressMode: "relay", model.SettingRelayHost: "smtp.sendgrid.net:587"} {
		if _, err := st.DB.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, ?)`, k, v); err != nil {
			t.Fatal(err)
		}
	}
	e, _ = read(ctx)
	if e.Mode != "relay" || e.RelayInclude != "sendgrid.net" {
		t.Fatalf("relay %+v", e)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, ?)`, SettingRelaySPFInclude, "spf.custom.example"); err != nil {
		t.Fatal(err)
	}
	e, _ = read(ctx)
	if e.RelayInclude != "spf.custom.example" {
		t.Fatalf("override %+v", e)
	}
	if _, err := New(Options{}); err == nil {
		t.Fatal("store required")
	}
	_ = PublicIP()
}
