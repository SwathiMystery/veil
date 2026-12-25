package mailauth

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-msgauth/dkim"
)

type stub struct{ txt map[string][]string }

func nf() error { return &net.DNSError{Err: "no such host", IsNotFound: true} }

func (s *stub) lookup(name string) ([]string, error) {
	if v, ok := s.txt[strings.ToLower(strings.TrimSuffix(name, "."))]; ok {
		return v, nil
	}
	return nil, nf()
}

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func txtFor(k *rsa.PrivateKey) string {
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
}

func sign(t *testing.T, raw []byte, domain string, k *rsa.PrivateKey, can dkim.Canonicalization) []byte {
	t.Helper()
	var out bytes.Buffer
	err := dkim.Sign(&out, bytes.NewReader(raw), &dkim.SignOptions{Domain: domain, Selector: "s1", Signer: k, Hash: crypto.SHA256,
		HeaderCanonicalization: can, BodyCanonicalization: can, HeaderKeys: []string{"From", "To", "Subject", "Date"}})
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

var base = []byte("From: Owner <owner@mail.example.com>\r\nTo: x@alias.example\r\nSubject: hi\r\nDate: Sat, 06 Dec 2025 09:30:00 +0000\r\n\r\nbody\r\n")

func TestVerifyRelaxedAndSimple(t *testing.T) {
	k := newKey(t)
	s := &stub{txt: map[string][]string{
		"s1._domainkey.example.com": {txtFor(k)},
		"_dmarc.example.com":        {"v=DMARC1; p=quarantine; adkim=r"},
	}}
	v := NewVerifier(s.lookup)
	for _, can := range []dkim.Canonicalization{dkim.CanonicalizationRelaxed, dkim.CanonicalizationSimple} {
		raw := sign(t, base, "example.com", k, can)
		res := v.Verify(t.Context(), raw)
		if !res.Pass() || len(res.Signatures) != 1 || res.Signatures[0].Domain != "example.com" {
			t.Fatalf("%s: %+v", can, res)
		}
		if res.FromDomain != "mail.example.com" || res.DMARC != "pass" || res.DMARCPolicy != "quarantine" {
			t.Errorf("%s: from=%q dmarc=%q policy=%q", can, res.FromDomain, res.DMARC, res.DMARCPolicy)
		}
		if !res.PassAligned("mail.example.com", false) || res.PassAligned("mail.example.com", true) {
			t.Error("alignment: relaxed should pass, strict should fail for a subdomain From")
		}
		if got := res.Summary(); got != "dkim=pass header.d=example.com; dmarc=pass" {
			t.Errorf("summary = %q", got)
		}
		hdr := res.Header("mx.veil.example")
		if !strings.HasPrefix(hdr, "mx.veil.example; dkim=pass header.d=example.com") || !strings.Contains(hdr, "dmarc=pass") {
			t.Errorf("header = %q", hdr)
		}
	}
	// Tampered body fails but is reported, not errored.
	raw := sign(t, base, "example.com", k, dkim.CanonicalizationRelaxed)
	raw[len(raw)-3] = 'X'
	res := v.Verify(t.Context(), raw)
	if res.Pass() || res.Signatures[0].Result != "fail" || res.DMARC != "fail" {
		t.Errorf("tampered: %+v", res)
	}
	// Unsigned: dkim=none, dmarc=fail (record exists, nothing aligned).
	res = v.Verify(t.Context(), base)
	if len(res.Signatures) != 0 || res.Summary() != "dkim=none; dmarc=fail" {
		t.Errorf("unsigned: %+v %q", res, res.Summary())
	}
	// No DMARC record: none.
	delete(s.txt, "_dmarc.example.com")
	v = NewVerifier(s.lookup)
	if res := v.Verify(t.Context(), base); res.DMARC != "none" {
		t.Errorf("no record: dmarc=%q", res.DMARC)
	}
}

func TestVerifyCache(t *testing.T) {
	k := newKey(t)
	calls := 0
	lookup := func(name string) ([]string, error) {
		calls++
		if name == "s1._domainkey.example.com" {
			return []string{txtFor(k)}, nil
		}
		return nil, nf()
	}
	v := NewVerifier(lookup)
	raw := sign(t, base, "example.com", k, dkim.CanonicalizationRelaxed)
	v.Verify(t.Context(), raw)
	n := calls
	v.Verify(t.Context(), raw)
	if calls != n {
		t.Errorf("second verify did %d more lookups", calls-n)
	}
}

func TestAligned(t *testing.T) {
	cases := []struct {
		sig, from string
		strict    bool
		want      bool
	}{
		{"example.com", "example.com", true, true},
		{"example.com", "mail.example.com", false, true},
		{"example.com", "mail.example.com", true, false},
		{"mail.example.com", "example.com", false, true},
		{"example.co.uk", "mail.example.co.uk", false, true},
		{"other.co.uk", "example.co.uk", false, false},
		{"user.github.io", "other.github.io", false, false},
		{"", "example.com", false, false},
	}
	for _, c := range cases {
		if got := Aligned(c.sig, c.from, c.strict); got != c.want {
			t.Errorf("Aligned(%q,%q,%v) = %v", c.sig, c.from, c.strict, got)
		}
	}
	if OrgDomain("a.b.example.co.uk") != "example.co.uk" || OrgDomain("localhost") != "localhost" {
		t.Error("OrgDomain")
	}
}

func TestStripOurs(t *testing.T) {
	raw := "Authentication-Results: mx.veil.example; dkim=pass header.d=forged.example\r\n" +
		"Authentication-Results: MX.VEIL.EXAMPLE;\r\n dkim=pass\r\n" +
		"Authentication-Results: mx.other.example; spf=pass\r\n" +
		"Authentication-Results: smtp.veil.example; garbage without semicolon\r\n" +
		"From: a@b.example\r\n\r\n"
	h, err := textproto.ReadHeader(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if n := StripOurs(&h, "mx.veil.example", "smtp.veil.example"); n != 3 {
		t.Errorf("stripped %d", n)
	}
	left := h.Values("Authentication-Results")
	if len(left) != 1 || !strings.HasPrefix(left[0], "mx.other.example") {
		t.Errorf("left = %q", left)
	}
}

func TestCacheBounded(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	v := &Verifier{LookupTXT: func(string) ([]string, error) { return nil, nf() }, Now: func() time.Time { return now }}
	lookup := v.lookup(context.Background())
	for i := 0; i < MaxCacheEntries; i++ {
		lookup("s" + strconv.Itoa(i) + "._domainkey.spam.example")
	}
	if v.CacheLen() != MaxCacheEntries {
		t.Fatalf("cache = %d", v.CacheLen())
	}
	// Past the TTL every entry is stale: the next insert sweeps them all.
	now = now.Add(DefaultCacheTTL + time.Minute)
	lookup("fresh._domainkey.spam.example")
	if v.CacheLen() != 1 {
		t.Errorf("cache after sweep = %d, want 1", v.CacheLen())
	}
	// Live entries past the cap: the oldest go, the cache never exceeds the cap.
	for i := 0; i < 3*MaxCacheEntries; i++ {
		now = now.Add(time.Millisecond)
		lookup("t" + strconv.Itoa(i) + "._domainkey.spam.example")
		if n := v.CacheLen(); n > MaxCacheEntries {
			t.Fatalf("cache grew to %d", n)
		}
	}
	if _, ok := func() (cacheEntry, bool) {
		v.mu.Lock()
		defer v.mu.Unlock()
		e, ok := v.cache["t0._domainkey.spam.example"]
		return e, ok
	}(); ok {
		t.Error("oldest live entry survived eviction")
	}
}

func TestPassAlignedCovering(t *testing.T) {
	k := newKey(t)
	s := &stub{txt: map[string][]string{"s1._domainkey.example.com": {txtFor(k)}}}
	v := &Verifier{LookupTXT: s.lookup}
	res := v.Verify(context.Background(), sign(t, base, "example.com", k, dkim.CanonicalizationRelaxed))
	if !res.PassAlignedCovering("mail.example.com", false, "To", "Subject") {
		t.Error("To and Subject are signed")
	}
	if res.PassAlignedCovering("mail.example.com", false, "Cc") {
		t.Error("Cc is not signed")
	}
	if len(res.Signatures) != 1 || !res.Signatures[0].Covers("from") || res.Signatures[0].Covers("Cc") {
		t.Errorf("signature = %+v", res.Signatures)
	}
}
