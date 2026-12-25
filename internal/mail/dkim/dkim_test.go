package dkim

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	msgdkim "github.com/emersion/go-msgauth/dkim"

	"github.com/SwathiMystery/veil/internal/model"
)

type fakeKM struct{ t *testing.T }

// DecS "decrypts" by stripping a fixed prefix so the test needs no vault.
func (f fakeKM) DecS(table, id, col string, blob []byte) ([]byte, error) {
	if table != "domain" || col != "dkim_priv_senc" || id != "dom1" {
		f.t.Fatalf("unexpected AAD %s/%s/%s", table, id, col)
	}
	return bytes.TrimPrefix(blob, []byte("ENC:")), nil
}

// testKey is the PKCS#1 DER and TXT record of a fresh RSA-2048 key, built
// the way internal/backend/native publishes keys.
func testKey(t *testing.T) ([]byte, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return x509.MarshalPKCS1PrivateKey(k), "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)
}

func TestGenerateSignVerify(t *testing.T) {
	der, txt := testKey(t)
	key, err := ParsePrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	if key.N.BitLen() != 2048 {
		t.Errorf("bits = %d", key.N.BitLen())
	}
	if _, err := ParsePrivateKey([]byte("junk")); err == nil {
		t.Error("junk key parsed")
	}
	raw := []byte("From: shop@alias.example\r\nTo: jane@store.example\r\nSubject: hi\r\nDate: Sat, 06 Dec 2025 09:30:00 +0000\r\nMessage-ID: <x@alias.example>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nhello\r\n")
	dom := &model.Domain{ID: "dom1", Name: "alias.example", ReplyDomain: "alias.example", DKIMSelector: "veil1", DKIMPrivSenc: append([]byte("ENC:"), der...)}
	signed, err := SignForDomain(context.Background(), fakeKM{t}, dom, raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(signed, []byte("DKIM-Signature:")) || !bytes.HasSuffix(signed, raw) {
		t.Fatalf("signed =\n%s", signed)
	}
	sig := string(signed[:bytes.Index(signed, raw)])
	for _, want := range []string{"d=alias.example", "s=veil1", "c=relaxed/relaxed", "a=rsa-sha256", "h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type"} {
		if !strings.Contains(sig, want) {
			t.Errorf("signature lacks %s:\n%s", want, sig)
		}
	}
	lookup := func(name string) ([]string, error) {
		if name == "veil1._domainkey.alias.example" {
			return []string{txt}, nil
		}
		return nil, &notFound{}
	}
	vs, err := msgdkim.VerifyWithOptions(bytes.NewReader(signed), &msgdkim.VerifyOptions{LookupTXT: lookup})
	if err != nil || len(vs) != 1 || vs[0].Err != nil || vs[0].Domain != "alias.example" {
		t.Fatalf("verify: %v %+v", err, vs)
	}
	// Missing key material.
	if _, err := SignForDomain(context.Background(), fakeKM{t}, &model.Domain{ID: "dom1", Name: "x"}, raw); err != ErrNoKey {
		t.Errorf("no key: %v", err)
	}
	if d, err := SigningDomain(dom, "shop@alias.example"); err != nil || d != "alias.example" {
		t.Errorf("SigningDomain = %q %v", d, err)
	}
	if _, err := SigningDomain(dom, "shop@other.example"); err == nil {
		t.Error("foreign From accepted")
	}
}

type notFound struct{}

func (*notFound) Error() string   { return "not found" }
func (*notFound) Timeout() bool   { return false }
func (*notFound) Temporary() bool { return false }
