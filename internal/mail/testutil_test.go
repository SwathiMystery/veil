package mail

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"flag"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mailauth "github.com/SwathiMystery/veil/internal/mail/auth"
	"github.com/SwathiMystery/veil/internal/mail/dkim"
)

var update = flag.Bool("update", false, "rewrite golden files")

// fixture reads testdata/eml/<name> and normalizes line endings to CRLF.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "eml", name))
	if err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return crlf(b)
}

func crlf(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
}

// golden compares got with testdata/eml/<name> and rewrites it with -update.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", "eml", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden %s missing (run with -update): %v", name, err)
	}
	if !bytes.Equal(crlf(want), got) {
		t.Errorf("golden %s differs\n--- want ---\n%s\n--- got ---\n%s", name, want, got)
	}
}

var fixedNow = time.Date(2025, 12, 6, 9, 30, 0, 0, time.UTC)

// testKeys holds one generated DKIM key per domain plus a resolver stub.
type testKeys struct {
	keys map[string]*rsa.PrivateKey
	txt  map[string][]string
}

func newTestKeys(t *testing.T, domains ...string) *testKeys {
	t.Helper()
	tk := &testKeys{keys: map[string]*rsa.PrivateKey{}, txt: map[string][]string{}}
	for _, d := range domains {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		tk.keys[d] = key
		tk.txt["test._domainkey."+d] = []string{"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)}
		tk.txt["_dmarc."+d] = []string{"v=DMARC1; p=reject; adkim=r"}
	}
	return tk
}

func (tk *testKeys) lookup(name string) ([]string, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if v, ok := tk.txt[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (tk *testKeys) sign(t *testing.T, domain string, raw []byte) []byte {
	t.Helper()
	out, err := dkim.Sign(raw, domain, "test", tk.keys[domain])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (tk *testKeys) verifier() *mailauth.Verifier {
	return &mailauth.Verifier{LookupTXT: tk.lookup}
}

// msg builds a small CRLF message from header lines and a body.
func msg(headers []string, body string) []byte {
	return []byte(strings.Join(headers, "\r\n") + "\r\n\r\n" + strings.ReplaceAll(body, "\n", "\r\n"))
}
