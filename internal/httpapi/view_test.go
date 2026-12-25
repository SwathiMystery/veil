package httpapi

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/vault"
)

func TestViewTokenCheck(t *testing.T) {
	v, _ := fbUnlockedVault(t)
	now := time.Now()
	exp := now.Add(viewTokenTTL).Unix()
	tok := MakeViewToken(v, "m1", exp)
	cases := []struct {
		name  string
		id    string
		token string
		at    time.Time
		want  bool
	}{
		{"valid", "m1", tok, now, true},
		{"padded base64", "m1", tok + "==", now, true},
		{"expired", "m1", tok, now.Add(viewTokenTTL + time.Second), false},
		{"other message", "m2", tok, now, false},
		{"tampered", "m1", tok[:len(tok)-2] + "zz", now, false},
		{"garbage", "m1", "not-a-token", now, false},
		{"empty", "m1", "", now, false},
		{"past expiry minted", "m1", MakeViewToken(v, "m1", now.Add(-time.Minute).Unix()), now, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := CheckViewToken(v, c.id, c.token, c.at); got != c.want {
				t.Fatalf("got %v want %v", got, c.want)
			}
		})
	}
	if CheckViewToken(nil, "m1", tok, now) {
		t.Fatal("nil vault accepted a token")
	}
	// A different service key never validates the token.
	other, _ := vault.New(vault.Options{ServiceKey: []byte("0123456789abcdef0123456789abcdef")})
	if CheckViewToken(other, "m1", tok, now) {
		t.Fatal("token accepted under another key")
	}
}

func TestRewriteCIDs(t *testing.T) {
	in := []byte(`<img src="cid:logo@x"><div style="background:url(cid:<bg@x>)"></div><a href='cid:a b'>x</a> plain cid: not-a-ref`)
	out := string(RewriteCIDs(in, "m1", "tok+en"))
	for _, want := range []string{
		`src="/view/m1/cid/logo@x?t=tok%2Ben"`,
		`url(/view/m1/cid/bg@x?t=tok%2Ben)`,
		`href='/view/m1/cid/a`,
		`plain cid: not-a-ref`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "cid:logo") {
		t.Fatalf("cid reference left in place: %s", out)
	}
}

func TestViewRoutes(t *testing.T) {
	v, _ := fbUnlockedVault(t)
	m := &fbMail{}
	h := New(config.Defaults(), Deps{Vault: v, Mail: m})
	exp := time.Now().Add(viewTokenTTL).Unix()
	tok := MakeViewToken(v, "m1", exp)
	get := func(path string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		return rr
	}

	t.Run("html", func(t *testing.T) {
		rr := get("/view/m1?t=" + tok)
		if rr.Code != 200 {
			t.Fatalf("status %d %s", rr.Code, rr.Body.String())
		}
		if got := rr.Header().Get("Content-Security-Policy"); got != viewCSP {
			t.Fatalf("csp %q", got)
		}
		if !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("content type %q", rr.Header().Get("Content-Type"))
		}
		if rr.Header().Get("X-Frame-Options") != "SAMEORIGIN" {
			t.Fatalf("frame options %q (the app iframe must be allowed)", rr.Header().Get("X-Frame-Options"))
		}
		if rr.Header().Get("X-Content-Type-Options") != "nosniff" || rr.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("headers %v", rr.Header())
		}
		if !strings.Contains(rr.Body.String(), `src="/view/m1/cid/logo@x?t=`) || strings.Contains(rr.Body.String(), "cid:logo") {
			t.Fatalf("cid not rewritten: %s", rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), "<p>hi</p>") {
			t.Fatalf("html altered: %s", rr.Body.String())
		}
	})
	t.Run("remote images", func(t *testing.T) {
		rr := get("/view/m1?t=" + tok + "&remote=1")
		if rr.Code != 200 || rr.Header().Get("Content-Security-Policy") != viewCSPRemote {
			t.Fatalf("%d csp %q", rr.Code, rr.Header().Get("Content-Security-Policy"))
		}
		if !strings.Contains(viewCSPRemote, "img-src data: cid: 'self' https:") {
			t.Fatal("remote CSP must add https: to img-src")
		}
	})
	t.Run("bad token", func(t *testing.T) {
		for _, p := range []string{"/view/m1", "/view/m1?t=nope", "/view/m2?t=" + tok, "/view/m1/cid/logo@x?t=bad", "/view/m1/att/1"} {
			rr := get(p)
			if rr.Code != 403 {
				t.Fatalf("%s: status %d", p, rr.Code)
			}
			if !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/plain") {
				t.Fatalf("%s: content type %q", p, rr.Header().Get("Content-Type"))
			}
		}
		if m.calls != nil {
			for _, c := range m.calls {
				if strings.HasPrefix(c, "body:m2") {
					t.Fatal("body loaded for a message the token does not cover")
				}
			}
		}
	})
	t.Run("missing message", func(t *testing.T) {
		rr := get("/view/missing?t=" + MakeViewToken(v, "missing", exp))
		if rr.Code != 404 {
			t.Fatalf("status %d", rr.Code)
		}
	})
	t.Run("no html part", func(t *testing.T) {
		m2 := &fbMail{body: &model.MessageBody{Parts: []model.MessagePart{{N: 1, ContentType: "application/octet-stream", Data: []byte{1}}}}}
		h2 := New(config.Defaults(), Deps{Vault: v, Mail: m2})
		rr := httptest.NewRecorder()
		h2.ServeHTTP(rr, httptest.NewRequest("GET", "/view/m1?t="+tok, nil))
		if rr.Code != 404 {
			t.Fatalf("status %d", rr.Code)
		}
		rr = httptest.NewRecorder()
		h2.ServeHTTP(rr, httptest.NewRequest("GET", "/view/m1/att/1?t="+tok, nil))
		if rr.Code != 200 || rr.Header().Get("Content-Disposition") != `attachment; filename=attachment-1` {
			t.Fatalf("nameless attachment: %d %q", rr.Code, rr.Header().Get("Content-Disposition"))
		}
	})
	t.Run("locked vault", func(t *testing.T) {
		m3 := &fbMail{err: vault.ErrLocked}
		h3 := New(config.Defaults(), Deps{Vault: v, Mail: m3})
		rr := httptest.NewRecorder()
		h3.ServeHTTP(rr, httptest.NewRequest("GET", "/view/m1?t="+tok, nil))
		if rr.Code != 423 {
			t.Fatalf("status %d", rr.Code)
		}
	})
	t.Run("cid", func(t *testing.T) {
		rr := get("/view/m1/cid/logo@x?t=" + tok)
		if rr.Code != 200 || rr.Body.String() != "PNG" {
			t.Fatalf("status %d body %q", rr.Code, rr.Body.String())
		}
		if rr.Header().Get("Content-Type") != "image/png" || rr.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("headers %v", rr.Header())
		}
		if rr.Header().Get("Content-Security-Policy") != attachmentCSP {
			t.Fatalf("csp %q", rr.Header().Get("Content-Security-Policy"))
		}
		// Angle brackets in the request are tolerated.
		if rr := get("/view/m1/cid/%3Clogo@x%3E?t=" + tok); rr.Code != 200 {
			t.Fatalf("bracketed cid: %d", rr.Code)
		}
		if rr := get("/view/m1/cid/nothing?t=" + tok); rr.Code != 404 {
			t.Fatalf("unknown cid: %d", rr.Code)
		}
	})
	t.Run("attachment", func(t *testing.T) {
		rr := get("/view/m1/att/2?t=" + tok)
		if rr.Code != 200 || rr.Body.String() != "%PDF" {
			t.Fatalf("status %d body %q", rr.Code, rr.Body.String())
		}
		if cd := rr.Header().Get("Content-Disposition"); cd != `attachment; filename="report (final).pdf"` {
			t.Fatalf("disposition %q", cd)
		}
		if rr.Header().Get("Content-Type") != "application/pdf" || rr.Header().Get("X-Content-Type-Options") != "nosniff" || rr.Header().Get("Content-Security-Policy") != "sandbox" {
			t.Fatalf("headers %v", rr.Header())
		}
		for _, p := range []string{"/view/m1/att/9?t=" + tok, "/view/m1/att/x?t=" + tok, "/view/m1/att/0?t=" + tok} {
			if rr := get(p); rr.Code != 404 {
				t.Fatalf("%s: %d", p, rr.Code)
			}
		}
	})
	t.Run("not configured", func(t *testing.T) {
		h4 := New(config.Defaults(), Deps{Vault: v})
		rr := httptest.NewRecorder()
		h4.ServeHTTP(rr, httptest.NewRequest("GET", "/view/m1?t="+tok, nil))
		if rr.Code != 503 {
			t.Fatalf("status %d", rr.Code)
		}
	})
}

// TestViewBodyCache checks that one page render (HTML plus inline parts)
// decodes the message once, that concurrent cid requests share that load,
// that errors are not kept, and that locking the vault flushes the cache.
func TestViewBodyCache(t *testing.T) {
	v, _ := fbUnlockedVault(t)
	m := &fbMail{}
	h := New(config.Defaults(), Deps{Vault: v, Mail: m})
	exp := time.Now().Add(viewTokenTTL).Unix()
	tok := MakeViewToken(v, "m1", exp)
	get := func(path string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		return rr
	}
	bodyCalls := func() int {
		n := 0
		for _, c := range m.calls {
			if c == "body:m1" {
				n++
			}
		}
		return n
	}
	if rr := get("/view/m1?t=" + tok); rr.Code != 200 {
		t.Fatalf("html: %d", rr.Code)
	}
	for i := 0; i < 3; i++ {
		if rr := get("/view/m1/cid/logo@x?t=" + tok); rr.Code != 200 || rr.Body.String() != "PNG" {
			t.Fatalf("cid %d: %d %q", i, rr.Code, rr.Body.String())
		}
	}
	if rr := get("/view/m1/att/1?t=" + tok); rr.Code != 200 {
		t.Fatalf("att: %d", rr.Code)
	}
	if n := bodyCalls(); n != 1 {
		t.Fatalf("body decoded %d times for one render", n)
	}
	// An error is not cached: a missing message is looked up each time.
	mtok := MakeViewToken(v, "missing", exp)
	get("/view/missing?t=" + mtok)
	get("/view/missing?t=" + mtok)
	if n := 0; true {
		for _, c := range m.calls {
			if c == "body:missing" {
				n++
			}
		}
		if n != 2 {
			t.Fatalf("missing looked up %d times", n)
		}
	}
	// Locking the vault drops the decoded bodies.
	v.Lock()
	get("/view/m1?t=" + tok)
	if n := bodyCalls(); n != 2 {
		t.Fatalf("locked vault served a cached body (%d loads)", n)
	}

	// Single flight: concurrent loads of the same id share one call.
	c := newBodyCache()
	var loads atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	load := func(ctx context.Context, id string) (*model.MessageBody, error) {
		if loads.Add(1) == 1 {
			close(started)
		}
		<-release
		return &model.MessageBody{HTML: []byte(id)}, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := c.get(context.Background(), "x", load, false)
			if err != nil || string(b.HTML) != "x" {
				t.Errorf("get: %v %v", b, err)
			}
		}()
	}
	<-started
	close(release)
	wg.Wait()
	if loads.Load() != 1 {
		t.Fatalf("concurrent requests loaded %d times", loads.Load())
	}
	// Bounds: a body above the byte cap is served but not kept, and the
	// entry count is capped with the oldest evicted first.
	big := func(ctx context.Context, id string) (*model.MessageBody, error) {
		return &model.MessageBody{HTML: make([]byte, bodyCacheMaxBytes+1)}, nil
	}
	if _, err := c.get(context.Background(), "big", big, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.entries["big"]; ok {
		t.Fatal("oversized body kept")
	}
	small := func(ctx context.Context, id string) (*model.MessageBody, error) {
		return &model.MessageBody{HTML: []byte(id)}, nil
	}
	for i := 0; i < bodyCacheMaxEntries+2; i++ {
		c.get(context.Background(), fmt.Sprint("s", i), small, false)
	}
	if len(c.entries) != bodyCacheMaxEntries {
		t.Fatalf("entries %d", len(c.entries))
	}
	if _, ok := c.entries["x"]; ok {
		t.Fatal("oldest entry survived eviction")
	}
	wantBytes := 0
	for _, e := range c.entries {
		wantBytes += e.size
	}
	if c.bytes != wantBytes {
		t.Fatalf("byte accounting %d want %d", c.bytes, wantBytes)
	}
}
