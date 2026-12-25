package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/httpapi"
)

func testFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":     {Data: []byte("<!doctype html><title>veil</title><script src=\"/app/app.js?v=__BUILD__\"></script>")},
		"app.js":         {Data: []byte("console.log('app')")},
		"app.css":        {Data: []byte("body{}")},
		"views/inbox.js": {Data: []byte("export {}")},
		".hidden.js":     {Data: []byte("nope")},
		"img/logo.svg":   {Data: []byte("<svg/>")},
	}
}

func newHandler(t *testing.T) *Handler {
	t.Helper()
	h, err := New(Options{Assets: testFS(), Build: "v9"})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func get(t *testing.T, h http.Handler, target string, hdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("nil assets accepted")
	}
	if _, err := New(Options{Assets: fstest.MapFS{"app.js": {Data: []byte("x")}}}); err == nil {
		t.Error("missing index.html accepted")
	}
	h, err := New(Options{Assets: testFS()})
	if err != nil {
		t.Fatal(err)
	}
	if h.Build() != DefaultBuild() || h.Build() == "" {
		t.Errorf("default build %q", h.Build())
	}
}

func TestIndexAndSPARoutes(t *testing.T) {
	h := newHandler(t)
	for _, p := range []string{"/", "/setup", "/unlock", "/identities", "/inbox/abc"} {
		rec := get(t, h, p)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status %d", p, rec.Code)
			continue
		}
		body := rec.Body.String()
		if !strings.Contains(body, "/app/app.js?v=v9") {
			t.Errorf("%s: build token not replaced: %s", p, body)
		}
		if strings.Contains(body, BuildToken) {
			t.Errorf("%s: token left in page", p)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Errorf("%s: content type %q", p, ct)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: missing nosniff", p)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: cache %q", p, rec.Header().Get("Cache-Control"))
		}
	}
	rec := get(t, h, "/index.html")
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/" {
		t.Errorf("/index.html: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	etag := get(t, h, "/").Header().Get("ETag")
	if etag == "" {
		t.Fatal("no etag on index")
	}
	if rec := get(t, h, "/", "If-None-Match", etag); rec.Code != http.StatusNotModified {
		t.Errorf("conditional index: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodHead, "/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD /: %d body %d", rec.Code, rec.Body.Len())
	}
}

func TestNotFoundPaths(t *testing.T) {
	h := newHandler(t)
	for _, p := range []string{"/v1/whatever", "/view/abc", "/ingress/cloudflare", "/hooks/twilio/sms", "/s/share", "/favicon.ico", "/robots.txt", "/app", "/api/x"} {
		rec := get(t, h, p)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, rec.Code)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: missing nosniff on 404", p)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") == "" {
		t.Errorf("POST /: %d", rec.Code)
	}
}

func TestAssets(t *testing.T) {
	h := newHandler(t)
	rec := get(t, h, "/app/app.js?v=v9")
	if rec.Code != http.StatusOK || rec.Body.String() != "console.log('app')" {
		t.Fatalf("app.js: %d %q", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
		t.Errorf("versioned cache %q", cc)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/javascript; charset=utf-8" {
		t.Errorf("js content type %q", ct)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing nosniff on asset")
	}
	rec = get(t, h, "/app/app.css")
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("unversioned cache %q", cc)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/css; charset=utf-8" {
		t.Errorf("css content type %q", ct)
	}
	rec = get(t, h, "/app/views/inbox.js?v=1")
	if rec.Code != http.StatusOK {
		t.Errorf("nested asset %d", rec.Code)
	}
	if ct := get(t, h, "/app/img/logo.svg").Header().Get("Content-Type"); ct != "image/svg+xml" {
		t.Errorf("svg content type %q", ct)
	}
	etag := get(t, h, "/app/app.js").Header().Get("ETag")
	if rec := get(t, h, "/app/app.js", "If-None-Match", etag); rec.Code != http.StatusNotModified {
		t.Errorf("conditional asset %d", rec.Code)
	}
	for _, p := range []string{"/app/", "/app/views/", "/app/views", "/app/missing.js", "/app/.hidden.js", "/app/index.html", "/app/../index.html", "/app/%2e%2e/index.html", "/app/views/../../etc/passwd", "/app/index.html/", "/app/sub/../app.js", "/app//app.js"} {
		rec := get(t, h, p)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404 (body %q)", p, rec.Code, rec.Body.String())
		}
	}
}

func TestRegisterWithAPI(t *testing.T) {
	h := newHandler(t)
	httpapi.Register(h)
	srv := httpapi.New(config.Defaults(), httpapi.Deps{})
	for _, c := range []struct {
		path string
		code int
		body string
	}{
		{"/", http.StatusOK, "<!doctype html>"},
		{"/unlock", http.StatusOK, "<!doctype html>"},
		{"/app/app.css?v=v9", http.StatusOK, "body{}"},
		{"/v1/health", http.StatusOK, `"ok":true`},
		{"/v1/nope", http.StatusNotFound, `"not_found"`},
		{"/nope.txt", http.StatusNotFound, "not found"},
		{"/identities", http.StatusNotFound, "not found"},
		{"/index.html", http.StatusMovedPermanently, ""},
	} {
		rec := get(t, srv, c.path)
		if rec.Code != c.code {
			t.Errorf("%s: %d, want %d", c.path, rec.Code, c.code)
		}
		b, _ := io.ReadAll(rec.Body)
		if !strings.Contains(string(b), c.body) {
			t.Errorf("%s: body %q lacks %q", c.path, b, c.body)
		}
	}
}

func TestAssetCache(t *testing.T) {
	live := testFS()
	cached := testFS()
	hLive, err := New(Options{Assets: live, Build: "v9"})
	if err != nil {
		t.Fatal(err)
	}
	hCached, err := New(Options{Assets: cached, Build: "v9", Cache: true})
	if err != nil {
		t.Fatal(err)
	}
	if hLive.Cached() || !hCached.Cached() {
		t.Fatalf("cached flags live=%v cached=%v", hLive.Cached(), hCached.Cached())
	}
	oldTag := get(t, hCached, "/app/app.js").Header().Get("ETag")
	if oldTag == "" || oldTag != etagFor([]byte("console.log('app')")) {
		t.Fatalf("cached etag %q", oldTag)
	}
	// Edit the files behind both handlers. The live one must pick up the
	// change, the cached one must keep serving the table built in New.
	live["app.js"].Data = []byte("console.log('edited')")
	cached["app.js"].Data = []byte("console.log('edited')")
	live["views/new.js"] = &fstest.MapFile{Data: []byte("export {}")}
	cached["views/new.js"] = &fstest.MapFile{Data: []byte("export {}")}
	if rec := get(t, hLive, "/app/app.js"); rec.Body.String() != "console.log('edited')" {
		t.Errorf("live handler did not pick up the edit: %q", rec.Body.String())
	}
	if rec := get(t, hLive, "/app/views/new.js"); rec.Code != http.StatusOK {
		t.Errorf("live handler new file: %d", rec.Code)
	}
	rec := get(t, hCached, "/app/app.js")
	if rec.Body.String() != "console.log('app')" || rec.Header().Get("ETag") != oldTag {
		t.Errorf("cached handler served %q etag %q", rec.Body.String(), rec.Header().Get("ETag"))
	}
	if rec := get(t, hCached, "/app/views/new.js"); rec.Code != http.StatusNotFound {
		t.Errorf("cached handler file outside the table: %d, want 404", rec.Code)
	}
	if rec := get(t, hCached, "/app/app.js", "If-None-Match", oldTag); rec.Code != http.StatusNotModified {
		t.Errorf("cached conditional: %d", rec.Code)
	}
	for _, p := range []string{"/app/.hidden.js", "/app/index.html", "/app/views/", "/app/views", "/app/missing.js"} {
		if rec := get(t, hCached, p); rec.Code != http.StatusNotFound {
			t.Errorf("cached %s: %d, want 404", p, rec.Code)
		}
	}
	if rec := get(t, hCached, "/app/img/logo.svg?v=v9"); rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/svg+xml" || rec.Header().Get("Cache-Control") != cacheImmutable {
		t.Errorf("cached nested asset: %d %q %q", rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"))
	}
	if rec := get(t, hCached, "/app/app.js"); rec.Header().Get("Last-Modified") != "" {
		t.Errorf("unexpected Last-Modified %q", rec.Header().Get("Last-Modified"))
	}
	if len(hCached.cache) != 4 {
		t.Errorf("table has %d entries, want 4 (index and hidden left out): %v", len(hCached.cache), hCached.cache)
	}
}
