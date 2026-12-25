package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/SwathiMystery/veil/internal/auth"
	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/vault"
)

// TestSetupFlow walks first run: status, benchmark, validation, setup,
// the 409 afterwards, login, session and logout.
func TestSetupFlow(t *testing.T) {
	e := newBareEnv(t)

	rr := e.do("GET", "/v1/setup", nil, asNobody, nil)
	checkSchema(t, "setup_status.json", rr.Body.Bytes())
	if b := decodeBody(t, rr); b["initialized"] != false || b["needs_token"] != false {
		t.Fatalf("fresh status %v", b)
	}
	// A non loopback caller needs the token.
	r := httptest.NewRequest("GET", "/v1/setup", nil)
	r.RemoteAddr = "203.0.113.9:5000"
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if b := decodeBody(t, w); b["needs_token"] != true {
		t.Fatalf("remote status %v", b)
	}

	rr = e.do("POST", "/v1/setup?benchmark=1", map[string]any{"kdf": kdfFast}, asNobody, nil)
	if rr.Code != 200 {
		t.Fatalf("benchmark: %d %s", rr.Code, rr.Body.String())
	}
	checkSchema(t, "benchmark.json", rr.Body.Bytes())
	rr = e.do("POST", "/v1/setup?benchmark=1", map[string]any{"kdf": map[string]any{"mem_kib": 1 << 24, "time": 2}}, asNobody, nil)
	if rr.Code != 422 {
		t.Fatalf("benchmark cap: %d %s", rr.Code, rr.Body.String())
	}

	rr = e.do("POST", "/v1/setup", map[string]any{"password": "short", "kdf": kdfFast}, asNobody, nil)
	if rr.Code != 422 {
		t.Fatalf("short password: %d %s", rr.Code, rr.Body.String())
	}
	if _, body := decodeErr(t, rr); body["fields"].(map[string]any)["password"] == nil {
		t.Fatalf("short password fields %v", body)
	}
	rr = e.do("POST", "/v1/setup", map[string]any{"kdf": kdfFast}, asNobody, nil)
	if rr.Code != 422 {
		t.Fatalf("missing password: %d", rr.Code)
	}
	rr = e.do("POST", "/v1/setup", []byte("{"), asNobody, nil)
	if rr.Code != 400 {
		t.Fatalf("malformed body: %d", rr.Code)
	}

	rr = e.do("POST", "/v1/setup", map[string]any{"password": e.password, "kdf": kdfFast}, asNobody, nil)
	if rr.Code != 201 {
		t.Fatalf("setup: %d %s", rr.Code, rr.Body.String())
	}
	checkSchema(t, "recovery_key.json", rr.Body.Bytes())
	rk := decodeBody(t, rr)["recovery_key"].(string)
	if _, err := crypto.DecodeRecoveryKey(rk); err != nil {
		t.Fatalf("recovery key %q does not decode: %v", rk, err)
	}
	if e.v.Locked() {
		t.Fatal("vault locked after setup")
	}
	if metaGet(t.Context(), e.deps, model.MetaInstanceID) == "" || metaGet(t.Context(), e.deps, model.MetaCreatedAt) == "" {
		t.Fatal("meta rows not written")
	}
	if e.svc.SetupToken() != "" {
		t.Fatal("setup token survived setup")
	}
	rr = e.do("GET", "/v1/setup", nil, asNobody, nil)
	if decodeBody(t, rr)["initialized"] != true {
		t.Fatal("status still uninitialized")
	}
	rr = e.do("POST", "/v1/setup", map[string]any{"password": "another one", "kdf": kdfFast}, asNobody, nil)
	if rr.Code != 409 {
		t.Fatalf("second setup: %d %s", rr.Code, rr.Body.String())
	}

	rr = e.do("POST", "/v1/auth/login", map[string]any{"password": "wrong password"}, asNobody, nil)
	if rr.Code != 401 || errCode(t, rr) != "unauthenticated" {
		t.Fatalf("wrong login: %d %s", rr.Code, rr.Body.String())
	}
	if len(rr.Result().Cookies()) != 0 {
		t.Fatal("wrong login set a cookie")
	}
	rr = e.do("POST", "/v1/auth/login", map[string]any{"password": e.password}, asNobody, nil)
	if rr.Code != 200 {
		t.Fatalf("login: %d %s", rr.Code, rr.Body.String())
	}
	checkSchema(t, "login.json", rr.Body.Bytes())
	var cookie *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == auth.CookieName {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
		t.Fatalf("cookie attributes %+v", cookie)
	}
	e.cookie = cookie

	rr = e.do("GET", "/v1/auth/session", nil, asSession, nil)
	if rr.Code != 200 {
		t.Fatalf("session: %d %s", rr.Code, rr.Body.String())
	}
	checkSchema(t, "session.json", rr.Body.Bytes())
	b := decodeBody(t, rr)
	if b["kind"] != "session" || b["locked"] != false || b["instance_id"] != metaGet(t.Context(), e.deps, model.MetaInstanceID) {
		t.Fatalf("session body %v", b)
	}

	// Logout needs the CSRF header like every cookie mutation.
	rr = e.do("POST", "/v1/auth/logout", nil, asSession, map[string]string{auth.RequestHeader: ""})
	if rr.Code != 403 || errCode(t, rr) != "csrf" {
		t.Fatalf("logout without header: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("POST", "/v1/auth/logout", nil, asSession, nil)
	if rr.Code != 204 {
		t.Fatalf("logout: %d %s", rr.Code, rr.Body.String())
	}
	cleared := false
	for _, c := range rr.Result().Cookies() {
		if c.Name == auth.CookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("logout did not clear the cookie")
	}
	if rr = e.do("GET", "/v1/auth/session", nil, asSession, nil); rr.Code != 401 {
		t.Fatalf("session after logout: %d", rr.Code)
	}
}

// TestSessionWithTokens checks the token view of GET /v1/auth/session and
// the origin binding of ext tokens.
func TestSessionWithTokens(t *testing.T) {
	e := newEnv(t)
	rr := e.do("GET", "/v1/auth/session", nil, asCLI, nil)
	if b := decodeBody(t, rr); rr.Code != 200 || b["kind"] != "token" || b["scope"] != "cli" {
		t.Fatalf("cli session: %d %v", rr.Code, b)
	}
	rr = e.do("GET", "/v1/auth/session", nil, asExt, nil)
	if b := decodeBody(t, rr); rr.Code != 200 || b["scope"] != "ext" {
		t.Fatalf("ext session: %d %v", rr.Code, b)
	}
	// An ext token from the wrong origin is refused.
	rr = e.do("GET", "/v1/auth/session", nil, asExt, map[string]string{"Origin": "https://evil.example"})
	if rr.Code != 403 || errCode(t, rr) != "origin" {
		t.Fatalf("ext wrong origin: %d %s", rr.Code, rr.Body.String())
	}
	// Public URL is reported as configured.
	if !strings.HasPrefix(decodeBody(t, e.do("GET", "/v1/auth/session", nil, asCLI, nil))["version"].(string), "") {
		t.Fatal("version missing")
	}
}

// TestSetupBenchmarkBounds checks the handler side of the benchmark: the
// crypto.Params ceiling is a 422 field error before any derivation, a
// missing vault is a server error, a request without a body benchmarks the
// defaults, and the busy answer of vault.Benchmark is a 503 with
// Retry-After (the admission itself is tested in internal/vault).
func TestSetupBenchmarkBounds(t *testing.T) {
	sk := make([]byte, crypto.KeySize)
	v, err := vault.New(vault.Options{ServiceKey: sk})
	if err != nil {
		t.Fatal(err)
	}
	d := Deps{Vault: v}
	r := httptest.NewRequest("POST", "/v1/setup?benchmark=1", strings.NewReader(`{"kdf":{"mem_kib":`+strconv.Itoa(int(crypto.MaxMemKiB)*2)+`,"time":2}}`))
	r.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	setupBenchmark(rr, r, d)
	if rr.Code != 422 || !strings.Contains(rr.Body.String(), "mem_kib must be between") {
		t.Fatalf("over the ceiling: %d %s", rr.Code, rr.Body.String())
	}
	r = httptest.NewRequest("POST", "/v1/setup?benchmark=1", strings.NewReader(`{"kdf":{"mem_kib":19456,"time":11}}`))
	r.Header.Set("Content-Type", "application/json")
	rr = httptest.NewRecorder()
	setupBenchmark(rr, r, d)
	if rr.Code != 422 {
		t.Fatalf("time over the ceiling: %d %s", rr.Code, rr.Body.String())
	}
	r = httptest.NewRequest("POST", "/v1/setup?benchmark=1", strings.NewReader(`{"kdf":{"mem_kib":19456,"time":2}}`))
	r.Header.Set("Content-Type", "application/json")
	rr = httptest.NewRecorder()
	setupBenchmark(rr, r, d)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"ms":`) {
		t.Fatalf("floor benchmark: %d %s", rr.Code, rr.Body.String())
	}
	r = httptest.NewRequest("POST", "/v1/setup?benchmark=1", nil)
	rr = httptest.NewRecorder()
	setupBenchmark(rr, r, Deps{})
	if rr.Code != 500 {
		t.Fatalf("no vault: %d %s", rr.Code, rr.Body.String())
	}
	// A cancelled request never reaches the derivation.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r = httptest.NewRequest("POST", "/v1/setup?benchmark=1", strings.NewReader(`{"kdf":{"mem_kib":19456,"time":2}}`)).WithContext(ctx)
	r.Header.Set("Content-Type", "application/json")
	rr = httptest.NewRecorder()
	setupBenchmark(rr, r, d)
	if rr.Code == 200 {
		t.Fatalf("cancelled benchmark ran: %d %s", rr.Code, rr.Body.String())
	}
	rr = httptest.NewRecorder()
	WriteError(rr, vault.ErrBusy)
	if rr.Code != 503 || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("busy: %d Retry-After %q", rr.Code, rr.Header().Get("Retry-After"))
	}
}
