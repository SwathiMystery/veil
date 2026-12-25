package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/vault"
)

type fakeAuth struct {
	p   Principal
	err error
}

func (f fakeAuth) Authenticate(r *http.Request) (Principal, error) { return f.p, f.err }

func testVault(t *testing.T) *vault.Vault {
	t.Helper()
	sk, _ := crypto.NewKey()
	v, err := vault.New(vault.Options{ServiceKey: sk})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func decodeErr(t *testing.T, rr *httptest.ResponseRecorder) (string, map[string]any) {
	t.Helper()
	var body struct {
		Error map[string]any `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad error body %q: %v", rr.Body.String(), err)
	}
	code, _ := body.Error["code"].(string)
	return code, body.Error
}

func TestHealthAndNotFound(t *testing.T) {
	h := New(config.Defaults(), Deps{})
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/v1/health", nil))
	if rr.Code != 200 {
		t.Fatalf("health status %d", rr.Code)
	}
	var hb map[string]any
	json.Unmarshal(rr.Body.Bytes(), &hb)
	if hb["ok"] != true || len(hb) != 2 || hb["version"] == "" {
		t.Fatalf("health body %q", rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type %q", ct)
	}
	if rr.Header().Get("X-Frame-Options") != "DENY" || rr.Header().Get("Content-Security-Policy") == "" || rr.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("security headers %v", rr.Header())
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/v1/nothing/here", nil))
	if rr.Code != 404 {
		t.Fatalf("unknown status %d", rr.Code)
	}
	if code, _ := decodeErr(t, rr); code != "not_found" {
		t.Fatalf("unknown code %q", code)
	}
	// HSTS with TLS configured.
	cfg := config.Defaults()
	cfg.TLSCert, cfg.TLSKey = "c", "k"
	rr = httptest.NewRecorder()
	New(cfg, Deps{}).ServeHTTP(rr, httptest.NewRequest("GET", "/v1/health", nil))
	if rr.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("no HSTS with TLS")
	}
}

func TestRegisterAreaAndGuard(t *testing.T) {
	// Keep the init registered areas out of this mux and put them back
	// afterwards; later tests in the binary rely on them.
	areasMu.Lock()
	saved := areas
	areas = nil
	areasMu.Unlock()
	Register(AreaFunc(func(mux *http.ServeMux, d Deps) {
		Handle(mux, d, "GET /v1/test/public", P, func(w http.ResponseWriter, r *http.Request) {
			WriteJSON(w, 200, map[string]string{"actor": ActorFrom(r.Context())})
		})
		Handle(mux, d, "GET /v1/test/session", S, func(w http.ResponseWriter, r *http.Request) {
			WriteJSON(w, 200, map[string]string{"actor": ActorFrom(r.Context())})
		})
		Handle(mux, d, "GET /v1/test/ext-unlocked", S|E|U, func(w http.ResponseWriter, r *http.Request) {
			NoContent(w)
		})
		Handle(mux, d, "GET /v1/test/panic", P, func(w http.ResponseWriter, r *http.Request) {
			panic("boom")
		})
		Handle(mux, d, "GET /v1/test/501", P, NotImplemented)
	}))
	t.Cleanup(func() {
		areasMu.Lock()
		areas = saved
		areasMu.Unlock()
	})
	v := testVault(t)
	get := func(h http.Handler, path string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		return rr
	}

	// No Auth configured: public passes, protected fails closed with 401.
	h := New(config.Defaults(), Deps{Vault: v})
	if rr := get(h, "/v1/test/public"); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"system"`) {
		t.Fatalf("public: %d %s", rr.Code, rr.Body.String())
	}
	if rr := get(h, "/v1/test/session"); rr.Code != 401 {
		t.Fatalf("no auth: %d", rr.Code)
	}
	if rr := get(h, "/v1/test/panic"); rr.Code != 500 {
		t.Fatalf("panic: %d", rr.Code)
	} else if code, _ := decodeErr(t, rr); code != "internal" {
		t.Fatalf("panic code %q", code)
	}
	if rr := get(h, "/v1/test/501"); rr.Code != 501 {
		t.Fatalf("501: %d", rr.Code)
	} else if code, _ := decodeErr(t, rr); code != "not_implemented" {
		t.Fatalf("501 code %q", code)
	}

	// Session principal.
	sess := Principal{Kind: KindSession, ID: "abcdefghijklmnop"}
	h = New(config.Defaults(), Deps{Vault: v, Auth: fakeAuth{p: sess}})
	if rr := get(h, "/v1/test/session"); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"session:abcdefgh"`) {
		t.Fatalf("session: %d %s", rr.Code, rr.Body.String())
	}
	// U with a locked vault is 423.
	if rr := get(h, "/v1/test/ext-unlocked"); rr.Code != 423 {
		t.Fatalf("locked: %d", rr.Code)
	} else if code, _ := decodeErr(t, rr); code != "vault_locked" {
		t.Fatalf("locked code %q", code)
	}
	// Auth failure propagates its code.
	h = New(config.Defaults(), Deps{Vault: v, Auth: fakeAuth{err: model.ErrUnauthed}})
	if rr := get(h, "/v1/test/session"); rr.Code != 401 {
		t.Fatalf("unauthed: %d", rr.Code)
	}
	// ext token on a session only route: 403 scope.
	ext := Principal{Kind: KindToken, ID: "t1", Prefix: "abcd1234", Scope: model.ScopeExt}
	h = New(config.Defaults(), Deps{Vault: v, Auth: fakeAuth{p: ext}})
	if rr := get(h, "/v1/test/session"); rr.Code != 403 {
		t.Fatalf("scope: %d", rr.Code)
	} else if code, _ := decodeErr(t, rr); code != "scope" {
		t.Fatalf("scope code %q", code)
	}
	// cli token on an S|E route: 403 scope as well.
	cli := Principal{Kind: KindToken, ID: "t2", Prefix: "zzzz9999", Scope: model.ScopeCLI}
	h = New(config.Defaults(), Deps{Vault: v, Auth: fakeAuth{p: cli}})
	if rr := get(h, "/v1/test/ext-unlocked"); rr.Code != 403 {
		t.Fatalf("cli scope: %d", rr.Code)
	}
	// Method mismatch on a registered path is a JSON 405 with Allow.
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/v1/test/public", nil))
	if rr.Code != 405 || !strings.Contains(rr.Header().Get("Allow"), "GET") {
		t.Fatalf("method: %d allow %q", rr.Code, rr.Header().Get("Allow"))
	}
	if code, _ := decodeErr(t, rr); code != "method_not_allowed" {
		t.Fatalf("method code %q", code)
	}
	// Outside /v1 the mux behaves normally (plain 404 until the web area
	// claims "/").
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/app/x.js", nil))
	if rr.Code != 404 || strings.Contains(rr.Header().Get("Content-Type"), "json") {
		t.Fatalf("non api 404: %d %q", rr.Code, rr.Header().Get("Content-Type"))
	}
}

func TestPrincipal(t *testing.T) {
	if (Principal{Kind: KindToken, Prefix: "p"}).Actor() != "token:p" || (Principal{}).Actor() != "system" {
		t.Fatal("Actor")
	}
	cases := []struct {
		p    Principal
		a    Access
		want bool
	}{
		{Principal{Kind: KindSession}, S, true},
		{Principal{Kind: KindSession}, E | C, false},
		{Principal{Kind: KindToken, Scope: model.ScopeExt}, S | E, true},
		{Principal{Kind: KindToken, Scope: model.ScopeExt}, S | C, false},
		{Principal{Kind: KindToken, Scope: model.ScopeCLI}, C, true},
		{Principal{Kind: KindToken, Scope: model.ScopeSMTP}, S | E | C, false},
		{Principal{Kind: KindSession}, S | U, true},
	}
	for _, c := range cases {
		if got := c.p.Satisfies(c.a); got != c.want {
			t.Errorf("%+v Satisfies(%d) = %v", c.p, c.a, got)
		}
	}
	if _, ok := PrincipalFrom(httptest.NewRequest("GET", "/", nil).Context()); ok {
		t.Fatal("principal without Guard")
	}
}

func TestJSONHelpers(t *testing.T) {
	type in struct {
		Name string `json:"name"`
	}
	var v in
	req := httptest.NewRequest("POST", "/", strings.NewReader(`{"name":"x"}`))
	if err := ReadJSON(httptest.NewRecorder(), req, &v); err != nil || v.Name != "x" {
		t.Fatalf("ReadJSON: %v %+v", err, v)
	}
	bad := map[string]string{
		"empty":    "",
		"syntax":   `{"name":`,
		"type":     `{"name":5}`,
		"trailing": `{"name":"x"} {"name":"y"}`,
		"array":    `[1,2]`,
	}
	for name, body := range bad {
		req := httptest.NewRequest("POST", "/", strings.NewReader(body))
		err := ReadJSON(httptest.NewRecorder(), req, &in{})
		if !errors.Is(err, model.ErrBadRequest) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// Size cap.
	big := `{"name":"` + strings.Repeat("a", 100) + `"}`
	req = httptest.NewRequest("POST", "/", strings.NewReader(big))
	if err := ReadJSONMax(httptest.NewRecorder(), req, &in{}, 50); !errors.Is(err, model.ErrBadRequest) {
		t.Fatalf("cap: %v", err)
	}
	// WriteList turns nil into [].
	rr := httptest.NewRecorder()
	var items []model.IdentityItem
	WriteList(rr, items, "")
	if strings.TrimSpace(rr.Body.String()) != `{"items":[],"next_cursor":""}` {
		t.Fatalf("WriteList = %s", rr.Body.String())
	}
	rr = httptest.NewRecorder()
	WriteArray(rr, []string(nil))
	if strings.TrimSpace(rr.Body.String()) != `[]` {
		t.Fatalf("WriteArray = %s", rr.Body.String())
	}
	rr = httptest.NewRecorder()
	WriteJSON(rr, 204, nil)
	if rr.Code != 204 || rr.Body.Len() != 0 {
		t.Fatal("204 with body")
	}
	// Limit and Cursor.
	for q, want := range map[string]int{"": 50, "limit=10": 10, "limit=999": 200, "limit=0": 50, "limit=abc": 50} {
		r := httptest.NewRequest("GET", "/?"+q, nil)
		if got := Limit(r); got != want {
			t.Errorf("Limit(%q) = %d", q, got)
		}
	}
	r := httptest.NewRequest("GET", "/?cursor=abc&unread=1&deleted=false", nil)
	if Cursor(r) != "abc" || !QueryBool(r, "unread", false) || QueryBool(r, "deleted", true) || !QueryBool(r, "absent", true) {
		t.Fatal("Cursor or QueryBool")
	}
}

func TestWriteError(t *testing.T) {
	cases := []struct {
		err    error
		status int
		code   string
		retry  string
	}{
		{model.ErrNotFound, 404, "not_found", ""},
		{model.NotFound("Identity"), 404, "not_found", ""},
		{model.Conflict("destination_unverified", "Verify the destination first."), 409, "destination_unverified", ""},
		{model.Invalid(map[string]string{"label": "required"}), 422, "invalid", ""},
		{vault.ErrLocked, 423, "vault_locked", ""},
		{vault.ErrBusy, 503, "busy", "5"},
		{model.ErrRateLimited, 429, "rate_limited", "60"},
		{vault.ErrNotImplemented, 501, "not_implemented", ""},
		{errors.New("database exploded"), 500, "internal", ""},
		{&model.Error{Code: "custom", Message: "no status"}, 500, "custom", ""},
	}
	for _, c := range cases {
		rr := httptest.NewRecorder()
		WriteError(rr, c.err)
		code, body := decodeErr(t, rr)
		if rr.Code != c.status || code != c.code {
			t.Errorf("%v: got %d %q want %d %q", c.err, rr.Code, code, c.status, c.code)
		}
		if rr.Header().Get("Retry-After") != c.retry {
			t.Errorf("%v: Retry-After %q", c.err, rr.Header().Get("Retry-After"))
		}
		if c.code == "invalid" && body["fields"] == nil {
			t.Error("invalid without fields")
		}
		if strings.Contains(rr.Body.String(), "exploded") {
			t.Error("internal error text leaked")
		}
		if _, ok := body["message"]; !ok {
			t.Errorf("%v: no message", c.err)
		}
	}
	// A wrapped sentinel still maps.
	rr := httptest.NewRecorder()
	WriteError(rr, errors.Join(errors.New("ctx"), model.ErrConflict))
	if rr.Code != 409 {
		t.Fatalf("wrapped conflict = %d", rr.Code)
	}
	if !errors.Is(model.NotFound("x"), model.ErrNotFound) {
		t.Fatal("Is by code")
	}
}
