package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SwathiMystery/veil/internal/auth"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/model"
)

// csrfFake is an Auth double that also answers the CSRF check, like
// Authenticator does.
type csrfFake struct {
	fakeAuth
	cfg config.Config
}

func (c csrfFake) CheckCSRF(r *http.Request) error { return auth.CheckCSRF(r, c.cfg) }

func loopbackCfg() config.Config {
	c := config.Defaults()
	c.Listen = "127.0.0.1:8787"
	return c
}

// registerTestRoutes swaps the init registered areas for a single fake
// area so the test doubles for /v1/auth/login, /v1/vault/recover and
// /v1/setup do not collide with the real handlers of setup_auth.go. The
// registry is restored on cleanup for the tests that run after this one.
func registerTestRoutes(t *testing.T) {
	t.Helper()
	areasMu.Lock()
	saved := areas
	areas = nil
	areasMu.Unlock()
	Register(AreaFunc(func(mux *http.ServeMux, d Deps) {
		Handle(mux, d, "POST /v1/mw/session", S|C, func(w http.ResponseWriter, r *http.Request) { NoContent(w) })
		Handle(mux, d, "GET /v1/mw/session", S|C, func(w http.ResponseWriter, r *http.Request) { NoContent(w) })
		Handle(mux, d, "POST /v1/auth/login", P, func(w http.ResponseWriter, r *http.Request) { NoContent(w) })
		Handle(mux, d, "POST /v1/vault/recover", P, func(w http.ResponseWriter, r *http.Request) { NoContent(w) })
		Handle(mux, d, "POST /v1/setup", P, func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Password string `json:"password"`
			}
			if err := ReadJSON(w, r, &body); err != nil {
				WriteError(w, err)
				return
			}
			WriteJSON(w, 201, map[string]string{"password": body.Password})
		})
		Handle(mux, d, "GET /v1/mw/public", P, func(w http.ResponseWriter, r *http.Request) { NoContent(w) })
	}))
	t.Cleanup(func() {
		areasMu.Lock()
		areas = saved
		areasMu.Unlock()
	})
}

func do(h http.Handler, method, path, remote, body string, hdr map[string]string) *httptest.ResponseRecorder {
	var rd *strings.Reader
	if body != "" {
		rd = strings.NewReader(body)
	} else {
		rd = strings.NewReader("")
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = remote
	r.Host = "veil.example.com"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	return rr
}

func TestGuardCSRF(t *testing.T) {
	registerTestRoutes(t)
	cfg := loopbackCfg()
	cfg.PublicURL = "https://veil.example.com"
	sess := Principal{Kind: KindSession, ID: "abcdefghijklmnop"}
	h := New(cfg, Deps{Vault: testVault(t), Auth: csrfFake{fakeAuth: fakeAuth{p: sess}, cfg: cfg}})

	// GET needs no CSRF headers.
	if rr := do(h, "GET", "/v1/mw/session", "127.0.0.1:1", "", nil); rr.Code != 204 {
		t.Fatalf("GET: %d %s", rr.Code, rr.Body.String())
	}
	// POST without X-Veil-Request is 403 csrf.
	rr := do(h, "POST", "/v1/mw/session", "127.0.0.1:1", "", nil)
	if rr.Code != 403 {
		t.Fatalf("missing header: %d", rr.Code)
	}
	if code, _ := decodeErr(t, rr); code != "csrf" {
		t.Fatalf("code %q", code)
	}
	good := map[string]string{auth.RequestHeader: "1", "Sec-Fetch-Site": "same-origin", "Origin": "https://veil.example.com"}
	if rr := do(h, "POST", "/v1/mw/session", "127.0.0.1:1", "", good); rr.Code != 204 {
		t.Fatalf("good: %d %s", rr.Code, rr.Body.String())
	}
	bad := []map[string]string{
		{auth.RequestHeader: "1", "Sec-Fetch-Site": "cross-site"},
		{auth.RequestHeader: "1", "Origin": "https://attacker.example"},
	}
	for i, hdr := range bad {
		rr := do(h, "POST", "/v1/mw/session", "127.0.0.1:1", "", hdr)
		code, _ := decodeErr(t, rr)
		if rr.Code != 403 || code != "csrf" {
			t.Fatalf("bad %d: %d %q", i, rr.Code, code)
		}
	}
	// Bearer principals skip CSRF entirely.
	cli := Principal{Kind: KindToken, ID: "t", Prefix: "pfx", Scope: model.ScopeCLI}
	h = New(cfg, Deps{Vault: testVault(t), Auth: csrfFake{fakeAuth: fakeAuth{p: cli}, cfg: cfg}})
	if rr := do(h, "POST", "/v1/mw/session", "127.0.0.1:1", "", map[string]string{"Origin": "https://attacker.example"}); rr.Code != 204 {
		t.Fatalf("token POST: %d", rr.Code)
	}
	// An Auth without CheckCSRF still gets the header check.
	h = New(cfg, Deps{Vault: testVault(t), Auth: fakeAuth{p: sess}})
	if rr := do(h, "POST", "/v1/mw/session", "127.0.0.1:1", "", nil); rr.Code != 403 {
		t.Fatalf("plain auth POST: %d", rr.Code)
	}
	if rr := do(h, "POST", "/v1/mw/session", "127.0.0.1:1", "", map[string]string{auth.RequestHeader: "1"}); rr.Code != 204 {
		t.Fatalf("plain auth POST with header: %d", rr.Code)
	}
}

func TestGatesUnlockFromAndSetup(t *testing.T) {
	registerTestRoutes(t)
	cfg := loopbackCfg()
	cfg.UnlockFrom = []string{"10.0.0.0/8", "127.0.0.1"}
	svc := auth.New(auth.Options{Config: cfg})
	h := New(cfg, Deps{Vault: testVault(t), Auth: Authenticator{Service: svc}})

	if AuthService(Deps{Auth: Authenticator{Service: svc}}) != svc || AuthService(Deps{}) != nil || AuthService(Deps{Auth: fakeAuth{}}) != nil {
		t.Fatal("AuthService")
	}
	// unlock_from on login and recover.
	if rr := do(h, "POST", "/v1/auth/login", "10.1.2.3:1", "", nil); rr.Code != 204 {
		t.Fatalf("login inside: %d", rr.Code)
	}
	rr := do(h, "POST", "/v1/auth/login", "203.0.113.9:1", "", nil)
	if code, _ := decodeErr(t, rr); rr.Code != 403 || code != "forbidden" {
		t.Fatalf("login outside: %d %q", rr.Code, code)
	}
	if rr := do(h, "POST", "/v1/vault/recover", "203.0.113.9:1", "", nil); rr.Code != 403 {
		t.Fatalf("recover outside: %d", rr.Code)
	}
	// Other routes are not gated.
	if rr := do(h, "GET", "/v1/mw/public", "203.0.113.9:1", "", nil); rr.Code != 204 {
		t.Fatalf("public outside: %d", rr.Code)
	}
	// Setup from loopback passes and the body reaches the handler intact.
	rr = do(h, "POST", "/v1/setup", "127.0.0.1:1", `{"password":"hunter2"}`, nil)
	if rr.Code != 201 || !strings.Contains(rr.Body.String(), "hunter2") {
		t.Fatalf("setup loopback: %d %s", rr.Code, rr.Body.String())
	}
	// Setup from inside unlock_from but not loopback needs the token.
	rr = do(h, "POST", "/v1/setup", "10.1.2.3:1", `{"password":"x"}`, nil)
	if code, _ := decodeErr(t, rr); rr.Code != 403 || code != "forbidden" {
		t.Fatalf("setup no token: %d %q", rr.Code, code)
	}
	rr = do(h, "POST", "/v1/setup", "10.1.2.3:1", `{"password":"x","setup_token":"wrong"}`, nil)
	if rr.Code != 403 {
		t.Fatalf("setup wrong token: %d", rr.Code)
	}
	rr = do(h, "POST", "/v1/setup", "10.1.2.3:1", `{"password":"pw","setup_token":"`+svc.SetupToken()+`"}`, nil)
	if rr.Code != 201 || !strings.Contains(rr.Body.String(), `"pw"`) {
		t.Fatalf("setup with token: %d %s", rr.Code, rr.Body.String())
	}
	// A malformed body is left for the handler's 400.
	rr = do(h, "POST", "/v1/setup", "127.0.0.1:1", `{"password":`, nil)
	if rr.Code != 400 {
		t.Fatalf("setup malformed: %d", rr.Code)
	}
	// After SetupDone the gate answers 409.
	svc.SetupDone()
	rr = do(h, "POST", "/v1/setup", "127.0.0.1:1", `{"password":"x"}`, nil)
	if rr.Code != 409 {
		t.Fatalf("setup after done: %d", rr.Code)
	}
	// Without a service the gates still work from cfg: unlock_from and
	// loopback only setup.
	h = New(cfg, Deps{Vault: testVault(t)})
	if rr := do(h, "POST", "/v1/auth/login", "203.0.113.9:1", "", nil); rr.Code != 403 {
		t.Fatalf("cfg unlock_from: %d", rr.Code)
	}
	if rr := do(h, "POST", "/v1/setup", "10.1.2.3:1", `{"password":"x"}`, nil); rr.Code != 403 {
		t.Fatalf("cfg setup remote: %d", rr.Code)
	}
	if rr := do(h, "POST", "/v1/setup", "127.0.0.1:1", `{"password":"x"}`, nil); rr.Code != 201 {
		t.Fatalf("cfg setup loopback: %d", rr.Code)
	}
}

func TestAuthenticatorAndHelpers(t *testing.T) {
	cfg := loopbackCfg()
	svc := auth.New(auth.Options{Config: cfg})
	a := Authenticator{Service: svc}
	// No credential: 401 from the real service.
	if _, err := a.Authenticate(httptest.NewRequest("GET", "/v1/x", nil)); err != model.ErrUnauthed {
		t.Fatalf("unauthed: %v", err)
	}
	if _, err := (Authenticator{}).Authenticate(httptest.NewRequest("GET", "/v1/x", nil)); err != model.ErrUnauthed {
		t.Fatal("nil service")
	}
	if err := a.CheckCSRF(httptest.NewRequest("POST", "/v1/x", nil)); err != model.ErrCSRF {
		t.Fatal("CheckCSRF")
	}

	v := testVault(t)
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { NoContent(w) })
	serve := func(h http.Handler, p Principal) int {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/v1/x", nil)
		h.ServeHTTP(rr, r)
		return rr.Code
	}
	sess := Principal{Kind: KindSession, ID: "s"}
	ext := Principal{Kind: KindToken, ID: "t", Prefix: "p", Scope: model.ScopeExt}
	cli := Principal{Kind: KindToken, ID: "t", Prefix: "p", Scope: model.ScopeCLI}
	deps := func(p Principal) Deps { return Deps{Vault: v, Auth: fakeAuth{p: p}} }

	if serve(RequireSession(deps(sess))(ok), sess) != 204 || serve(RequireSession(deps(ext))(ok), ext) != 403 {
		t.Fatal("RequireSession")
	}
	if serve(RequireScope(deps(ext), "ext")(ok), ext) != 204 || serve(RequireScope(deps(cli), "ext")(ok), cli) != 403 || serve(RequireScope(deps(sess), "ext")(ok), sess) != 403 {
		t.Fatal("RequireScope ext")
	}
	if serve(RequireScope(deps(cli), "cli")(ok), cli) != 204 || serve(RequireScope(deps(cli), "smtp")(ok), cli) != 403 {
		t.Fatal("RequireScope cli or unknown")
	}
	if serve(RequireUnlocked(Deps{Vault: v})(ok), Principal{}) != 423 {
		t.Fatal("RequireUnlocked locked")
	}
	if serve(Public(ok), Principal{}) != 204 {
		t.Fatal("Public")
	}
	// Security headers appear on gated refusals too.
	registerTestRoutes(t)
	cfg.UnlockFrom = []string{"10.0.0.0/8"}
	h := New(cfg, Deps{Vault: v, Auth: Authenticator{Service: auth.New(auth.Options{Config: cfg})}})
	rr := do(h, "POST", "/v1/auth/login", "203.0.113.9:1", "", nil)
	if rr.Code != 403 || rr.Header().Get("Content-Security-Policy") != auth.CSP || rr.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("headers on refusal: %d %v", rr.Code, rr.Header())
	}
	for k := range rr.Header() {
		if strings.HasPrefix(k, "Access-Control-") {
			t.Fatal("CORS header present")
		}
	}
}
