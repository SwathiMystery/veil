package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/audit"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/ratelimit"
	"github.com/SwathiMystery/veil/internal/store"
)

type fakeKeyed struct{ key []byte }

func (f fakeKeyed) HMAC(data []byte) []byte {
	m := hmac.New(sha256.New, f.key)
	m.Write(data)
	return m.Sum(nil)
}

type recAudit struct{ events []string }

func (r *recAudit) Log(_ context.Context, actor, event, detail string) {
	r.events = append(r.events, event)
}

type env struct {
	svc   *Service
	st    *store.Store
	clock time.Time
	aud   *recAudit
}

func (e *env) now() time.Time { return e.clock }

func newEnv(t *testing.T, cfg config.Config) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), store.DBFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := &env{st: st, clock: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC), aud: &recAudit{}}
	limits := ratelimit.Default()
	limits.SetClock(e.now)
	e.svc = New(Options{Store: st, Config: cfg, HMAC: fakeKeyed{key: []byte("0123456789abcdef0123456789abcdef")}, Audit: e.aud, Limits: limits, Now: e.now})
	return e
}

func loopbackCfg() config.Config {
	c := config.Defaults()
	c.Listen = "127.0.0.1:8787"
	return c
}

func req(method, path, remote string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = remote
	return r
}

// pairReq is a POST /v1/pair from a Chrome extension at remote.
func pairReq(remote string) *http.Request {
	r := req("POST", "/v1/pair", remote)
	r.Header.Set("Origin", "chrome-extension://abc")
	return r
}

func countTokens(ctx context.Context, e *env) int {
	toks, err := e.svc.Tokens(ctx)
	if err != nil {
		return -1
	}
	return len(toks)
}

func withCookie(r *http.Request, token string) *http.Request {
	r.AddCookie(&http.Cookie{Name: CookieName, Value: token})
	return r
}

func withBearer(r *http.Request, token string) *http.Request {
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

func status(t *testing.T, err error) int {
	t.Helper()
	var e *model.Error
	if !errors.As(err, &e) {
		t.Fatalf("not a model error: %v", err)
	}
	return e.Status
}

func code(t *testing.T, err error) string {
	t.Helper()
	var e *model.Error
	if !errors.As(err, &e) {
		t.Fatalf("not a model error: %v", err)
	}
	return e.Code
}

func TestSessionCookieAndExpiry(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, loopbackCfg())
	r := req("POST", "/v1/auth/login", "127.0.0.1:5000")
	r.Header.Set("User-Agent", "test-agent")
	sess, err := e.svc.CreateSession(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(sess.Token) != 43 || sess.ExpiresAt != e.clock.Add(SessionAbsolute).Unix() {
		t.Fatalf("session %+v", sess)
	}
	c := e.svc.SessionCookie(sess)
	if c.Name != CookieName || !c.HttpOnly || c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Value != sess.Token {
		t.Fatalf("cookie attrs %+v", c)
	}
	// Secure when not loopback.
	pub := config.Defaults()
	pub.Listen = ":8787"
	pub.TLSCert, pub.TLSKey = "c", "k"
	if !New(Options{Config: pub}).SessionCookie(sess).Secure {
		t.Fatal("Secure missing with TLS")
	}
	clr := e.svc.ClearCookie()
	if clr.MaxAge != -1 || clr.Value != "" {
		t.Fatal("ClearCookie")
	}

	p, err := e.svc.Authenticate(withCookie(req("GET", "/v1/x", "127.0.0.1:1"), sess.Token))
	if err != nil || p.Kind != KindSession || p.ID != sess.ID {
		t.Fatalf("auth: %v %+v", err, p)
	}
	if p.Actor() != "session:"+sess.ID[:8] {
		t.Fatal("Actor")
	}
	// Wrong token.
	if _, err := e.svc.Authenticate(withCookie(req("GET", "/v1/x", "127.0.0.1:1"), "nope")); !errors.Is(err, model.ErrUnauthed) {
		t.Fatalf("wrong token: %v", err)
	}
	// No credential at all.
	if _, err := e.svc.Authenticate(req("GET", "/v1/x", "127.0.0.1:1")); !errors.Is(err, model.ErrUnauthed) {
		t.Fatal("no credential")
	}
	// last_seen_at touched after a minute.
	e.clock = e.clock.Add(2 * time.Minute)
	if _, err := e.svc.Authenticate(withCookie(req("GET", "/v1/x", "127.0.0.1:1"), sess.Token)); err != nil {
		t.Fatal(err)
	}
	row, err := store.SessionByID(ctx, e.st.DB, sess.ID)
	if err != nil || row.LastSeenAt != e.clock.Unix() || row.UserAgent != "test-agent" || row.IP != "127.0.0.1" {
		t.Fatalf("touch: %v %+v", err, row)
	}
	// Idle expiry: 24 h plus one second without a request.
	e.clock = e.clock.Add(SessionIdle + time.Second)
	if _, err := e.svc.Authenticate(withCookie(req("GET", "/v1/x", "127.0.0.1:1"), sess.Token)); !errors.Is(err, model.ErrUnauthed) {
		t.Fatal("idle session accepted")
	}
	if _, err := store.SessionByID(ctx, e.st.DB, sess.ID); !isNoRows(err) {
		t.Fatal("idle session not deleted")
	}
	// Absolute expiry with steady use.
	e.clock = time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	sess, _ = e.svc.CreateSession(ctx, r)
	for i := 0; i < 7*24-1; i++ {
		e.clock = e.clock.Add(time.Hour)
		if _, err := e.svc.Authenticate(withCookie(req("GET", "/v1/x", "127.0.0.1:1"), sess.Token)); err != nil {
			t.Fatalf("hour %d: %v", i, err)
		}
	}
	e.clock = e.clock.Add(time.Hour)
	if _, err := e.svc.Authenticate(withCookie(req("GET", "/v1/x", "127.0.0.1:1"), sess.Token)); !errors.Is(err, model.ErrUnauthed) {
		t.Fatal("absolute expiry ignored")
	}
	// Logout and listing.
	sess, _ = e.svc.CreateSession(ctx, r)
	list, _ := e.svc.Sessions(ctx)
	if len(list) != 1 {
		t.Fatalf("sessions = %d", len(list))
	}
	if err := e.svc.Logout(ctx, withCookie(req("POST", "/v1/auth/logout", "127.0.0.1:1"), sess.Token)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(withCookie(req("GET", "/v1/x", "127.0.0.1:1"), sess.Token)); err == nil {
		t.Fatal("session survived logout")
	}
	if err := e.svc.Logout(ctx, req("POST", "/v1/auth/logout", "127.0.0.1:1")); err != nil {
		t.Fatal("logout without cookie should be nil")
	}
	if err := e.svc.RevokeSession(ctx, "system", "missing"); !errors.Is(err, model.ErrNotFound) {
		t.Fatal("RevokeSession missing")
	}
}

func TestTokensAndBearer(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, loopbackCfg())
	plain, tok, err := e.svc.CreateToken(ctx, "session:x", "laptop", model.ScopeCLI, "https://ignored", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "veil_") || len(plain) != len("veil_")+8+1+43 || tok.Origin != "" || tok.Scope != "cli" {
		t.Fatalf("token %q %+v", plain, tok)
	}
	prefix, ok := ParseToken(plain)
	if !ok || prefix != tok.Prefix || plain[5:13] != prefix {
		t.Fatalf("ParseToken %q %v", prefix, ok)
	}
	if string(HashToken(plain)) != string(tok.TokenHash) {
		t.Fatal("hash")
	}
	for _, bad := range []string{"", "veil_", "veil_short_x", "veil_abcdefgh-" + strings.Repeat("a", 43), "veil_abcdefgh_" + strings.Repeat("a", 42), "veil_abcdefgh_" + strings.Repeat("!", 43)} {
		if _, ok := ParseToken(bad); ok {
			t.Fatalf("ParseToken accepted %q", bad)
		}
	}
	// Validation.
	if _, _, err := e.svc.CreateToken(ctx, "s", "", "bogus", "", -1); code(t, err) != "invalid" {
		t.Fatal("invalid not reported")
	}

	// Bearer auth of a cli token.
	p, err := e.svc.Authenticate(withBearer(req("GET", "/v1/x", "10.0.0.1:2"), plain))
	if err != nil || p.Kind != KindToken || p.Scope != "cli" || p.Prefix != tok.Prefix || p.Actor() != "token:"+tok.Prefix {
		t.Fatalf("bearer: %v %+v", err, p)
	}
	// Scheme is case insensitive, extra whitespace tolerated.
	r := req("GET", "/v1/x", "10.0.0.1:2")
	r.Header.Set("Authorization", "bearer  "+plain)
	if _, err := e.svc.Authenticate(r); err != nil {
		t.Fatalf("lowercase scheme: %v", err)
	}
	// A cli token with any Origin header is refused with 403 origin.
	r = withBearer(req("GET", "/v1/x", "10.0.0.1:2"), plain)
	r.Header.Set("Origin", "https://evil.example")
	if _, err := e.svc.Authenticate(r); !errors.Is(err, model.ErrOrigin) {
		t.Fatalf("cli with origin: %v", err)
	}
	// Same prefix, wrong secret: 401.
	wrong := plain[:len(plain)-1] + "A"
	if wrong == plain {
		wrong = plain[:len(plain)-1] + "B"
	}
	if _, err := e.svc.Authenticate(withBearer(req("GET", "/v1/x", "10.0.0.1:2"), wrong)); !errors.Is(err, model.ErrUnauthed) {
		t.Fatalf("wrong secret: %v", err)
	}
	// last_used_at set once, then not within the minute.
	row, _ := store.TokenByID(ctx, e.st.DB, tok.ID)
	if row.LastUsedAt != e.clock.Unix() {
		t.Fatalf("last_used_at = %d", row.LastUsedAt)
	}
	e.clock = e.clock.Add(30 * time.Second)
	e.svc.Authenticate(withBearer(req("GET", "/v1/x", "10.0.0.1:2"), plain))
	row, _ = store.TokenByID(ctx, e.st.DB, tok.ID)
	if row.LastUsedAt == e.clock.Unix() {
		t.Fatal("last_used_at written within a minute")
	}

	// Ext token bound to an origin.
	extPlain, ext, err := e.svc.CreateToken(ctx, "s", "chrome", model.ScopeExt, "chrome-extension://ABCDEF", 0)
	if err != nil || ext.Origin != "chrome-extension://abcdef" {
		t.Fatalf("ext: %v %+v", err, ext)
	}
	r = withBearer(req("GET", "/v1/x", "10.0.0.1:2"), extPlain)
	r.Header.Set("Origin", "chrome-extension://abcdef")
	if p, err := e.svc.Authenticate(r); err != nil || p.Scope != "ext" || p.Origin != ext.Origin {
		t.Fatalf("ext ok: %v %+v", err, p)
	}
	r = withBearer(req("GET", "/v1/x", "10.0.0.1:2"), extPlain)
	r.Header.Set("Origin", "chrome-extension://other")
	if _, err := e.svc.Authenticate(r); !errors.Is(err, model.ErrOrigin) {
		t.Fatal("ext wrong origin")
	}
	if _, err := e.svc.Authenticate(withBearer(req("GET", "/v1/x", "10.0.0.1:2"), extPlain)); !errors.Is(err, model.ErrOrigin) {
		t.Fatal("ext missing origin")
	}

	// smtp tokens never authenticate HTTP but VerifyToken accepts them.
	smtpPlain, _, _ := e.svc.CreateToken(ctx, "s", "mail", model.ScopeSMTP, "", time.Hour)
	if _, err := e.svc.Authenticate(withBearer(req("GET", "/v1/x", "10.0.0.1:2"), smtpPlain)); !errors.Is(err, model.ErrUnauthed) {
		t.Fatal("smtp over HTTP")
	}
	if st, err := e.svc.VerifyToken(ctx, smtpPlain); err != nil || st.Scope != "smtp" {
		t.Fatal("VerifyToken smtp")
	}
	// Expiry.
	e.clock = e.clock.Add(2 * time.Hour)
	if _, err := e.svc.VerifyToken(ctx, smtpPlain); !errors.Is(err, model.ErrUnauthed) {
		t.Fatal("expired token accepted")
	}
	// Listing and revocation.
	list, _ := e.svc.Tokens(ctx)
	if len(list) != 3 {
		t.Fatalf("tokens = %d", len(list))
	}
	if err := e.svc.RevokeToken(ctx, "s", tok.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeToken(ctx, "s", tok.ID); !errors.Is(err, model.ErrNotFound) {
		t.Fatal("double revoke")
	}
	if _, err := e.svc.Authenticate(withBearer(req("GET", "/v1/x", "10.0.0.1:2"), plain)); !errors.Is(err, model.ErrUnauthed) {
		t.Fatal("revoked token accepted")
	}
	list, _ = e.svc.Tokens(ctx)
	if len(list) != 2 {
		t.Fatalf("tokens after revoke = %d", len(list))
	}
}

func TestBearerFailureLimit(t *testing.T) {
	e := newEnv(t, loopbackCfg())
	bad := "veil_abcdefgh_" + strings.Repeat("a", 43)
	for i := 0; i < ratelimit.BearerFailPerIP; i++ {
		if _, err := e.svc.Authenticate(withBearer(req("GET", "/v1/x", "10.0.0.9:1"), bad)); !errors.Is(err, model.ErrUnauthed) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	_, err := e.svc.Authenticate(withBearer(req("GET", "/v1/x", "10.0.0.9:1"), bad))
	if status(t, err) != 429 {
		t.Fatalf("21st: %v", err)
	}
	var me *model.Error
	errors.As(err, &me)
	if me.RetryAfter < 1 || me.RetryAfter > 60 {
		t.Fatalf("Retry-After %d", me.RetryAfter)
	}
	// Another IP is fine, and a valid token from the limited IP is also 429.
	if _, err := e.svc.Authenticate(withBearer(req("GET", "/v1/x", "10.0.0.10:1"), bad)); status(t, err) != 401 {
		t.Fatal("other ip")
	}
	plain, _, _ := e.svc.CreateToken(context.Background(), "s", "n", model.ScopeCLI, "", 0)
	if _, err := e.svc.Authenticate(withBearer(req("GET", "/v1/x", "10.0.0.9:1"), plain)); status(t, err) != 429 {
		t.Fatal("limited ip with good token")
	}
	e.clock = e.clock.Add(2 * time.Minute)
	if _, err := e.svc.Authenticate(withBearer(req("GET", "/v1/x", "10.0.0.9:1"), plain)); err != nil {
		t.Fatalf("after window: %v", err)
	}
}

func TestPairing(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, loopbackCfg())
	codeStr, exp, err := e.svc.CreatePairing(ctx, "session:x", "Work laptop")
	if err != nil {
		t.Fatal(err)
	}
	if len(codeStr) != 11 || codeStr[3] != '-' || codeStr[7] != '-' || exp != e.clock.Add(PairingTTL).Unix() {
		t.Fatalf("code %q exp %d", codeStr, exp)
	}
	digits, ok := NormalizePairingCode(codeStr)
	if !ok || len(digits) != 9 || FormatPairingCode(digits) != codeStr {
		t.Fatal("normalize or format")
	}
	if _, ok := NormalizePairingCode("12345678"); ok {
		t.Fatal("8 digits accepted")
	}
	if _, ok := NormalizePairingCode("123-456-78a"); ok {
		t.Fatal("letters accepted")
	}
	// Wrong guesses: 5 burn the code.
	wrong := "000-000-000"
	if wrong == codeStr {
		wrong = "111-111-111"
	}
	for i := 0; i < ratelimit.PairCodeAttempts; i++ {
		r := pairReq("10.1.1.1:1")
		if _, _, err := e.svc.Pair(ctx, r, wrong, "ext"); !errors.Is(err, ErrPairingCode) {
			t.Fatalf("guess %d: %v", i, err)
		}
	}
	r := req("POST", "/v1/pair", "10.1.1.1:1")
	r.Header.Set("Origin", "chrome-extension://abc")
	if _, _, err := e.svc.Pair(ctx, r, codeStr, "ext"); !errors.Is(err, ErrPairingCode) {
		t.Fatalf("burned code accepted: %v", err)
	}
	// Fresh code, right guess with spaces.
	codeStr, _, _ = e.svc.CreatePairing(ctx, "session:x", "")
	spaced := strings.ReplaceAll(codeStr, "-", " ")
	r = req("POST", "/v1/pair", "10.1.1.2:1")
	r.Header.Set("Origin", "chrome-extension://ABC")
	plain, tok, err := e.svc.Pair(ctx, r, spaced, "")
	if err != nil {
		t.Fatal(err)
	}
	if tok.Scope != model.ScopeExt || tok.Origin != "chrome-extension://abc" || tok.Name != DefaultExtensionName {
		t.Fatalf("paired token %+v", tok)
	}
	// Code is single use.
	if _, _, err := e.svc.Pair(ctx, r, codeStr, ""); !errors.Is(err, ErrPairingCode) {
		t.Fatal("code reused")
	}
	// The token works with its origin.
	ar := withBearer(req("GET", "/v1/x", "10.1.1.2:1"), plain)
	ar.Header.Set("Origin", "chrome-extension://abc")
	if _, err := e.svc.Authenticate(ar); err != nil {
		t.Fatal(err)
	}
	// Expired code.
	codeStr, _, _ = e.svc.CreatePairing(ctx, "session:x", "")
	e.clock = e.clock.Add(PairingTTL + time.Second)
	if _, _, err := e.svc.Pair(ctx, pairReq("10.1.1.3:1"), codeStr, ""); !errors.Is(err, ErrPairingCode) {
		t.Fatal("expired code accepted")
	}
	// Per IP limit: 10 per hour.
	for i := 0; i < ratelimit.PairPerIP-1; i++ {
		e.svc.Pair(ctx, pairReq("10.1.1.3:1"), "000-000-000", "")
	}
	if _, _, err := e.svc.Pair(ctx, pairReq("10.1.1.3:1"), "000-000-000", ""); status(t, err) != 429 {
		t.Fatalf("pair limit: %v", err)
	}
	// A valid code without a browser extension Origin is refused with 422
	// and the code stays live: an ext token is always origin bound.
	codeStr, _, _ = e.svc.CreatePairing(ctx, "session:x", "")
	for name, origin := range map[string]string{"absent": "", "https": "https://veil.example.com", "bare scheme": "chrome-extension://", "file": "file://"} {
		r := req("POST", "/v1/pair", "10.1.1.4:1")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		_, _, err := e.svc.Pair(ctx, r, codeStr, "")
		if !errors.Is(err, ErrPairOrigin) || status(t, err) != 422 {
			t.Fatalf("%s origin: %v", name, err)
		}
	}
	r = req("POST", "/v1/pair", "10.1.1.4:1")
	r.Header.Set("Origin", "moz-extension://E1B6F3C0-1234-4ABC-9DEF-0123456789AB")
	if _, tok, err := e.svc.Pair(ctx, r, codeStr, ""); err != nil || tok.Origin != "moz-extension://e1b6f3c0-1234-4abc-9def-0123456789ab" {
		t.Fatalf("firefox origin: %v %+v", err, tok)
	}
	if n := countTokens(ctx, e); n != 2 {
		t.Fatalf("tokens after origin refusals = %d, want 2", n)
	}
	// Sweep removes dead codes.
	if err := e.svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	live, _ := store.LivePairingCodes(ctx, e.st.DB, e.clock.Unix(), 5)
	if len(live) != 0 {
		t.Fatalf("live after sweep = %d", len(live))
	}
	var n int
	e.st.DB.QueryRowContext(ctx, "SELECT count(*) FROM pairing_code").Scan(&n)
	if n != 0 {
		t.Fatalf("rows after sweep = %d", n)
	}
	// Audit events were emitted.
	joined := strings.Join(e.aud.events, ",")
	for _, ev := range []string{audit.EventPairingCreated, audit.EventPairFail, audit.EventPairOK} {
		if !strings.Contains(joined, ev) {
			t.Fatalf("missing audit %s in %s", ev, joined)
		}
	}
}

func TestCSRF(t *testing.T) {
	cfg := loopbackCfg()
	cfg.PublicURL = "https://veil.example.com"
	mk := func(method string, hdr map[string]string) *http.Request {
		r := httptest.NewRequest(method, "/v1/identities", nil)
		r.Host = "veil.example.com"
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		return r
	}
	okHdr := map[string]string{RequestHeader: "1", "Sec-Fetch-Site": "same-origin", "Origin": "https://veil.example.com"}
	if err := CheckCSRF(mk("POST", okHdr), cfg); err != nil {
		t.Fatalf("good request: %v", err)
	}
	if err := CheckCSRF(mk("GET", nil), cfg); err != nil {
		t.Fatal("GET needs nothing")
	}
	if err := CheckCSRF(mk("POST", map[string]string{RequestHeader: "1"}), cfg); err != nil {
		t.Fatal("absent Sec-Fetch-Site and Origin pass")
	}
	cases := map[string]map[string]string{
		"missing header":  {"Sec-Fetch-Site": "same-origin", "Origin": "https://veil.example.com"},
		"wrong header":    {RequestHeader: "0", "Sec-Fetch-Site": "same-origin"},
		"cross site":      {RequestHeader: "1", "Sec-Fetch-Site": "cross-site"},
		"same site":       {RequestHeader: "1", "Sec-Fetch-Site": "same-site"},
		"mismatch origin": {RequestHeader: "1", "Origin": "https://evil.example.com"},
		"http origin":     {RequestHeader: "1", "Origin": "http://veil.example.com"},
	}
	for name, hdr := range cases {
		if err := CheckCSRF(mk("POST", hdr), cfg); !errors.Is(err, model.ErrCSRF) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Default port folding and case.
	if err := CheckCSRF(mk("DELETE", map[string]string{RequestHeader: "1", "Origin": "HTTPS://Veil.Example.com:443"}), cfg); err != nil {
		t.Fatalf("origin normalization: %v", err)
	}
	// Without public_url the request host decides; https via X-Forwarded-Proto only with trust_proxy.
	cfg2 := loopbackCfg()
	r := mk("POST", map[string]string{RequestHeader: "1", "Origin": "http://veil.example.com"})
	if err := CheckCSRF(r, cfg2); err != nil {
		t.Fatalf("host origin: %v", err)
	}
	r = mk("POST", map[string]string{RequestHeader: "1", "Origin": "https://veil.example.com", "X-Forwarded-Proto": "https"})
	if err := CheckCSRF(r, cfg2); !errors.Is(err, model.ErrCSRF) {
		t.Fatal("forwarded proto honored without trust_proxy")
	}
	cfg2.TrustProxy = true
	if err := CheckCSRF(r, cfg2); err != nil {
		t.Fatalf("forwarded proto with trust_proxy: %v", err)
	}
	// Service form uses its config.
	svc := New(Options{Config: cfg})
	if err := svc.CheckCSRF(mk("POST", okHdr)); err != nil {
		t.Fatal(err)
	}
	// Security headers.
	h := http.Header{}
	SetSecurityHeaders(h, false)
	if h.Get("Content-Security-Policy") != CSP || h.Get("X-Frame-Options") != "DENY" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Referrer-Policy") != "same-origin" || h.Get("Permissions-Policy") != "camera=(), microphone=(), geolocation=()" || h.Get("Strict-Transport-Security") != "" {
		t.Fatalf("headers %v", h)
	}
	SetSecurityHeaders(h, true)
	if h.Get("Strict-Transport-Security") != "max-age=31536000" {
		t.Fatal("HSTS")
	}
	for k := range h {
		if strings.HasPrefix(k, "Access-Control-") {
			t.Fatal("CORS header set")
		}
	}
}

func TestClientIPAndUnlockFrom(t *testing.T) {
	r := req("GET", "/", "203.0.113.5:4444")
	r.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.1")
	if ip := ClientIP(r, false); ip != "203.0.113.5" {
		t.Fatalf("untrusted = %s", ip)
	}
	if ip := ClientIP(r, true); ip != "10.0.0.1" {
		t.Fatalf("trusted = %s", ip)
	}
	r6 := req("GET", "/", "[::1]:80")
	if ip := ClientIP(r6, false); ip != "::1" || !IsLoopbackRequest(r6, false) {
		t.Fatalf("v6 = %s", ip)
	}
	r2 := req("GET", "/", "127.0.0.1:1")
	r2.Header.Set("X-Real-IP", "198.51.100.9")
	if ip := ClientIP(r2, true); ip != "198.51.100.9" || IsLoopbackRequest(r2, true) {
		t.Fatalf("X-Real-IP = %s", ip)
	}

	cfg := loopbackCfg()
	cfg.UnlockFrom = []string{"10.0.0.0/8", "192.0.2.1"}
	svc := New(Options{Config: cfg})
	if err := svc.CheckUnlockFrom(req("POST", "/v1/auth/login", "10.2.3.4:1")); err != nil {
		t.Fatal(err)
	}
	if err := svc.CheckUnlockFrom(req("POST", "/v1/auth/login", "192.0.2.1:1")); err != nil {
		t.Fatal("bare ip")
	}
	if err := svc.CheckUnlockFrom(req("POST", "/v1/auth/login", "203.0.113.5:1")); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("outside: %v", err)
	}
	if err := CheckUnlockFrom(req("POST", "/v1/auth/login", "203.0.113.5:1"), loopbackCfg()); err != nil {
		t.Fatal("empty list must allow")
	}
	for _, p := range []string{"/v1/auth/login", "/v1/vault/unlock", "/v1/vault/recover", "/v1/setup"} {
		if !UnlockFromApplies(req("POST", p, "")) {
			t.Fatalf("%s not gated", p)
		}
		if UnlockFromApplies(req("GET", p, "")) {
			t.Fatalf("GET %s gated", p)
		}
	}
	if UnlockFromApplies(req("POST", "/v1/identities", "")) {
		t.Fatal("identities gated")
	}
}

// A loopback peer behind a reverse proxy is not a privileged loopback
// client: with insecure and no trust_proxy nobody is, and without
// trust_proxy a forwarding header on a loopback connection marks a proxy.
func TestLoopbackPrivilegeBehindProxy(t *testing.T) {
	ctx := context.Background()
	remote := "203.0.113.5"
	proxied := func() *http.Request {
		r := req("POST", "/v1/setup", "127.0.0.1:51234")
		r.Header.Set("X-Forwarded-For", remote)
		return r
	}
	direct := req("POST", "/v1/setup", "127.0.0.1:51234")

	// insecure without trust_proxy: the documented same host proxy.
	cfg := config.Defaults()
	cfg.Listen = "0.0.0.0:8787"
	cfg.Insecure = true
	if IsLoopbackClient(direct, cfg) || IsLoopbackClient(proxied(), cfg) {
		t.Fatal("insecure without trust_proxy treated a peer as loopback")
	}
	svc := New(Options{Config: cfg})
	if !svc.SetupNeedsToken(proxied()) {
		t.Fatal("SetupNeedsToken false behind proxy")
	}
	if err := svc.CheckSetup(ctx, proxied(), ""); !errors.Is(err, ErrSetupDenied) {
		t.Fatalf("setup without token accepted behind proxy: %v", err)
	}
	if err := svc.CheckSetup(ctx, proxied(), svc.SetupToken()); err != nil {
		t.Fatalf("setup with token: %v", err)
	}
	// unlock_from cannot match an unknown client: fail closed, even when
	// 127.0.0.1 is listed.
	cfg.UnlockFrom = []string{"127.0.0.1/32", "10.0.0.0/8"}
	if err := CheckUnlockFrom(proxied(), cfg); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("unlock_from matched the proxy address: %v", err)
	}
	if err := CheckUnlockFrom(direct, cfg); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("unlock_from matched a direct loopback peer under insecure: %v", err)
	}
	// With trust_proxy the forwarded address is the client again.
	cfg.TrustProxy = true
	if err := CheckUnlockFrom(proxied(), cfg); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("trusted proxy, remote outside list: %v", err)
	}
	r := proxied()
	r.Header.Set("X-Forwarded-For", "10.4.5.6")
	if err := CheckUnlockFrom(r, cfg); err != nil {
		t.Fatalf("trusted proxy, remote inside list: %v", err)
	}
	if New(Options{Config: cfg}).SetupNeedsToken(r) != true {
		t.Fatal("forwarded 10.4.5.6 is not loopback")
	}

	// Default loopback listen, no insecure, proxy forwarding to it without
	// trust_proxy: the forwarding header alone marks the proxy.
	lcfg := loopbackCfg()
	lsvc := New(Options{Config: lcfg})
	if IsLoopbackRequest(proxied(), false) || !lsvc.SetupNeedsToken(proxied()) {
		t.Fatal("X-Forwarded-For on a loopback peer treated as loopback")
	}
	if err := lsvc.CheckSetup(ctx, proxied(), ""); !errors.Is(err, ErrSetupDenied) {
		t.Fatalf("proxied setup without token: %v", err)
	}
	for _, h := range []string{"X-Real-IP", "Forwarded"} {
		r := req("POST", "/v1/setup", "[::1]:1")
		r.Header.Set(h, "for="+remote)
		if IsLoopbackRequest(r, false) {
			t.Fatalf("%s on a loopback peer treated as loopback", h)
		}
	}
	lcfg.UnlockFrom = []string{"127.0.0.1/32"}
	if err := CheckUnlockFrom(proxied(), lcfg); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("unlock_from matched a proxied loopback peer: %v", err)
	}
	// A plain local request keeps its privileges.
	if !IsLoopbackClient(direct, lcfg) || lsvc.SetupNeedsToken(direct) {
		t.Fatal("direct loopback lost its privilege")
	}
	if err := CheckUnlockFrom(direct, lcfg); err != nil {
		t.Fatalf("direct loopback in unlock_from: %v", err)
	}
	if err := lsvc.CheckSetup(ctx, direct, ""); err != nil {
		t.Fatalf("direct loopback setup: %v", err)
	}
}

func TestSetupGate(t *testing.T) {
	ctx := context.Background()
	cfg := loopbackCfg()
	svc := New(Options{Config: cfg})
	tok := svc.SetupToken()
	if len(tok) != SetupTokenLen {
		t.Fatalf("token %q", tok)
	}
	if svc.SetupNeedsToken(req("POST", "/v1/setup", "127.0.0.1:1")) || !svc.SetupNeedsToken(req("POST", "/v1/setup", "203.0.113.1:1")) {
		t.Fatal("SetupNeedsToken")
	}
	if err := svc.CheckSetup(ctx, req("POST", "/v1/setup", "127.0.0.1:1"), ""); err != nil {
		t.Fatal("loopback refused")
	}
	if err := svc.CheckSetup(ctx, req("POST", "/v1/setup", "203.0.113.1:1"), ""); !errors.Is(err, ErrSetupDenied) || status(t, err) != 403 {
		t.Fatalf("remote without token: %v", err)
	}
	if err := svc.CheckSetup(ctx, req("POST", "/v1/setup", "203.0.113.1:1"), "wrong"); !errors.Is(err, ErrSetupDenied) {
		t.Fatal("wrong token")
	}
	if err := svc.CheckSetup(ctx, req("POST", "/v1/setup", "203.0.113.1:1"), " "+tok+"\n"); err != nil {
		t.Fatalf("right token: %v", err)
	}
	// A proxied loopback connection is not loopback once trust_proxy is on.
	pcfg := loopbackCfg()
	pcfg.TrustProxy = true
	psvc := New(Options{Config: pcfg})
	pr := req("POST", "/v1/setup", "127.0.0.1:1")
	pr.Header.Set("X-Forwarded-For", "203.0.113.1")
	if err := psvc.CheckSetup(ctx, pr, ""); err == nil {
		t.Fatal("proxied remote treated as loopback")
	}
	// Ten failures regenerate the token (2 already counted above).
	for i := 0; i < ratelimit.SetupAttempts-2; i++ {
		svc.CheckSetup(ctx, req("POST", "/v1/setup", "203.0.113.1:1"), "wrong")
	}
	if svc.SetupToken() == tok {
		t.Fatal("token not regenerated after 10 failures")
	}
	if err := svc.CheckSetup(ctx, req("POST", "/v1/setup", "203.0.113.1:1"), tok); err == nil {
		t.Fatal("old token still valid")
	}
	// Configured token is used as is.
	cfg.SetupToken = "fixed-token"
	fixed := New(Options{Config: cfg})
	if fixed.SetupToken() != "fixed-token" {
		t.Fatal("configured token")
	}
	if err := fixed.CheckSetup(ctx, req("POST", "/v1/setup", "203.0.113.1:1"), "fixed-token"); err != nil {
		t.Fatal(err)
	}
	fixed.SetupDone()
	if fixed.SetupToken() != "" || !fixed.SetupCompleted() {
		t.Fatal("SetupDone")
	}
	if err := fixed.CheckSetup(ctx, req("POST", "/v1/setup", "127.0.0.1:1"), ""); status(t, err) != 409 {
		t.Fatalf("after done: %v", err)
	}
}

func TestLoginLimitsAndAttempt(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, loopbackCfg())
	badPw := errors.New("vault: wrong password or corrupt vault")
	// 5 wrong passwords, then the backoff kicks in.
	for i := 0; i < ratelimit.LoginFailThreshold; i++ {
		err := e.svc.Attempt(ctx, req("POST", "/v1/auth/login", "10.0.0.1:1"), audit.EventLoginFail, func() error { return badPw })
		if !errors.Is(err, ErrBadPassword) || status(t, err) != 401 {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	err := e.svc.Attempt(ctx, req("POST", "/v1/auth/login", "10.0.0.1:1"), audit.EventLoginFail, func() error { return nil })
	if status(t, err) != 429 {
		t.Fatalf("backoff: %v", err)
	}
	var me *model.Error
	errors.As(err, &me)
	if me.RetryAfter != 1 {
		t.Fatalf("Retry-After %d", me.RetryAfter)
	}
	e.clock = e.clock.Add(time.Second)
	// Success resets the backoff and creates a session via Login.
	sess, err := e.svc.Login(ctx, req("POST", "/v1/auth/login", "10.0.0.1:1"), func() error { return nil })
	if err != nil || sess == nil {
		t.Fatalf("login: %v", err)
	}
	if e.svc.Limits.LoginBackoff.Failures("10.0.0.1") != 0 {
		t.Fatal("backoff not reset")
	}
	// Other verify errors pass through unchanged.
	busy := errors.New("vault: busy")
	if err := e.svc.Attempt(ctx, req("POST", "/v1/auth/login", "10.0.0.1:1"), audit.EventLoginFail, func() error { return busy }); !errors.Is(err, busy) {
		t.Fatalf("passthrough: %v", err)
	}
	// Per IP window: 10 attempts per 15 minutes (7 recorded so far on this
	// IP: 5 wrong, the login, the busy passthrough; the backoff refusal was
	// not recorded).
	for i := 0; i < 3; i++ {
		if err := e.svc.LoginLimit(req("POST", "/v1/auth/login", "10.0.0.1:1")); err != nil {
			t.Fatalf("limit %d: %v", i, err)
		}
	}
	err = e.svc.LoginLimit(req("POST", "/v1/auth/login", "10.0.0.1:1"))
	if status(t, err) != 429 {
		t.Fatalf("11th: %v", err)
	}
	errors.As(err, &me)
	if me.RetryAfter > 300 || me.RetryAfter < 1 {
		t.Fatalf("Retry-After cap: %d", me.RetryAfter)
	}
	// Global: 30 per 15 minutes across IPs (10 counted so far).
	for i := 0; i < 20; i++ {
		ip := "10.0.1." + string(rune('a'+i%26)) // not a valid IP string, still a distinct key
		if err := e.svc.LoginLimit(req("POST", "/v1/auth/login", ip+":1")); err != nil {
			t.Fatalf("global fill %d: %v", i, err)
		}
	}
	if err := e.svc.LoginLimit(req("POST", "/v1/auth/login", "10.0.2.2:1")); status(t, err) != 429 {
		t.Fatalf("global: %v", err)
	}
	// Recovery: 5 per hour.
	for i := 0; i < ratelimit.RecoverLimit; i++ {
		if err := e.svc.RecoverLimit(); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.svc.RecoverLimit(); status(t, err) != 429 {
		t.Fatal("recover limit")
	}
	// unlock_from is part of Attempt.
	cfg := loopbackCfg()
	cfg.UnlockFrom = []string{"10.0.0.0/8"}
	gated := New(Options{Store: e.st, Config: cfg, Now: e.now})
	if err := gated.Attempt(ctx, req("POST", "/v1/auth/login", "203.0.113.1:1"), audit.EventLoginFail, func() error { return nil }); !errors.Is(err, model.ErrForbidden) {
		t.Fatalf("unlock_from in Attempt: %v", err)
	}
	if !DefaultBadPassword(badPw) || DefaultBadPassword(nil) || DefaultBadPassword(busy) {
		t.Fatal("DefaultBadPassword")
	}
	// Audit events were recorded.
	joined := strings.Join(e.aud.events, ",")
	if !strings.Contains(joined, audit.EventLoginFail) || !strings.Contains(joined, audit.EventLoginOK) {
		t.Fatalf("audit %s", joined)
	}
}

func TestNoStore(t *testing.T) {
	svc := New(Options{Config: loopbackCfg()})
	ctx := context.Background()
	if _, err := svc.CreateSession(ctx, req("POST", "/", "127.0.0.1:1")); err == nil {
		t.Fatal("CreateSession without store")
	}
	if _, _, err := svc.CreateToken(ctx, "s", "n", "cli", "", 0); err == nil {
		t.Fatal("CreateToken without store")
	}
	if _, _, err := svc.CreatePairing(ctx, "s", ""); err == nil {
		t.Fatal("CreatePairing without store")
	}
	if _, err := svc.Authenticate(withBearer(req("GET", "/", "127.0.0.1:1"), "veil_x")); !errors.Is(err, model.ErrUnauthed) {
		t.Fatal("Authenticate without store")
	}
	if err := svc.Sweep(ctx); err == nil {
		t.Fatal("Sweep without store")
	}
}
