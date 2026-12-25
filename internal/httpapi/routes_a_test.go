package httpapi

// One table-driven test over every route of HTTP API A (section 15): for
// each route the wrong method is 405, a missing credential is 401, an
// excluded scope is 403, a locked vault is 423 on U routes, and the success
// body matches its section 6 schema in testdata/schemas. Rows run in order
// because later rows use what earlier ones created.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type routeCase struct {
	name   string
	method string
	path   func(e *env) string
	access Access
	body   func(e *env) any
	hdr    func(e *env) map[string]string
	want   int
	schema string
	after  func(t *testing.T, e *env, rr *httptest.ResponseRecorder)
}

func fixed(p string) func(*env) string { return func(*env) string { return p } }

func jsonBody(v map[string]any) func(*env) any { return func(*env) any { return v } }

const routeCSV = "name,url,username,password,totp\nAcme,https://acme.example/login,bob,secret1,JBSWY3DPEHPK3PXP\nShop,shop.example,alice,secret2,\n"

func apiARoutes() []routeCase {
	return []routeCase{
		{name: "GET /v1/setup", method: "GET", path: fixed("/v1/setup"), access: P, want: 200, schema: "setup_status.json"},
		{name: "POST /v1/setup after setup", method: "POST", path: fixed("/v1/setup"), access: P,
			body: jsonBody(map[string]any{"password": "another password"}), want: 409, schema: "error.json"},
		{name: "POST /v1/auth/login", method: "POST", path: fixed("/v1/auth/login"), access: P,
			body: func(e *env) any { return map[string]any{"password": e.password} }, want: 200, schema: "login.json"},
		{name: "GET /v1/auth/session", method: "GET", path: fixed("/v1/auth/session"), access: S | E | C, want: 200, schema: "session.json"},
		{name: "GET /v1/sessions", method: "GET", path: fixed("/v1/sessions"), access: S, want: 501, schema: "error.json"},
		{name: "DELETE /v1/sessions/{id}", method: "DELETE", path: fixed("/v1/sessions/abc"), access: S, want: 501, schema: "error.json"},

		{name: "GET /v1/vault/status", method: "GET", path: fixed("/v1/vault/status"), access: S | E | C, want: 200, schema: "vault_status.json"},
		{name: "POST /v1/vault/unlock", method: "POST", path: fixed("/v1/vault/unlock"), access: S | E | C,
			body: func(e *env) any { return map[string]any{"password": e.password} }, want: 204},
		{name: "POST /v1/vault/lock", method: "POST", path: fixed("/v1/vault/lock"), access: S | E | C, want: 204,
			after: func(t *testing.T, e *env, _ *httptest.ResponseRecorder) {
				if !e.v.Locked() {
					t.Fatal("vault still unlocked after lock")
				}
			}},
		{name: "POST /v1/vault/password", method: "POST", path: fixed("/v1/vault/password"), access: S | C | U,
			body: func(e *env) any {
				return map[string]any{"current_password": e.password, "new_password": e.password + " two"}
			},
			want: 204, after: func(_ *testing.T, e *env, _ *httptest.ResponseRecorder) { e.password += " two" }},
		{name: "POST /v1/vault/recovery-key/rotate", method: "POST", path: fixed("/v1/vault/recovery-key/rotate"), access: S | U,
			body: func(e *env) any { return map[string]any{"password": e.password} }, want: 200, schema: "recovery_key.json",
			after: func(t *testing.T, e *env, rr *httptest.ResponseRecorder) {
				rk := decodeBody(t, rr)["recovery_key"].(string)
				if rk == e.recoveryKey {
					t.Fatal("rotate returned the same recovery key")
				}
				e.recoveryKey = rk
			}},
		{name: "POST /v1/vault/recover", method: "POST", path: fixed("/v1/vault/recover"), access: P,
			body: func(e *env) any {
				return map[string]any{"recovery_key": e.recoveryKey, "new_password": "recovered password"}
			},
			want: 200, schema: "recovery_key.json",
			after: func(t *testing.T, e *env, rr *httptest.ResponseRecorder) {
				e.recoveryKey = decodeBody(t, rr)["recovery_key"].(string)
				e.password = "recovered password"
				// Recovery revokes every session and every API token.
				if rr := e.do("GET", "/v1/auth/session", nil, asSession, nil); rr.Code != 401 {
					t.Fatalf("old session after recover: %d", rr.Code)
				}
				if rr := e.do("GET", "/v1/auth/session", nil, asCLI, nil); rr.Code != 401 {
					t.Fatalf("old cli token after recover: %d", rr.Code)
				}
				if rr := e.do("GET", "/v1/auth/session", nil, asExt, nil); rr.Code != 401 {
					t.Fatalf("old ext token after recover: %d", rr.Code)
				}
				e.login()
				e.mintTokens()
			}},
		{name: "POST /v1/vault/device-key", method: "POST", path: fixed("/v1/vault/device-key"), access: S | C | U,
			body: func(e *env) any { return map[string]any{"password": e.password, "enable": true} }, want: 204},

		{name: "POST /v1/pairing", method: "POST", path: fixed("/v1/pairing"), access: S | C,
			body: jsonBody(map[string]any{"name": "Laptop Chrome"}), want: 201, schema: "pairing.json",
			after: func(t *testing.T, e *env, rr *httptest.ResponseRecorder) {
				e.pairCode = decodeBody(t, rr)["code"].(string)
			}},
		{name: "POST /v1/pair", method: "POST", path: fixed("/v1/pair"), access: P,
			body: func(e *env) any { return map[string]any{"code": e.pairCode, "name": "Laptop Chrome"} },
			hdr:  func(e *env) map[string]string { return map[string]string{"Origin": e.extOrigin} },
			want: 201, schema: "pair.json"},
		{name: "GET /v1/tokens", method: "GET", path: fixed("/v1/tokens"), access: S | C, want: 200, schema: "tokens.json"},
		{name: "POST /v1/tokens", method: "POST", path: fixed("/v1/tokens"), access: S | C,
			body: jsonBody(map[string]any{"name": "scripts", "scope": "cli", "expires_in_seconds": 3600}), want: 201, schema: "token_created.json"},
		{name: "DELETE /v1/tokens/{id}", method: "DELETE", path: func(e *env) string { return "/v1/tokens/" + e.tokenID }, access: S | C, want: 204},

		{name: "POST /v1/identities", method: "POST", path: fixed("/v1/identities"), access: S | E | C | U,
			body: jsonBody(map[string]any{"label": "Acme", "host": "https://acme.example/login", "want": []string{"username", "password"}}),
			want: 201, schema: "identity_detail.json",
			after: func(t *testing.T, e *env, rr *httptest.ResponseRecorder) {
				b := decodeBody(t, rr)
				e.identityID = b["id"].(string)
				if b["username"] == "" || b["password"] == "" {
					t.Fatalf("generated values missing: %v", b)
				}
			}},
		{name: "GET /v1/identities", method: "GET", path: fixed("/v1/identities?host=https://www.acme.example/x&top_host=acme.example"), access: S | E | C | U,
			want: 200, schema: "identity_list.json",
			after: func(t *testing.T, e *env, rr *httptest.ResponseRecorder) {
				b := decodeBody(t, rr)
				if b["site"] != "acme.example" {
					t.Fatalf("site %v", b["site"])
				}
				if n := len(b["items"].([]any)); n != 1 {
					t.Fatalf("items %d", n)
				}
			}},
		{name: "GET /v1/identities/{id}", method: "GET", path: func(e *env) string { return "/v1/identities/" + e.identityID }, access: S | E | C | U, want: 200, schema: "identity_detail.json"},
		{name: "PATCH /v1/identities/{id}", method: "PATCH", path: func(e *env) string { return "/v1/identities/" + e.identityID }, access: S | E | C | U,
			body: jsonBody(map[string]any{"favorite": true, "notes": "hello"}), want: 200, schema: "identity_detail.json"},
		{name: "POST /v1/identities/{id}/generate", method: "POST", path: func(e *env) string { return "/v1/identities/" + e.identityID + "/generate" }, access: S | E | C | U,
			body: jsonBody(map[string]any{"field": "password"}), want: 200, schema: "value.json"},
		{name: "GET /v1/identities/{id}/fill", method: "GET", path: func(e *env) string { return "/v1/identities/" + e.identityID + "/fill" }, access: S | E | U, want: 200, schema: "fill.json"},
		{name: "PUT /v1/identities/{id}/totp", method: "PUT", path: func(e *env) string { return "/v1/identities/" + e.identityID + "/totp" }, access: S | E | C | U,
			body: jsonBody(map[string]any{"secret": "JBSWY3DPEHPK3PXP", "issuer": "Acme"}), want: 200, schema: "totp_code.json"},
		{name: "GET /v1/identities/{id}/totp", method: "GET", path: func(e *env) string { return "/v1/identities/" + e.identityID + "/totp" }, access: S | E | C | U, want: 200, schema: "totp_code.json"},
		{name: "DELETE /v1/identities/{id}/totp", method: "DELETE", path: func(e *env) string { return "/v1/identities/" + e.identityID + "/totp" }, access: S | E | C | U, want: 204},
		{name: "GET /v1/identities/{id}/otp-codes", method: "GET", path: func(e *env) string { return "/v1/identities/" + e.identityID + "/otp-codes" }, access: S | E | U, want: 200, schema: "otp_codes.json"},
		{name: "GET /v1/identities/{id}/history", method: "GET", path: func(e *env) string { return "/v1/identities/" + e.identityID + "/history" }, access: S | U, want: 200, schema: "history.json",
			after: func(t *testing.T, _ *env, rr *httptest.ResponseRecorder) {
				var hist []any
				_ = json.Unmarshal(rr.Body.Bytes(), &hist)
				if len(hist) != 1 {
					t.Fatalf("history after one regeneration: %d entries", len(hist))
				}
			}},
		{name: "POST /v1/identities/{id}/fields", method: "POST", path: func(e *env) string { return "/v1/identities/" + e.identityID + "/fields" }, access: S | U,
			body: jsonBody(map[string]any{"kind": "text", "label": "PIN", "value": "1234", "sensitive": true}), want: 201, schema: "field.json",
			after: func(t *testing.T, e *env, rr *httptest.ResponseRecorder) {
				e.fieldID = decodeBody(t, rr)["id"].(string)
			}},
		{name: "GET /v1/identities/{id}/fields", method: "GET", path: func(e *env) string { return "/v1/identities/" + e.identityID + "/fields" }, access: S | U, want: 200, schema: "fields.json"},
		{name: "PATCH /v1/fields/{fid}", method: "PATCH", path: func(e *env) string { return "/v1/fields/" + e.fieldID }, access: S | U,
			body: jsonBody(map[string]any{"label": "Code"}), want: 200, schema: "field.json"},
		{name: "DELETE /v1/fields/{fid}", method: "DELETE", path: func(e *env) string { return "/v1/fields/" + e.fieldID }, access: S | U, want: 204},
		{name: "GET /v1/identities/{id}/messages", method: "GET", path: func(e *env) string { return "/v1/identities/" + e.identityID + "/messages?limit=3" }, access: S | E | U, want: 200, schema: "messages_list.json"},
		{name: "DELETE /v1/identities/{id}", method: "DELETE", path: func(e *env) string { return "/v1/identities/" + e.identityID }, access: S | C, want: 204},
		{name: "POST /v1/identities/{id}/restore", method: "POST", path: func(e *env) string { return "/v1/identities/" + e.identityID + "/restore" }, access: S | C, want: 200, schema: "identity_detail.json",
			after: func(t *testing.T, _ *env, rr *httptest.ResponseRecorder) {
				if decodeBody(t, rr)["deleted_at"].(float64) != 0 {
					t.Fatal("restored identity still deleted")
				}
			}},

		{name: "POST /v1/generate/password", method: "POST", path: fixed("/v1/generate/password"), access: S | E | C,
			body: jsonBody(map[string]any{"length": 24, "upper": true, "lower": true, "digits": true, "symbols": true, "min_digits": 1, "min_symbols": 1}),
			want: 200, schema: "value.json"},
		{name: "POST /v1/generate/username", method: "POST", path: fixed("/v1/generate/username"), access: S | E | C, want: 200, schema: "value.json"},
		{name: "POST /v1/generate/alias", method: "POST", path: fixed("/v1/generate/alias"), access: S | E | C,
			body: jsonBody(map[string]any{"format": "words"}), want: 200, schema: "alias_preview.json"},

		{name: "GET /v1/settings", method: "GET", path: fixed("/v1/settings"), access: S | E | C, want: 200, schema: "settings.json"},
		{name: "PATCH /v1/settings", method: "PATCH", path: fixed("/v1/settings"), access: S | C,
			body: jsonBody(map[string]any{"password_length": 24, "banner_enabled": false}), want: 200, schema: "settings.json",
			after: func(t *testing.T, _ *env, rr *httptest.ResponseRecorder) {
				b := decodeBody(t, rr)
				if b["password_length"] != "24" || b["banner_enabled"] != "0" {
					t.Fatalf("patched settings %v", b)
				}
			}},
		{name: "GET /v1/secrets", method: "GET", path: fixed("/v1/secrets"), access: S | C, want: 200, schema: "secrets.json"},
		{name: "PUT /v1/secrets/{key}", method: "PUT", path: fixed("/v1/secrets/relay_password"), access: S | C,
			body: jsonBody(map[string]any{"value": "hunter2"}), want: 204},
		{name: "DELETE /v1/secrets/{key}", method: "DELETE", path: fixed("/v1/secrets/relay_password"), access: S | C, want: 204},
		{name: "POST /v1/egress/test", method: "POST", path: fixed("/v1/egress/test"), access: S | C,
			body: jsonBody(map[string]any{"to": "me@example.com"}), want: 200, schema: "egress_test.json"},

		{name: "POST /v1/import", method: "POST", path: fixed("/v1/import"), access: S | C | U,
			body: func(e *env) any { b, _ := e.importUpload(routeCSV); return b },
			hdr: func(e *env) map[string]string {
				_, ct := e.importUpload(routeCSV)
				return map[string]string{"Content-Type": ct}
			},
			want: 200, schema: "import_preview.json",
			after: func(t *testing.T, e *env, rr *httptest.ResponseRecorder) {
				b := decodeBody(t, rr)
				e.uploadID = b["upload_id"].(string)
				if b["detected_format"] != "generic" {
					t.Fatalf("format %v", b["detected_format"])
				}
			}},
		{name: "POST /v1/import/commit", method: "POST", path: fixed("/v1/import/commit"), access: S | C | U,
			body: func(e *env) any {
				return map[string]any{"upload_id": e.uploadID, "mapping": map[string]string{"label": "name", "sites": "url", "username": "username", "password": "password", "totp": "totp"}, "extra_columns": "notes"}
			},
			want: 200, schema: "import_result.json",
			after: func(t *testing.T, _ *env, rr *httptest.ResponseRecorder) {
				b := decodeBody(t, rr)
				if b["created"].(float64) != 2 || b["skipped"].(float64) != 0 {
					t.Fatalf("import result %v", b)
				}
			}},
		{name: "POST /v1/export", method: "POST", path: fixed("/v1/export"), access: S | C | U,
			body: func(e *env) any { return map[string]any{"password": e.password, "format": "json"} },
			want: 200, schema: "export.json",
			after: func(t *testing.T, _ *env, rr *httptest.ResponseRecorder) {
				cd := rr.Header().Get("Content-Disposition")
				if !strings.HasPrefix(cd, `attachment; filename="veil-export-`) || !strings.HasSuffix(cd, `.json"`) {
					t.Fatalf("content disposition %q", cd)
				}
				if n := len(decodeBody(t, rr)["identities"].([]any)); n != 3 {
					t.Fatalf("exported %d identities, want 3", n)
				}
			}},

		{name: "GET /v1/audit", method: "GET", path: fixed("/v1/audit?limit=10"), access: S | C, want: 200, schema: "audit.json"},
		{name: "GET /v1/doctor", method: "GET", path: fixed("/v1/doctor"), access: S | C, want: 200, schema: "doctor.json"},
	}
}

// wrongMethod is a method no route registers, so every known path answers
// 405 for it.
const wrongMethod = "TRACE"

func TestAPIARoutes(t *testing.T) {
	e := newEnv(t)
	clock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer clock.Close()
	saved := ClockReferenceURL
	ClockReferenceURL = clock.URL
	defer func() { ClockReferenceURL = saved }()

	for _, rc := range apiARoutes() {
		rc := rc
		ok := t.Run(rc.name, func(t *testing.T) {
			e.t = t
			e.ensureUnlocked()
			path := rc.path(e)
			body := func() any {
				if rc.body == nil {
					return nil
				}
				return rc.body(e)
			}
			hdr := func() map[string]string {
				if rc.hdr == nil {
					return nil
				}
				return rc.hdr(e)
			}

			// Wrong method: JSON 405 with Allow naming the right one.
			rr := e.do(wrongMethod, strings.SplitN(path, "?", 2)[0], nil, asSession, nil)
			if rr.Code != 405 || errCode(t, rr) != "method_not_allowed" {
				t.Fatalf("wrong method: %d %s", rr.Code, rr.Body.String())
			}
			if allow := rr.Header().Get("Allow"); !strings.Contains(allow, rc.method) {
				t.Fatalf("Allow %q lacks %s", allow, rc.method)
			}

			if rc.access&(S|E|C) != 0 {
				// No credential.
				rr = e.do(rc.method, path, body(), asNobody, hdr())
				if rr.Code != 401 || errCode(t, rr) != "unauthenticated" {
					t.Fatalf("no credential: %d %s", rr.Code, rr.Body.String())
				}
				checkSchema(t, "error.json", rr.Body.Bytes())
				// A credential the legend excludes.
				switch {
				case rc.access&E == 0:
					rr = e.do(rc.method, path, body(), asExt, hdr())
					if rr.Code != 403 || errCode(t, rr) != "scope" {
						t.Fatalf("ext token: %d %s", rr.Code, rr.Body.String())
					}
				case rc.access&C == 0:
					rr = e.do(rc.method, path, body(), asCLI, hdr())
					if rr.Code != 403 || errCode(t, rr) != "scope" {
						t.Fatalf("cli token: %d %s", rr.Code, rr.Body.String())
					}
				}
			}

			if rc.access&U != 0 {
				e.v.Lock()
				rr = e.do(rc.method, path, body(), asSession, hdr())
				if rr.Code != 423 || errCode(t, rr) != "vault_locked" {
					t.Fatalf("locked: %d %s", rr.Code, rr.Body.String())
				}
				e.ensureUnlocked()
			}

			mode := asSession
			switch {
			case rc.access&S != 0 || rc.access == P:
				mode = asSession
			case rc.access&C != 0:
				mode = asCLI
			default:
				mode = asExt
			}
			rr = e.do(rc.method, path, body(), mode, hdr())
			if rr.Code != rc.want {
				t.Fatalf("status %d, want %d: %s", rr.Code, rc.want, rr.Body.String())
			}
			if rc.want == 204 {
				if rr.Body.Len() != 0 {
					t.Fatalf("204 with body %q", rr.Body.String())
				}
			} else if rc.schema != "" {
				if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
					t.Fatalf("content type %q", ct)
				}
				checkSchema(t, rc.schema, rr.Body.Bytes())
			}
			if rc.after != nil {
				rc.after(t, e, rr)
			}
		})
		if !ok {
			t.Fatalf("stopping after %s: later rows depend on it", rc.name)
		}
	}
}
