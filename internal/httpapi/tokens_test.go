package httpapi

import (
	"encoding/json"
	"testing"
)

// TestPairingAndTokens pairs an extension through a code, lists and mints
// tokens and revokes one.
func TestPairingAndTokens(t *testing.T) {
	e := newEnv(t)

	// The CLI may start a pairing too (veil pair).
	rr := e.do("POST", "/v1/pairing", map[string]any{"name": "Laptop Chrome"}, asCLI, nil)
	if rr.Code != 201 {
		t.Fatalf("pairing: %d %s", rr.Code, rr.Body.String())
	}
	code := decodeBody(t, rr)["code"].(string)

	rr = e.do("POST", "/v1/pair", map[string]any{"code": "000-000-000", "name": "x"}, asNobody, map[string]string{"Origin": "chrome-extension://zzz"})
	if rr.Code != 400 || errCode(t, rr) != "invalid_code" {
		t.Fatalf("wrong code: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("POST", "/v1/pair", map[string]any{"name": "x"}, asNobody, nil)
	if rr.Code != 422 {
		t.Fatalf("missing code: %d", rr.Code)
	}
	// A valid code without an extension Origin is a 422 on the origin
	// field and does not consume the code (the ext token is origin bound).
	for _, origin := range []string{"", "https://evil.example"} {
		var hdr map[string]string
		if origin != "" {
			hdr = map[string]string{"Origin": origin}
		}
		rr = e.do("POST", "/v1/pair", map[string]any{"code": code, "name": "x"}, asNobody, hdr)
		if rr.Code != 422 || errCode(t, rr) != "invalid" {
			t.Fatalf("pair without extension origin %q: %d %s", origin, rr.Code, rr.Body.String())
		}
		var body struct {
			Error struct {
				Fields map[string]string `json:"fields"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body.Error.Fields["origin"] == "" {
			t.Fatalf("pair without extension origin %q: fields.origin missing in %s", origin, rr.Body.String())
		}
	}
	rr = e.do("POST", "/v1/pair", map[string]any{"code": code, "name": "Laptop Chrome"}, asNobody, map[string]string{"Origin": "chrome-extension://paired"})
	if rr.Code != 201 {
		t.Fatalf("pair: %d %s", rr.Code, rr.Body.String())
	}
	checkSchema(t, "pair.json", rr.Body.Bytes())
	paired := decodeBody(t, rr)
	if paired["server_name"] != "127.0.0.1" {
		t.Fatalf("server_name %v", paired["server_name"])
	}
	token := paired["token"].(string)
	// The code is single use.
	rr = e.do("POST", "/v1/pair", map[string]any{"code": code, "name": "again"}, asNobody, map[string]string{"Origin": "chrome-extension://paired"})
	if rr.Code != 400 {
		t.Fatalf("reused code: %d", rr.Code)
	}

	// The paired token works from its origin only.
	rr = e.do("GET", "/v1/auth/session", nil, asNobody, map[string]string{"Authorization": "Bearer " + token, "Origin": "chrome-extension://paired"})
	if b := decodeBody(t, rr); rr.Code != 200 || b["scope"] != "ext" {
		t.Fatalf("paired session: %d %v", rr.Code, b)
	}
	rr = e.do("GET", "/v1/auth/session", nil, asNobody, map[string]string{"Authorization": "Bearer " + token})
	if rr.Code != 403 {
		t.Fatalf("paired token without origin: %d", rr.Code)
	}

	// The list shows it with its origin; the paired token may not list.
	rr = e.do("GET", "/v1/tokens", nil, asSession, nil)
	found := false
	var list []map[string]any
	for _, it := range decodeBody2(t, rr) {
		list = append(list, it)
		if it["name"] == "Laptop Chrome" && it["origin"] == "chrome-extension://paired" && it["scope"] == "ext" {
			found = true
		}
	}
	if !found {
		t.Fatalf("paired token not listed: %v", list)
	}

	// Minting: cli or smtp only, name required.
	rr = e.do("POST", "/v1/tokens", map[string]any{"name": "x", "scope": "ext"}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("ext scope: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("POST", "/v1/tokens", map[string]any{"scope": "cli"}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("no name: %d", rr.Code)
	}
	rr = e.do("POST", "/v1/tokens", map[string]any{"name": "mail client", "scope": "smtp"}, asSession, nil)
	if rr.Code != 201 {
		t.Fatalf("smtp token: %d %s", rr.Code, rr.Body.String())
	}
	smtpTok := decodeBody(t, rr)["token"].(string)
	// smtp tokens never authenticate HTTP.
	rr = e.do("GET", "/v1/auth/session", nil, asNobody, map[string]string{"Authorization": "Bearer " + smtpTok})
	if rr.Code != 401 {
		t.Fatalf("smtp token on http: %d", rr.Code)
	}

	// Revoke.
	rr = e.do("DELETE", "/v1/tokens/doesnotexist", nil, asSession, nil)
	if rr.Code != 404 {
		t.Fatalf("revoke unknown: %d", rr.Code)
	}
	rr = e.do("DELETE", "/v1/tokens/"+e.tokenID, nil, asSession, nil)
	if rr.Code != 204 {
		t.Fatalf("revoke: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("DELETE", "/v1/tokens/"+e.tokenID, nil, asSession, nil)
	if rr.Code != 404 {
		t.Fatalf("revoke twice: %d", rr.Code)
	}
	for _, it := range decodeBody2(t, e.do("GET", "/v1/tokens", nil, asSession, nil)) {
		if it["id"] == e.tokenID {
			t.Fatal("revoked token still listed")
		}
	}
}
