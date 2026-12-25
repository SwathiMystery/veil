package httpapi

import (
	"testing"
)

// TestSettingsAndSecrets covers value coercion, validation, the secret
// list and the egress test.
func TestSettingsAndSecrets(t *testing.T) {
	e := newEnv(t)

	rr := e.do("GET", "/v1/settings", nil, asExt, nil)
	if rr.Code != 200 {
		t.Fatalf("ext reads settings: %d", rr.Code)
	}
	all := decodeBody(t, rr)
	if all["idle_lock_seconds"] != "43200" || all["egress_mode"] != "none" {
		t.Fatalf("defaults %v", all)
	}

	rr = e.do("PATCH", "/v1/settings", map[string]any{"password_length": 32, "banner_enabled": true, "relay_host": "smtp.example.com"}, asCLI, nil)
	if rr.Code != 200 {
		t.Fatalf("patch: %d %s", rr.Code, rr.Body.String())
	}
	all = decodeBody(t, rr)
	if all["password_length"] != "32" || all["banner_enabled"] != "1" || all["relay_host"] != "smtp.example.com" {
		t.Fatalf("patched %v", all)
	}
	// "" resets to the default.
	rr = e.do("PATCH", "/v1/settings", map[string]any{"password_length": ""}, asSession, nil)
	if all = decodeBody(t, rr); rr.Code != 200 || all["password_length"] != "20" {
		t.Fatalf("reset: %d %v", rr.Code, all["password_length"])
	}
	rr = e.do("PATCH", "/v1/settings", map[string]any{"bogus_key": "x"}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("unknown key: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("PATCH", "/v1/settings", map[string]any{"password_length": []int{1}}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("array value: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("PATCH", "/v1/settings", map[string]any{"egress_mode": "direct"}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("direct egress accepted: %d %s", rr.Code, rr.Body.String())
	}

	rr = e.do("PUT", "/v1/secrets/bogus", map[string]any{"value": "x"}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("unknown secret: %d", rr.Code)
	}
	rr = e.do("PUT", "/v1/secrets/cf_api_token", map[string]any{"value": ""}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("empty secret: %d", rr.Code)
	}
	rr = e.do("PUT", "/v1/secrets/cf_api_token", map[string]any{"value": "cf-token-123"}, asCLI, nil)
	if rr.Code != 204 {
		t.Fatalf("set secret: %d %s", rr.Code, rr.Body.String())
	}
	secretSet := func(key string) bool {
		for _, s := range decodeBody2(t, e.do("GET", "/v1/secrets", nil, asSession, nil)) {
			if s["key"] == key {
				return s["set"] == true
			}
		}
		t.Fatalf("secret %s not listed", key)
		return false
	}
	if !secretSet("cf_api_token") {
		t.Fatal("secret not marked set")
	}
	rr = e.do("DELETE", "/v1/secrets/cf_api_token", nil, asSession, nil)
	if rr.Code != 204 {
		t.Fatalf("delete secret: %d", rr.Code)
	}
	if secretSet("cf_api_token") {
		t.Fatal("secret still set after delete")
	}

	rr = e.do("POST", "/v1/egress/test", map[string]any{}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("egress test without to: %d", rr.Code)
	}
	rr = e.do("POST", "/v1/egress/test", map[string]any{"to": "me@example.com"}, asSession, nil)
	if rr.Code != 200 || decodeBody(t, rr)["ok"] != true {
		t.Fatalf("egress test: %d %s", rr.Code, rr.Body.String())
	}
	if len(e.mail.egressTo) != 1 || e.mail.egressTo[0] != "me@example.com" {
		t.Fatalf("egress test recipients %v", e.mail.egressTo)
	}

	// Secrets and writes are audited by key, never by value.
	for _, it := range decodeBody2(t, e.do("GET", "/v1/audit?limit=200", nil, asSession, nil)) {
		if d, _ := it["detail"].(string); d == "cf-token-123" {
			t.Fatal("secret value reached the audit log")
		}
	}
}
