package httpapi

import (
	"strings"
	"testing"
)

// TestGenerators checks the three preview generators and their validation.
func TestGenerators(t *testing.T) {
	e := newEnv(t)

	// No body means the section 6 defaults.
	rr := e.do("POST", "/v1/generate/password", nil, asExt, nil)
	if rr.Code != 200 {
		t.Fatalf("default password: %d %s", rr.Code, rr.Body.String())
	}
	if v := decodeBody(t, rr)["value"].(string); len(v) != 20 {
		t.Fatalf("default length %d", len(v))
	}
	rr = e.do("POST", "/v1/generate/password", map[string]any{"length": 12, "lower": true, "digits": true, "min_digits": 1}, asCLI, nil)
	if v := decodeBody(t, rr)["value"].(string); rr.Code != 200 || len(v) != 12 || strings.ToLower(v) != v {
		t.Fatalf("custom password: %d %q", rr.Code, v)
	}
	rr = e.do("POST", "/v1/generate/password", map[string]any{"passphrase": map[string]any{"words": 4, "separator": "-", "capitalize": true, "number": true}}, asSession, nil)
	if v := decodeBody(t, rr)["value"].(string); rr.Code != 200 || strings.Count(v, "-") != 3 {
		t.Fatalf("passphrase: %d %q", rr.Code, v)
	}
	rr = e.do("POST", "/v1/generate/password", map[string]any{"length": 3, "lower": true}, asSession, nil)
	if rr.Code != 422 || errCode(t, rr) != "invalid" {
		t.Fatalf("too short: %d %s", rr.Code, rr.Body.String())
	}
	rr = e.do("POST", "/v1/generate/password", []byte("nope"), asSession, nil)
	if rr.Code != 400 {
		t.Fatalf("malformed: %d", rr.Code)
	}

	rr = e.do("POST", "/v1/generate/username", nil, asExt, nil)
	v := decodeBody(t, rr)["value"].(string)
	if rr.Code != 200 || v == "" {
		t.Fatalf("username: %d %q", rr.Code, v)
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			t.Fatalf("username %q is not alphanumeric", v)
		}
	}

	rr = e.do("POST", "/v1/generate/alias", map[string]any{"format": "words", "site": "acme.example"}, asSession, nil)
	if rr.Code != 200 {
		t.Fatalf("alias: %d %s", rr.Code, rr.Body.String())
	}
	checkSchema(t, "alias_preview.json", rr.Body.Bytes())
	rr = e.do("POST", "/v1/generate/alias", map[string]any{"format": "bogus"}, asSession, nil)
	if rr.Code != 422 {
		t.Fatalf("bad format: %d %s", rr.Code, rr.Body.String())
	}
}
