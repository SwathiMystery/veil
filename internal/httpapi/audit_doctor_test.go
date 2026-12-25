package httpapi

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// decodeBody2 decodes a JSON array of objects.
func decodeBody2(t *testing.T, rr *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("array body %q: %v", rr.Body.String(), err)
	}
	return out
}

// TestAuditList checks ordering, limit and the before cursor.
func TestAuditList(t *testing.T) {
	e := newEnv(t)
	rr := e.do("GET", "/v1/audit", nil, asCLI, nil)
	if rr.Code != 200 {
		t.Fatalf("audit: %d %s", rr.Code, rr.Body.String())
	}
	all := decodeBody2(t, rr)
	events := map[string]bool{}
	for i, it := range all {
		events[it["event"].(string)] = true
		if i > 0 && it["id"].(float64) >= all[i-1]["id"].(float64) {
			t.Fatalf("audit not newest first: %v", all)
		}
	}
	if !events["setup_ok"] || !events["login_ok"] {
		t.Fatalf("events %v", events)
	}
	rr = e.do("GET", "/v1/audit?limit=1", nil, asSession, nil)
	one := decodeBody2(t, rr)
	if len(one) != 1 {
		t.Fatalf("limit 1 gave %d", len(one))
	}
	before := int(one[0]["id"].(float64))
	rr = e.do("GET", "/v1/audit?before="+itoa(before), nil, asSession, nil)
	for _, it := range decodeBody2(t, rr) {
		if int(it["id"].(float64)) >= before {
			t.Fatalf("before ignored: %v", it)
		}
	}
	if rr = e.do("GET", "/v1/audit?before=-1", nil, asSession, nil); rr.Code != 422 {
		t.Fatalf("bad before: %d", rr.Code)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func doctorMap(t *testing.T, rr *httptest.ResponseRecorder) map[string]map[string]any {
	t.Helper()
	if rr.Code != 200 {
		t.Fatalf("doctor: %d %s", rr.Code, rr.Body.String())
	}
	checkSchema(t, "doctor.json", rr.Body.Bytes())
	out := map[string]map[string]any{}
	for _, c := range decodeBody2(t, rr) {
		out[c["check"].(string)] = c
	}
	return out
}

// TestDoctor runs the checklist against a fresh install, then with a
// Cloudflare domain, a token and a dead relay.
func TestDoctor(t *testing.T) {
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/health" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"version":"test"}`))
			return
		}
		w.WriteHeader(200)
	}))
	defer health.Close()
	saved := ClockReferenceURL
	ClockReferenceURL = health.URL + "/clock"
	defer func() { ClockReferenceURL = saved }()

	e := newBareEnvWith(t, func(c *config.Config) { c.PublicURL = health.URL })
	rr := e.do("POST", "/v1/setup", map[string]any{"password": e.password, "kdf": kdfFast}, asNobody, nil)
	if rr.Code != 201 {
		t.Fatalf("setup: %d %s", rr.Code, rr.Body.String())
	}
	e.login()

	checks := doctorMap(t, e.do("GET", "/v1/doctor", nil, asSession, nil))
	want := map[string]bool{
		"db_writable": true, "service_key": true, "tls": true, "public_url": true,
		"cloudflare_token": true, "egress_login": false, "dns": false,
		"port25_outbound": true, "outbox_backlog": true, "clock_skew": true,
		"trust_proxy": true,
	}
	for name, ok := range want {
		c, found := checks[name]
		if !found {
			t.Fatalf("check %s missing: %v", name, checks)
		}
		if c["ok"] != ok {
			t.Fatalf("check %s ok=%v want %v (%v)", name, c["ok"], ok, c["detail"])
		}
	}
	if !strings.Contains(checks["egress_login"]["detail"].(string), "egress_mode is none") {
		t.Fatalf("egress detail %v", checks["egress_login"]["detail"])
	}
	// The rss row measures this process. Under the race detector on Linux the
	// test binary itself exceeds the 50 MB gate, so only the row's presence and
	// detail format are asserted; scripts/smoke.sh gates the real server.
	if _, found := checks["rss"]; !found {
		t.Fatalf("check rss missing: %v", checks)
	}
	if !strings.Contains(checks["rss"]["detail"].(string), " MB") {
		t.Fatalf("rss detail %v", checks["rss"]["detail"])
	}

	// A Cloudflare domain with a token: zone routing and DNS rows appear.
	ctx := t.Context()
	dom := &model.Domain{ID: ids.New(), Name: "fake.test", Backend: model.BackendCloudflareRules, CFZoneID: "zone1"}
	if err := store.InsertDomain(ctx, e.st.DB, dom); err != nil {
		t.Fatal(err)
	}
	if rr := e.do("PUT", "/v1/secrets/cf_api_token", map[string]any{"value": "tok"}, asSession, nil); rr.Code != 204 {
		t.Fatalf("secret: %d", rr.Code)
	}
	// A relay that refuses connections.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	rr = e.do("PATCH", "/v1/settings", map[string]any{"egress_mode": "relay", "relay_host": "127.0.0.1", "relay_port": port, "relay_username": "u"}, asSession, nil)
	if rr.Code != 200 {
		t.Fatalf("settings: %d %s", rr.Code, rr.Body.String())
	}
	if rr := e.do("PUT", "/v1/secrets/relay_password", map[string]any{"value": "p"}, asSession, nil); rr.Code != 204 {
		t.Fatalf("relay secret: %d", rr.Code)
	}

	checks = doctorMap(t, e.do("GET", "/v1/doctor", nil, asSession, nil))
	if c := checks["cloudflare_token"]; c["ok"] != true || !strings.Contains(c["detail"].(string), "1 zones") {
		t.Fatalf("cloudflare_token %v", c)
	}
	if c := checks["zone_routing:fake.test"]; c == nil || c["ok"] != true {
		t.Fatalf("zone_routing %v", c)
	}
	if c := checks["dns:fake.test"]; c == nil || c["ok"] != true {
		t.Fatalf("dns %v", c)
	}
	if c := checks["egress_login"]; c["ok"] != false || !strings.Contains(c["detail"].(string), "127.0.0.1:") {
		t.Fatalf("egress_login %v", c)
	}
}

// TestDoctorWithoutServices reports missing wiring instead of panicking.
func TestDoctorWithoutServices(t *testing.T) {
	saved := ClockReferenceURL
	ClockReferenceURL = ""
	defer func() { ClockReferenceURL = saved }()
	sess := Principal{Kind: KindSession, ID: "abcdefghijklmnop"}
	h := buildAPIA(config.Defaults(), Deps{Auth: fakeAuth{p: sess}})
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/v1/doctor", nil))
	checks := doctorMap(t, rr)
	for _, name := range []string{"db_writable", "service_key", "egress_login", "outbox_backlog"} {
		if checks[name]["ok"] != false {
			t.Fatalf("%s should fail without services: %v", name, checks[name])
		}
	}
	if checks["clock_skew"]["ok"] != true {
		t.Fatalf("clock without reference %v", checks["clock_skew"])
	}
}
