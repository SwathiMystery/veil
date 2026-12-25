package e2e

// fakeCF emulates the slice of the Cloudflare v4 API veil uses (docs/SPEC.md
// section 7.2): zones, Email Routing status and enable, the routing DNS
// records, per zone rules with CRUD, the catch-all and the account level
// destination addresses with verification. Tests flip an address to
// verified the way clicking Cloudflare's mail would, and can make the next
// requests answer 429.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	cf "github.com/SwathiMystery/veil/internal/backend/cloudflare"
)

type fakeCF struct {
	t     *testing.T
	srv   *httptest.Server
	token string

	mu        sync.Mutex
	zones     []cf.Zone
	routing   map[string]bool // zone id to enabled
	rules     map[string][]cf.Rule
	catchAll  map[string]cf.Rule
	addresses map[string][]cf.Address // account id to addresses
	seq       int
	// rateLimit > 0 makes the next N requests answer 429 with Retry-After.
	rateLimit  int
	retryAfter string
	calls      []string
}

func newFakeCF(t *testing.T, token string) *fakeCF {
	t.Helper()
	f := &fakeCF{
		t:         t,
		token:     token,
		routing:   map[string]bool{},
		rules:     map[string][]cf.Rule{},
		catchAll:  map[string]cf.Rule{},
		addresses: map[string][]cf.Address{},
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

// URL is the API base the client is pointed at.
func (f *fakeCF) URL() string { return f.srv.URL }

// addZone registers a zone with its account and routing state; the
// catch-all starts disabled and dropping, like a fresh zone.
func (f *fakeCF) addZone(id, name, account string, routingEnabled bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	z := cf.Zone{ID: id, Name: name, Status: "active"}
	z.Account.ID = account
	f.zones = append(f.zones, z)
	f.routing[id] = routingEnabled
	f.catchAll[id] = cf.Rule{Name: "default", Enabled: false, Matchers: []cf.Matcher{{Type: "all"}}, Actions: []cf.Action{{Type: cf.ActionDrop}}}
}

func (f *fakeCF) nextID(prefix string) string {
	f.seq++
	return fmt.Sprintf("%s-%d", prefix, f.seq)
}

// routingEnabled reports the routing state of a zone.
func (f *fakeCF) routingEnabled(zone string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.routing[zone]
}

// setVerified flips an address to verified (or back).
func (f *fakeCF) setVerified(account, email string, verified bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.addresses[account] {
		if strings.EqualFold(f.addresses[account][i].Email, email) {
			if verified {
				f.addresses[account][i].Verified = "2026-01-01T00:00:00Z"
			} else {
				f.addresses[account][i].Verified = ""
			}
		}
	}
}

// addressesOf lists the account's addresses.
func (f *fakeCF) addressesOf(account string) []cf.Address {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]cf.Address(nil), f.addresses[account]...)
}

// rulesOf lists the rules of a zone.
func (f *fakeCF) rulesOf(zone string) []cf.Rule {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]cf.Rule(nil), f.rules[zone]...)
}

// catchAllOf returns the zone's catch-all.
func (f *fakeCF) catchAllOf(zone string) cf.Rule {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.catchAll[zone]
}

// ruleNamed finds a rule by name.
func (f *fakeCF) ruleNamed(zone, name string) (cf.Rule, bool) {
	for _, r := range f.rulesOf(zone) {
		if r.Name == name {
			return r, true
		}
	}
	return cf.Rule{}, false
}

// rateLimitNext makes the next n requests answer 429.
func (f *fakeCF) rateLimitNext(n int, retryAfter string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rateLimit = n
	f.retryAfter = retryAfter
}

// callCount counts recorded "METHOD /path" entries with a prefix.
func (f *fakeCF) callCount(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func writeEnv(w http.ResponseWriter, status int, result any, errs ...cf.Message) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if errs == nil {
		errs = []cf.Message{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"success": status < 300, "errors": errs, "messages": []cf.Message{}, "result": result})
}

func writePage(w http.ResponseWriter, r *http.Request, items []any) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	if per < 1 {
		per = 20
	}
	start := (page - 1) * per
	end := start + per
	if start > len(items) {
		start = len(items)
	}
	if end > len(items) {
		end = len(items)
	}
	totalPages := (len(items) + per - 1) / per
	if totalPages == 0 {
		totalPages = 1
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": true, "errors": []cf.Message{}, "messages": []cf.Message{},
		"result":      items[start:end],
		"result_info": map[string]int{"page": page, "per_page": per, "count": end - start, "total_count": len(items), "total_pages": totalPages},
	})
}

func (f *fakeCF) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if f.rateLimit > 0 {
		f.rateLimit--
		ra := f.retryAfter
		f.mu.Unlock()
		if ra != "" {
			w.Header().Set("Retry-After", ra)
		}
		writeEnv(w, http.StatusTooManyRequests, nil, cf.Message{Code: 10000, Message: "rate limited"})
		return
	}
	f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		writeEnv(w, http.StatusUnauthorized, nil, cf.Message{Code: 10000, Message: "Authentication error"})
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(parts) == 1 && parts[0] == "zones" && r.Method == http.MethodGet:
		f.mu.Lock()
		items := make([]any, len(f.zones))
		for i, z := range f.zones {
			items[i] = z
		}
		f.mu.Unlock()
		writePage(w, r, items)
	case len(parts) == 2 && parts[0] == "zones" && r.Method == http.MethodGet:
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, z := range f.zones {
			if z.ID == parts[1] {
				writeEnv(w, 200, z)
				return
			}
		}
		writeEnv(w, 404, nil, cf.Message{Code: 7003, Message: "no such zone"})
	case len(parts) >= 4 && parts[0] == "zones" && parts[2] == "email" && parts[3] == "routing":
		f.handleRouting(w, r, parts[1], parts[4:])
	case len(parts) >= 5 && parts[0] == "accounts" && parts[2] == "email" && parts[3] == "routing" && parts[4] == "addresses":
		f.handleAddresses(w, r, parts[1], parts[5:])
	default:
		writeEnv(w, 404, nil, cf.Message{Code: 7000, Message: "No route for that URI"})
	}
}

func (f *fakeCF) handleRouting(w http.ResponseWriter, r *http.Request, zone string, rest []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.routing[zone]; !ok {
		writeEnv(w, 404, nil, cf.Message{Code: 7003, Message: "no such zone"})
		return
	}
	status := func() cf.RoutingStatus {
		st := cf.RoutingStatus{ID: "r-" + zone, Name: zone, Enabled: f.routing[zone], Status: "unconfigured"}
		if st.Enabled {
			st.Status = "ready"
		}
		return st
	}
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		writeEnv(w, 200, status())
	case len(rest) == 1 && rest[0] == "enable" && r.Method == http.MethodPost:
		f.routing[zone] = true
		writeEnv(w, 200, status())
	case len(rest) == 1 && rest[0] == "dns" && r.Method == http.MethodGet:
		writeEnv(w, 200, map[string]any{"record": []cf.DNSRecord{
			{Type: "MX", Name: zone, Content: "route1.mx.cloudflare.net", Priority: 69},
			{Type: "MX", Name: zone, Content: "route2.mx.cloudflare.net", Priority: 45},
			{Type: "MX", Name: zone, Content: "route3.mx.cloudflare.net", Priority: 4},
			{Type: "TXT", Name: zone, Content: "v=spf1 include:_spf.mx.cloudflare.net ~all"},
		}})
	case len(rest) == 1 && rest[0] == "rules" && r.Method == http.MethodGet:
		items := make([]any, len(f.rules[zone]))
		for i, rl := range f.rules[zone] {
			items[i] = rl
		}
		writePage(w, r, items)
	case len(rest) == 1 && rest[0] == "rules" && r.Method == http.MethodPost:
		var rl cf.Rule
		if err := json.NewDecoder(r.Body).Decode(&rl); err != nil {
			writeEnv(w, 400, nil, cf.Message{Code: 1000, Message: "bad json"})
			return
		}
		if msg, ok := f.validateRule(rl); !ok {
			writeEnv(w, 400, nil, cf.Message{Code: 2004, Message: msg})
			return
		}
		rl.ID = f.nextID("rule")
		rl.Tag = rl.ID
		f.rules[zone] = append(f.rules[zone], rl)
		writeEnv(w, 200, rl)
	case len(rest) == 2 && rest[0] == "rules" && rest[1] == "catch_all":
		switch r.Method {
		case http.MethodGet:
			writeEnv(w, 200, f.catchAll[zone])
		case http.MethodPut:
			var rl cf.Rule
			if err := json.NewDecoder(r.Body).Decode(&rl); err != nil {
				writeEnv(w, 400, nil, cf.Message{Code: 1000, Message: "bad json"})
				return
			}
			rl.ID = "catch-all-" + zone
			f.catchAll[zone] = rl
			writeEnv(w, 200, rl)
		default:
			writeEnv(w, 405, nil, cf.Message{Code: 1000, Message: "method"})
		}
	case len(rest) == 2 && rest[0] == "rules":
		id := rest[1]
		idx := -1
		for i, rl := range f.rules[zone] {
			if rl.ID == id {
				idx = i
			}
		}
		if idx < 0 {
			writeEnv(w, 404, nil, cf.Message{Code: 2005, Message: "rule not found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeEnv(w, 200, f.rules[zone][idx])
		case http.MethodPut:
			var rl cf.Rule
			if err := json.NewDecoder(r.Body).Decode(&rl); err != nil {
				writeEnv(w, 400, nil, cf.Message{Code: 1000, Message: "bad json"})
				return
			}
			if msg, ok := f.validateRule(rl); !ok {
				writeEnv(w, 400, nil, cf.Message{Code: 2004, Message: msg})
				return
			}
			rl.ID = id
			rl.Tag = id
			f.rules[zone][idx] = rl
			writeEnv(w, 200, rl)
		case http.MethodDelete:
			f.rules[zone] = append(f.rules[zone][:idx], f.rules[zone][idx+1:]...)
			writeEnv(w, 200, map[string]string{"id": id})
		default:
			writeEnv(w, 405, nil, cf.Message{Code: 1000, Message: "method"})
		}
	default:
		writeEnv(w, 404, nil, cf.Message{Code: 7000, Message: "No route for that URI"})
	}
}

// validateRule mirrors Cloudflare's 400 for a forward to an address it has
// not verified. The caller holds the lock.
func (f *fakeCF) validateRule(rl cf.Rule) (string, bool) {
	for _, a := range rl.Actions {
		if a.Type != cf.ActionForward {
			continue
		}
		for _, dest := range a.Value {
			ok := false
			for _, addrs := range f.addresses {
				for _, ad := range addrs {
					if strings.EqualFold(ad.Email, dest) && ad.Verified != "" {
						ok = true
					}
				}
			}
			if !ok {
				return "destination address not verified: " + dest, false
			}
		}
	}
	return "", true
}

func (f *fakeCF) handleAddresses(w http.ResponseWriter, r *http.Request, account string, rest []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		items := make([]any, len(f.addresses[account]))
		for i, a := range f.addresses[account] {
			items[i] = a
		}
		writePage(w, r, items)
	case len(rest) == 0 && r.Method == http.MethodPost:
		var body struct {
			Email string `json:"email"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
			writeEnv(w, 400, nil, cf.Message{Code: 1000, Message: "bad json"})
			return
		}
		for _, a := range f.addresses[account] {
			if strings.EqualFold(a.Email, body.Email) {
				writeEnv(w, 409, nil, cf.Message{Code: 2007, Message: "destination address already exists"})
				return
			}
		}
		a := cf.Address{ID: f.nextID("addr"), Email: body.Email, Created: "2026-01-01T00:00:00Z"}
		a.Tag = a.ID
		f.addresses[account] = append(f.addresses[account], a)
		writeEnv(w, 200, a)
	case len(rest) == 1:
		idx := -1
		for i, a := range f.addresses[account] {
			if a.ID == rest[0] {
				idx = i
			}
		}
		if idx < 0 {
			writeEnv(w, 404, nil, cf.Message{Code: 2008, Message: "address not found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeEnv(w, 200, f.addresses[account][idx])
		case http.MethodDelete:
			f.addresses[account] = append(f.addresses[account][:idx], f.addresses[account][idx+1:]...)
			writeEnv(w, 200, map[string]string{"id": rest[0]})
		default:
			writeEnv(w, 405, nil, cf.Message{Code: 1000, Message: "method"})
		}
	default:
		writeEnv(w, 404, nil, cf.Message{Code: 7000, Message: "No route for that URI"})
	}
}
