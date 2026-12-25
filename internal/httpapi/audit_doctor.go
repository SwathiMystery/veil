package httpapi

// GET /v1/audit and GET /v1/doctor of docs/SPEC.md section 6. The doctor
// runs every check it can from Deps and the configuration with a short
// overall deadline; a check that cannot run says so in its detail rather
// than failing the whole list.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/mail/egress"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

func init() { Register(AreaFunc(registerAuditDoctor)) }

// registerAuditDoctor registers this file's routes.
func registerAuditDoctor(mux *http.ServeMux, d Deps) {
	Handle(mux, d, "GET /v1/audit", S|C, auditList(d))
	Handle(mux, d, "GET /v1/doctor", S|C, doctorRun(d))
}

// Doctor tunables. ClockReferenceURL answers with a Date header the clock
// skew check compares against; tests point it at an httptest server.
var (
	ClockReferenceURL = "https://api.cloudflare.com/client/v4/"
	doctorTimeout     = 8 * time.Second
	doctorProbe       = 4 * time.Second
	// backlogWarn is the queued or sending count above which the outbox
	// check turns red.
	backlogWarn = 50
	// maxClockSkew is the tolerated difference to the reference clock.
	maxClockSkew = 60 * time.Second
)

// auditList is GET /v1/audit.
func auditList(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Audit == nil {
			WriteError(w, errors.New("httpapi: no audit log configured"))
			return
		}
		var before int64
		if s := strings.TrimSpace(r.URL.Query().Get("before")); s != "" {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil || n < 0 {
				WriteError(w, model.Invalid(map[string]string{"before": "must be a non negative integer"}))
				return
			}
			before = n
		}
		entries, err := d.Audit.List(r.Context(), Limit(r), before)
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteArray(w, entries)
	}
}

// doctorRun is GET /v1/doctor.
func doctorRun(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), doctorTimeout)
		defer cancel()
		WriteArray(w, runDoctor(ctx, d, configOf(d)))
	}
}

// check builds one row.
func check(name string, ok bool, detail string) model.DoctorCheck {
	return model.DoctorCheck{Check: name, OK: ok, Detail: detail}
}

// runDoctor runs the checks of section 6 in order.
func runDoctor(ctx context.Context, d Deps, cfg config.Config) []model.DoctorCheck {
	out := []model.DoctorCheck{
		checkDB(ctx, d),
		checkServiceKey(d),
		checkTLS(cfg),
		checkProxy(cfg),
		checkPublicURL(ctx, cfg),
	}
	domains := listDomains(ctx, d)
	out = append(out, checkCloudflare(ctx, d, domains)...)
	out = append(out, checkEgress(ctx, d, cfg))
	out = append(out, checkDNS(ctx, d, domains)...)
	out = append(out, checkPort25(ctx, d))
	out = append(out, checkBacklog(ctx, d))
	out = append(out, checkClock(ctx))
	out = append(out, checkRSS())
	return out
}

func checkDB(ctx context.Context, d Deps) model.DoctorCheck {
	if d.Store == nil {
		return check("db_writable", false, "no database is open")
	}
	err := d.Store.Tx(ctx, func(tx *sql.Tx) error {
		var one int
		return tx.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
	})
	if err != nil {
		return check("db_writable", false, "write lock failed: "+err.Error())
	}
	return check("db_writable", true, d.Store.Path)
}

func checkServiceKey(d Deps) model.DoctorCheck {
	if d.Vault == nil {
		return check("service_key", false, "the vault is not configured")
	}
	// The vault refuses to start without a 32 byte service key, so its
	// presence is the check.
	return check("service_key", true, "loaded")
}

func checkTLS(cfg config.Config) model.DoctorCheck {
	switch {
	case cfg.HasTLS():
		if cfg.ACMEHost != "" {
			return check("tls", true, "ACME certificate for "+cfg.ACMEHost)
		}
		return check("tls", true, "certificate and key configured")
	case cfg.IsLoopback():
		return check("tls", true, "listening on loopback only")
	case cfg.Insecure:
		if strings.HasPrefix(strings.ToLower(cfg.PublicURL), "https://") && cfg.TrustProxy {
			return check("tls", true, "terminated by the reverse proxy (insecure listener, trust_proxy on)")
		}
		return check("tls", false, "insecure listener without an https public_url and trust_proxy")
	}
	return check("tls", false, "no certificate configured on a non loopback listener")
}

// checkProxy reports the reverse proxy coupling of section 4.8: an insecure
// listener must have trust_proxy so the proxy's forwarding headers are
// honored (config.Warnings says what breaks without it).
func checkProxy(cfg config.Config) model.DoctorCheck {
	if ws := cfg.Warnings(); len(ws) > 0 {
		return check("trust_proxy", false, ws[0])
	}
	switch {
	case cfg.TrustProxy:
		return check("trust_proxy", true, "X-Forwarded-For and X-Forwarded-Proto from the proxy are honored")
	case cfg.Insecure:
		return check("trust_proxy", true, "insecure listener with trust_proxy")
	}
	return check("trust_proxy", true, "no reverse proxy headers are honored (direct listener)")
}

func checkPublicURL(ctx context.Context, cfg config.Config) model.DoctorCheck {
	if cfg.PublicURL == "" {
		return check("public_url", false, "public_url is not set")
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Host == "" {
		return check("public_url", false, "public_url is not a valid URL")
	}
	target := strings.TrimRight(cfg.PublicURL, "/") + "/v1/health"
	body, _, err := httpGet(ctx, target)
	if err != nil {
		return check("public_url", false, "GET "+target+": "+err.Error())
	}
	var h struct {
		OK bool `json:"ok"`
	}
	if json.Unmarshal(body, &h) != nil || !h.OK {
		return check("public_url", false, "GET "+target+" did not answer with the health body")
	}
	return check("public_url", true, "GET "+target+" ok")
}

// httpGet fetches a URL with the probe timeout and returns the body and the
// Date header.
func httpGet(ctx context.Context, target string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, doctorProbe)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "veil-doctor")
	client := &http.Client{Timeout: doctorProbe}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 500 {
		return body, resp.Header.Get("Date"), fmt.Errorf("status %d", resp.StatusCode)
	}
	return body, resp.Header.Get("Date"), nil
}

func listDomains(ctx context.Context, d Deps) []model.Domain {
	if d.Store == nil {
		return nil
	}
	doms, err := store.ListDomains(ctx, d.Store.DB)
	if err != nil {
		return nil
	}
	return doms
}

// checkCloudflare covers "Cloudflare token scopes" and "zone routing
// enabled" for every Cloudflare domain.
func checkCloudflare(ctx context.Context, d Deps, domains []model.Domain) []model.DoctorCheck {
	var cfDomains []model.Domain
	for _, dom := range domains {
		if dom.Backend == model.BackendCloudflareRules || dom.Backend == model.BackendCloudflareWorker {
			cfDomains = append(cfDomains, dom)
		}
	}
	tokenSet := false
	if d.Settings != nil {
		if secrets, err := d.Settings.Secrets(ctx); err == nil {
			for _, s := range secrets {
				if s.Key == model.SecretCFAPIToken && s.Set {
					tokenSet = true
				}
			}
		}
	}
	if len(cfDomains) == 0 && !tokenSet {
		return []model.DoctorCheck{check("cloudflare_token", true, "not used")}
	}
	if !tokenSet {
		return []model.DoctorCheck{check("cloudflare_token", false, "cf_api_token is not set")}
	}
	if d.Backends == nil {
		return []model.DoctorCheck{check("cloudflare_token", false, "the Cloudflare backend is not configured")}
	}
	zones, err := d.Backends.Zones(ctx)
	if err != nil {
		return []model.DoctorCheck{check("cloudflare_token", false, "listing zones failed: "+errorText(err))}
	}
	out := []model.DoctorCheck{check("cloudflare_token", true, fmt.Sprintf("token sees %d zones", len(zones)))}
	for _, dom := range cfDomains {
		found := false
		for _, z := range zones {
			if z.ZoneID == dom.CFZoneID || strings.EqualFold(z.Name, dom.Name) {
				found = true
				if z.EmailRoutingEnabled {
					out = append(out, check("zone_routing:"+dom.Name, true, "email routing enabled"))
				} else {
					out = append(out, check("zone_routing:"+dom.Name, false, "email routing is not enabled on the zone"))
				}
				break
			}
		}
		if !found {
			out = append(out, check("zone_routing:"+dom.Name, false, "the token cannot see zone "+dom.CFZoneID))
		}
	}
	return out
}

// checkEgress loads the relay settings and logs in without sending.
func checkEgress(ctx context.Context, d Deps, cfg config.Config) model.DoctorCheck {
	if d.Store == nil || d.Vault == nil {
		return check("egress_login", false, "no database or vault")
	}
	rc, err := egress.LoadRelayConfig(ctx, d.Store.DB, d.Vault, cfg.SMTPHostname)
	if err != nil {
		if errors.Is(err, egress.ErrNoEgress) {
			return check("egress_login", false, "egress_mode is none; nothing can be delivered until a relay is configured")
		}
		return check("egress_login", false, errorText(err))
	}
	rc.Timeout = doctorProbe
	relay, err := egress.NewRelay(rc)
	if err != nil {
		return check("egress_login", false, errorText(err))
	}
	pctx, cancel := context.WithTimeout(ctx, doctorProbe)
	defer cancel()
	if err := relay.Test(pctx); err != nil {
		return check("egress_login", false, rc.Addr()+": "+err.Error())
	}
	return check("egress_login", true, rc.Addr()+" accepted the login")
}

// checkDNS reports the stored DNS checklist of every domain.
func checkDNS(ctx context.Context, d Deps, domains []model.Domain) []model.DoctorCheck {
	if len(domains) == 0 {
		return []model.DoctorCheck{check("dns", false, "no email domain configured")}
	}
	out := make([]model.DoctorCheck, 0, len(domains))
	for _, dom := range domains {
		name := "dns:" + dom.Name
		if d.Backends == nil {
			detail := "last check " + ago(dom.DNSCheckedAt)
			out = append(out, check(name, dom.DNSOK, detail))
			continue
		}
		rows, err := d.Backends.DNS(ctx, dom.ID, false)
		if err != nil {
			out = append(out, check(name, false, errorText(err)))
			continue
		}
		var failing []string
		for _, c := range rows {
			if !c.OK {
				failing = append(failing, c.Check)
			}
		}
		if len(failing) > 0 {
			out = append(out, check(name, false, "failing: "+strings.Join(failing, ", ")))
			continue
		}
		out = append(out, check(name, true, fmt.Sprintf("%d records ok, last check %s", len(rows), ago(dom.DNSCheckedAt))))
	}
	return out
}

func ago(ts int64) string {
	if ts == 0 {
		return "never"
	}
	dur := time.Since(time.Unix(ts, 0)).Round(time.Minute)
	if dur < time.Minute {
		return "just now"
	}
	return dur.String() + " ago"
}

// checkPort25 is the outbound port 25 probe of direct mode; direct egress
// is R2, so in R1 it reports the mode and skips the dial.
func checkPort25(ctx context.Context, d Deps) model.DoctorCheck {
	mode := ""
	if d.Settings != nil {
		mode, _ = d.Settings.Get(ctx, model.SettingEgressMode)
	}
	if mode != egress.ModeDirect {
		return check("port25_outbound", true, "not needed in relay mode")
	}
	dialer := net.Dialer{Timeout: doctorProbe}
	conn, err := dialer.DialContext(ctx, "tcp", "aspmx.l.google.com:25")
	if err != nil {
		return check("port25_outbound", false, "cannot reach port 25: "+err.Error())
	}
	_ = conn.Close()
	return check("port25_outbound", true, "port 25 reachable")
}

func checkBacklog(ctx context.Context, d Deps) model.DoctorCheck {
	if d.Store == nil {
		return check("outbox_backlog", false, "no database")
	}
	n, err := store.CountOutboxBacklog(ctx, d.Store.DB)
	if err != nil {
		return check("outbox_backlog", false, err.Error())
	}
	return check("outbox_backlog", n < backlogWarn, fmt.Sprintf("%d queued", n))
}

// checkClock compares the local clock with the Date header of the reference
// URL.
// rssWarnBytes is the resident memory above which the rss check turns red:
// the idle RSS gate of docs/SPEC.md section 15 (50 MB).
const rssWarnBytes = 50 << 20

// checkRSS reports the resident memory of this process: VmRSS from
// /proc/self/status on Linux, otherwise the Go runtime's Sys figure (the
// memory obtained from the OS, an upper bound of the heap, not the RSS the
// kernel reports). veil doctor --rss prints just this row; scripts/smoke.sh
// enforces the same bound in CI.
func checkRSS() model.DoctorCheck {
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(line, "VmRSS:") {
				continue
			}
			f := strings.Fields(line)
			if len(f) >= 2 {
				if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil {
					bytes := kb << 10
					return check("rss", bytes <= rssWarnBytes, formatMB(bytes)+" MB resident (gate "+formatMB(rssWarnBytes)+" MB)")
				}
			}
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return check("rss", true, formatMB(int64(ms.Sys))+" MB obtained from the OS by the Go runtime (no /proc; not the kernel RSS)")
}

// formatMB renders bytes as MB with one decimal.
func formatMB(n int64) string {
	return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64)
}

func checkClock(ctx context.Context) model.DoctorCheck {
	if ClockReferenceURL == "" {
		return check("clock_skew", true, "no reference configured")
	}
	_, date, err := httpGet(ctx, ClockReferenceURL)
	if date == "" {
		if err != nil {
			return check("clock_skew", false, "reference unreachable: "+err.Error())
		}
		return check("clock_skew", false, "reference sent no Date header")
	}
	ref, perr := http.ParseTime(date)
	if perr != nil {
		return check("clock_skew", false, "unreadable Date header")
	}
	skew := time.Since(ref).Round(time.Second)
	if skew < 0 {
		skew = -skew
	}
	return check("clock_skew", skew <= maxClockSkew, fmt.Sprintf("%s against %s", skew, ClockReferenceURL))
}
