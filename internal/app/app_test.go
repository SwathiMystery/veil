package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/SwathiMystery/veil/internal/backend/cloudflare"
	"github.com/SwathiMystery/veil/internal/backend/native"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/dns"
	"github.com/SwathiMystery/veil/internal/httpapi"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/jobs"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// newDeps opens a fresh store and an uninitialized vault in a temp dir.
func newDeps(t *testing.T) (httpapi.Deps, config.Config) {
	t.Helper()
	ctx := context.Background()
	data := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenDir(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sk := make([]byte, 32)
	if _, err := rand.Read(sk); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	v, err := vault.New(vault.Options{Store: st, DataDir: data, ServiceKey: sk, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Lock)
	cfg := config.Defaults()
	cfg.DataDir = data
	cfg.ServiceKeyFile = filepath.Join(data, "service.key")
	cfg.PublicURL = "https://veil.example.test"
	cfg.SMTPHostname = "mx.example.test"
	return httpapi.Deps{Store: st, Vault: v, Logger: log}, cfg
}

func stubProber() *dns.Prober {
	return dns.NewProber(dns.NewStub(), 200*time.Millisecond, -1)
}

func TestBuildWiresEveryDependency(t *testing.T) {
	deps, cfg := newDeps(t)
	cfg.SMTPListen = "127.0.0.1:0"
	assets := fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<html>__BUILD__</html>")}}

	svcs, stop, err := Build(context.Background(), cfg, &deps, Options{Prober: stubProber(), Assets: assets})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer stop()

	if deps.Auth == nil || deps.Audit == nil || deps.Identity == nil || deps.Settings == nil ||
		deps.Alias == nil || deps.Mail == nil || deps.Backends == nil || deps.Jobs == nil {
		t.Fatalf("a dependency was left nil: %+v", deps)
	}
	if httpapi.AuthService(deps) != svcs.Auth {
		t.Error("deps.Auth is not the Authenticator over the auth service")
	}
	if svcs.Auth.SetupCompleted() {
		t.Error("setup must not be marked done while the vault is uninitialized")
	}
	if !ids.Valid(svcs.InstanceID) {
		t.Errorf("instance id %q is not a veil id", svcs.InstanceID)
	}
	if svcs.PublicHost != "veil.example.test" {
		t.Errorf("public host %q", svcs.PublicHost)
	}
	if svcs.Web == nil {
		t.Error("web handler not built from the supplied assets")
	}
	for _, name := range []string{"cloudflare_rules", "cloudflare_worker", "native_smtp"} {
		if _, err := svcs.Registry.Get(name); err != nil {
			t.Errorf("backend %s not registered: %v", name, err)
		}
	}
	want := map[string]bool{model.JobCFSyncAlias: true, model.JobCFVerifyPoll: true, model.JobCFReconcile: true, model.JobDNSCheck: true}
	for _, h := range svcs.Jobs.Handlers() {
		delete(want, h)
	}
	if len(want) != 0 {
		t.Errorf("job handlers missing: %v", want)
	}
	periodics := strings.Join(svcs.Jobs.Periodics(), ",")
	for _, p := range []string{"auth_sweep", "rate_counter_sweep", "release_approved", jobs.TaskPurge, jobs.TaskHeldExpire} {
		if !strings.Contains(periodics, p) {
			t.Errorf("periodic %s missing from %s", p, periodics)
		}
	}

	// The SMTP listener is bound and greets with 220.
	if svcs.SMTP == nil || svcs.SMTPAddr == nil {
		t.Fatal("smtp listener not started")
	}
	conn, err := net.DialTimeout("tcp", svcs.SMTPAddr.String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial smtp: %v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	conn.Close()
	if err != nil || !strings.HasPrefix(line, "220 ") {
		t.Fatalf("smtp banner %q, err %v", line, err)
	}
	if !strings.Contains(line, "mx.example.test") {
		t.Errorf("banner should carry smtp_hostname: %q", line)
	}
}

func TestBuildMarksSetupDoneForAnInitializedVault(t *testing.T) {
	deps, cfg := newDeps(t)
	ctx := context.Background()
	if _, err := deps.Vault.Init(ctx, []byte("correct horse battery"), vaultTestParams()); err != nil {
		t.Fatalf("vault init: %v", err)
	}
	svcs, stop, err := Build(ctx, cfg, &deps, Options{Prober: stubProber()})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if !svcs.Auth.SetupCompleted() {
		t.Error("SetupDone should have been called for an initialized vault")
	}
	if svcs.Web != nil {
		t.Error("no assets and no ui dir: the web handler must be skipped, not fail")
	}
}

func TestBuildRejectsMissingStore(t *testing.T) {
	if _, _, err := Build(context.Background(), config.Defaults(), &httpapi.Deps{}, Options{}); err == nil {
		t.Fatal("expected an error without Store and Vault")
	}
}

func TestBuildFailsWhenSMTPPortIsTaken(t *testing.T) {
	deps, cfg := newDeps(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg.SMTPListen = l.Addr().String()
	_, _, err = Build(context.Background(), cfg, &deps, Options{Prober: stubProber()})
	if err == nil || !strings.Contains(err.Error(), "smtp listen") {
		t.Fatalf("expected a bind error, got %v", err)
	}
}

func TestEnsureInstanceIDIsStable(t *testing.T) {
	deps, _ := newDeps(t)
	ctx := context.Background()
	a, err := ensureInstanceID(ctx, deps.Store)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ensureInstanceID(ctx, deps.Store)
	if err != nil {
		t.Fatal(err)
	}
	if a != b || !ids.Valid(a) {
		t.Fatalf("instance id changed or invalid: %q then %q", a, b)
	}
	var created string
	if err := deps.Store.DB.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, model.MetaCreatedAt).Scan(&created); err != nil || created == "" {
		t.Fatalf("created_at not written: %q %v", created, err)
	}
	// A value written by veil init or setup wins over a fresh one.
	if _, err := deps.Store.DB.ExecContext(ctx, `UPDATE meta SET value = 'fixed' WHERE key = ?`, model.MetaInstanceID); err != nil {
		t.Fatal(err)
	}
	c, err := ensureInstanceID(ctx, deps.Store)
	if err != nil || c != "fixed" {
		t.Fatalf("existing id not honoured: %q %v", c, err)
	}
}

func TestPublicHost(t *testing.T) {
	cases := []struct {
		url, smtp, want string
	}{
		{"https://veil.example.com:8443/x", "", "veil.example.com"},
		{"", "mx.example.com", "mx.example.com"},
		{"", "", "localhost"},
		{"::not a url", "mx.example.com", "mx.example.com"},
	}
	for _, c := range cases {
		got := publicHost(config.Config{PublicURL: c.url, SMTPHostname: c.smtp})
		if got != c.want {
			t.Errorf("publicHost(%q,%q) = %q, want %q", c.url, c.smtp, got, c.want)
		}
	}
}

func TestJobErrorMapping(t *testing.T) {
	if jobError(nil) != nil {
		t.Error("nil must stay nil")
	}
	plain := errors.New("boom")
	if got := jobError(plain); got != plain {
		t.Errorf("plain error must pass through, got %v", got)
	}
	if !jobs.IsPermanent(jobError(sql.ErrNoRows)) {
		t.Error("a vanished row must be permanent")
	}
	if !jobs.IsPermanent(jobError(model.NotFound("alias"))) {
		t.Error("a 404 must be permanent")
	}
	rl := jobError(fmt.Errorf("cf: %w", cloudflare.ErrRateLimited))
	if rl == nil || jobs.IsPermanent(rl) || !errors.Is(rl, cloudflare.ErrRateLimited) {
		t.Errorf("rate limit must be a retry that keeps the cause: %v", rl)
	}
}

func TestDomainSignerPassesThroughWithoutAKey(t *testing.T) {
	deps, _ := newDeps(t)
	ctx := context.Background()
	raw := []byte("From: a@example.test\r\nTo: b@example.net\r\nSubject: hi\r\n\r\nbody\r\n")
	s := &domainSigner{st: deps.Store, keys: deps.Vault}

	out, err := s.Sign(ctx, "unknown.test", raw)
	if err != nil || string(out) != string(raw) {
		t.Fatalf("unknown domain: %v %q", err, out)
	}
	dom := &model.Domain{ID: ids.New(), Name: "nokey.test", Backend: model.BackendNativeSMTP}
	if err := store.InsertDomain(ctx, deps.Store.DB, dom); err != nil {
		t.Fatal(err)
	}
	out, err = s.Sign(ctx, "nokey.test", raw)
	if err != nil || string(out) != string(raw) {
		t.Fatalf("domain without key: %v %q", err, out)
	}
}

func TestDomainSignerSignsWithTheDomainKey(t *testing.T) {
	deps, _ := newDeps(t)
	ctx := context.Background()
	key, err := native.GenerateDKIM("")
	if err != nil {
		t.Fatal(err)
	}
	dom := &model.Domain{ID: ids.New(), Name: "signed.test", Backend: model.BackendNativeSMTP, DKIMSelector: key.Selector, DKIMPubTXT: key.PublicTXT}
	dom.DKIMPrivSenc, err = deps.Vault.EncS("domain", dom.ID, "dkim_priv_senc", key.PrivateDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertDomain(ctx, deps.Store.DB, dom); err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: a@signed.test\r\nTo: b@example.net\r\nSubject: hi\r\nDate: Thu, 25 Dec 2026 10:00:00 +0000\r\nMessage-ID: <1@signed.test>\r\n\r\nbody\r\n")
	out, err := (&domainSigner{st: deps.Store, keys: deps.Vault}).Sign(ctx, "signed.test", raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "DKIM-Signature:") || !strings.Contains(string(out), "d=signed.test") {
		t.Fatalf("not signed: %q", out)
	}
}

func TestAliasPurgeHookToleratesMissingDomain(t *testing.T) {
	deps, cfg := newDeps(t)
	ctx := context.Background()
	svcs, stop, err := Build(ctx, cfg, &deps, Options{Prober: stubProber()})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	hook := aliasPurgeHook(deps.Store, svcs.Registry)
	if err := hook(ctx, model.Alias{ID: ids.New(), DomainID: "gone"}); err != nil {
		t.Errorf("missing domain must not block the purge: %v", err)
	}
	dom := &model.Domain{ID: ids.New(), Name: "native.test", Backend: model.BackendNativeSMTP}
	if err := store.InsertDomain(ctx, deps.Store.DB, dom); err != nil {
		t.Fatal(err)
	}
	if err := hook(ctx, model.Alias{ID: ids.New(), DomainID: dom.ID, Address: "x@native.test"}); err != nil {
		t.Errorf("native backend purge is a no-op: %v", err)
	}
}

func TestSMTPTLS(t *testing.T) {
	if c, err := smtpTLS(config.Config{}); err != nil || c != nil {
		t.Fatalf("no cert files: %v %v", c, err)
	}
	if _, err := smtpTLS(config.Config{TLSCert: "/nonexistent/cert.pem", TLSKey: "/nonexistent/key.pem"}); err == nil {
		t.Fatal("missing files must be reported at boot")
	}
}

func TestAdaptersSatisfyTheirInterfaces(t *testing.T) {
	// Compile time checks live here so a signature drift in another package
	// fails this package's tests rather than only the production build.
	var _ interface {
		LocalPart(format, site string) (string, error)
	} = genAdapter{}
	var _ interface {
		Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error)
	} = limiterAdapter{}
	var _ interface {
		HandleBounce(ctx context.Context, outboxID string, raw []byte) error
	} = bounceAdapter{}
	var _ interface {
		Outbox(ctx context.Context, status string) ([]model.OutboxView, error)
		RetryOutbox(ctx context.Context, id string) error
		DeleteOutbox(ctx context.Context, id string) error
		TestEgress(ctx context.Context, to string) (bool, string, error)
	} = outboxerAdapter{}
	local, err := genAdapter{}.LocalPart("chars", "")
	if err != nil || len(local) != 12 {
		t.Fatalf("gen adapter: %q %v", local, err)
	}
}

// vaultTestParams are the Argon2 floor values so tests stay fast.
func vaultTestParams() crypto.Params {
	return crypto.Params{MemKiB: 19456, Time: 2, Par: 1}
}
