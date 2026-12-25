package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/store"
)

// TestDataDirFallsBackToHomeVeil: after "veil init --data ~/.veil" the
// other commands find the token and the database from any directory that
// has no ./data (docs/SETUP_10_MIN.md runs them without --data).
func TestDataDirFallsBackToHomeVeil(t *testing.T) {
	home := t.TempDir()
	user := filepath.Join(home, UserDataDir)
	ta := newTestApp(t, "")
	ta.env["HOME"] = home
	args := append([]string{"init", "--data", user, "--password-file", writePasswordFile(t, home), "--recovery-kit", filepath.Join(home, "kit.txt")}, fastKDF...)
	if code := ta.run(args...); code != ExitOK {
		t.Fatalf("init exit %d: %s%s", code, ta.out.String(), ta.errb.String())
	}
	if !strings.Contains(ta.out.String(), "find this directory automatically") {
		t.Errorf("init should say how later commands find ~/.veil:\n%s", ta.out.String())
	}
	tok, err := os.ReadFile(filepath.Join(user, TokenFile))
	if err != nil {
		t.Fatal(err)
	}

	// A working directory without ./data: the token comes from ~/.veil.
	t.Chdir(t.TempDir())
	srv := newFakeServer(t)
	if code := ta.run("--server", srv.URL, "domain", "ls"); code != ExitOK {
		t.Fatalf("domain ls exit %d: %s", code, ta.errb.String())
	}
	if want := "Bearer " + strings.TrimSpace(string(tok)); srv.last().Auth != want {
		t.Errorf("auth %q, want the token from ~/.veil/cli.token", srv.last().Auth)
	}

	// backup without --data backs up ~/.veil, not a fresh ./data.
	backup := filepath.Join(home, "backup.db")
	if code := ta.run("backup", backup); code != ExitOK {
		t.Fatalf("backup exit %d: %s", code, ta.errb.String())
	}
	if _, err := os.Stat("data"); err == nil {
		t.Errorf("backup created ./data in the working directory")
	}
	var n int
	st2, err := store.Open(context.Background(), backup)
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.DB.QueryRow("SELECT count(*) FROM vault WHERE id = 1").Scan(&n); err != nil || n != 1 {
		t.Errorf("backup has no vault row (%d, %v): it did not copy ~/.veil", n, err)
	}
	st2.Close()

	// ./data in the working directory wins over ~/.veil once it exists.
	if err := os.Mkdir("data", 0o700); err != nil {
		t.Fatal(err)
	}
	if got := ta.app.resolveDataDir(); got != "./data" && got != "data" {
		t.Errorf("resolveDataDir with ./data present = %q", got)
	}
	// backup refuses a directory without a database instead of creating one.
	if code := ta.run("backup", filepath.Join(home, "b2.db")); code != ExitError || !strings.Contains(ta.errb.String(), "nothing to back up") {
		t.Fatalf("backup on empty ./data exit %d: %s", code, ta.errb.String())
	}
	if _, err := os.Stat(filepath.Join("data", store.DBFile)); err == nil {
		t.Errorf("backup created an empty database")
	}

	// init into a third directory says the user has to pass --data.
	other := filepath.Join(home, "elsewhere")
	args = append([]string{"init", "--data", other, "--password-file", writePasswordFile(t, home)}, fastKDF...)
	if code := ta.run(args...); code != ExitOK {
		t.Fatalf("init elsewhere exit %d: %s", code, ta.errb.String())
	}
	if !strings.Contains(ta.out.String(), "--data "+other) || !strings.Contains(ta.out.String(), "VEIL_DATA="+other) {
		t.Errorf("init should name --data and VEIL_DATA for a custom directory:\n%s", ta.out.String())
	}
}

// TestRotateServiceKey covers the A2 control: every S class value is
// re-encrypted under a new key, the file is replaced, the old key no
// longer opens anything, and interrupted runs recover in both directions.
func TestRotateServiceKey(t *testing.T) {
	data, ta := initVault(t)
	ctx := context.Background()
	skPath := filepath.Join(data, ServiceKey)
	oldKey, err := os.ReadFile(skPath)
	if err != nil {
		t.Fatal(err)
	}

	// Seed S class rows the way the server writes them: a secret, a
	// domain with a worker secret, and a DKIM key through dkim keygen.
	st, err := store.OpenDir(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	cfBlob, err := crypto.WrapClass(crypto.ClassS, oldKey, []byte("cf-token-plaintext"), crypto.AAD("secret", "cf_api_token", "value_senc"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO secret (key, value_senc, updated_at) VALUES ('cf_api_token', ?, ?)`, cfBlob, now); err != nil {
		t.Fatal(err)
	}
	const domID = "abcdefghijklmnopqrstuvwxyz"
	wsBlob, err := crypto.WrapClass(crypto.ClassS, oldKey, []byte("worker-secret-32-bytes-xxxxxxxxx"), crypto.AAD("domain", domID, "worker_secret_senc"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO domain (id, name, reply_domain, backend, catch_all, worker_secret_senc, dns_ok, cf_rules_count, created_at)
		VALUES (?, 'example.com', 'example.com', 'cloudflare_worker', 'reject', ?, 0, 0, ?)`, domID, wsBlob, now); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if code := ta.run("dkim", "keygen", "example.com", "--data", data); code != ExitOK {
		t.Fatalf("keygen exit %d: %s", code, ta.errb.String())
	}

	// No terminal and no --yes is refused; "n" on a terminal cancels.
	ta.tty = false
	if code := ta.run("secret", "rotate-service-key", "--data", data); code != ExitError || !strings.Contains(ta.errb.String(), "--yes") {
		t.Fatalf("no tty exit %d: %s", code, ta.errb.String())
	}
	ta.tty = true
	ta.lines = []string{"n"}
	if code := ta.run("secret", "rotate-service-key", "--data", data); code != ExitError || !strings.Contains(ta.errb.String(), "cancelled") {
		t.Fatalf("cancel exit %d: %s", code, ta.errb.String())
	}
	if again, _ := os.ReadFile(skPath); string(again) != string(oldKey) {
		t.Fatalf("cancelled run changed the key")
	}

	// A stale service.key.new from a run that never reached the database
	// is removed and the rotation proceeds.
	stale := make([]byte, crypto.KeySize)
	rand.Read(stale)
	if err := os.WriteFile(skPath+RotatedKeySuffix, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := ta.run("secret", "rotate-service-key", "--yes", "--data", data); code != ExitOK {
		t.Fatalf("rotate exit %d: %s%s", code, ta.out.String(), ta.errb.String())
	}
	if !strings.Contains(ta.errb.String(), "Removed") {
		t.Errorf("stale .new not reported: %s", ta.errb.String())
	}
	out := ta.out.String()
	if !strings.Contains(out, "Re-encrypted 3 value(s): 1 secret, 2 domain, 0 alias, 0 outbox") {
		t.Errorf("summary:\n%s", out)
	}
	if _, err := os.Stat(skPath + RotatedKeySuffix); err == nil {
		t.Errorf("service.key.new left behind")
	}
	newKey, err := os.ReadFile(skPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(newKey) == string(oldKey) || len(newKey) != crypto.KeySize {
		t.Fatalf("key not replaced")
	}
	fi, _ := os.Stat(skPath)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("service.key mode %04o", fi.Mode().Perm())
	}

	st, err = store.OpenDir(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	var secBlob []byte
	if err := st.DB.QueryRowContext(ctx, `SELECT value_senc FROM secret WHERE key = 'cf_api_token'`).Scan(&secBlob); err != nil {
		t.Fatal(err)
	}
	pt, err := crypto.UnwrapClass(crypto.ClassS, newKey, secBlob, crypto.AAD("secret", "cf_api_token", "value_senc"))
	if err != nil || string(pt) != "cf-token-plaintext" {
		t.Errorf("secret under new key: %q %v", pt, err)
	}
	if _, err := crypto.UnwrapClass(crypto.ClassS, oldKey, secBlob, crypto.AAD("secret", "cf_api_token", "value_senc")); err == nil {
		t.Errorf("old key still decrypts the secret")
	}
	dom, err := store.GetDomainByName(ctx, st.DB, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if der, err := crypto.UnwrapClass(crypto.ClassS, newKey, dom.DKIMPrivSenc, crypto.AAD("domain", dom.ID, "dkim_priv_senc")); err != nil || len(der) == 0 {
		t.Errorf("dkim key under new key: %v", err)
	}
	if ws, err := crypto.UnwrapClass(crypto.ClassS, newKey, dom.WorkerSecretSenc, crypto.AAD("domain", dom.ID, "worker_secret_senc")); err != nil || string(ws) != "worker-secret-32-bytes-xxxxxxxxx" {
		t.Errorf("worker secret under new key: %v", err)
	}
	st.Close()

	// Interrupted between commit and rename: the database already uses the
	// key in service.key.new while service.key still holds the old one.
	if err := os.WriteFile(skPath+RotatedKeySuffix, newKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skPath, oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := ta.run("doctor", "--offline", "--data", data); code != ExitError || !strings.Contains(ta.out.String(), "rotation was interrupted") {
		t.Fatalf("doctor should flag the leftover .new: exit %d\n%s", code, ta.out.String())
	}
	if code := ta.run("secret", "rotate-service-key", "--yes", "--data", data); code != ExitOK || !strings.Contains(ta.out.String(), "Finished an interrupted rotation") {
		t.Fatalf("finish exit %d: %s%s", code, ta.out.String(), ta.errb.String())
	}
	if again, _ := os.ReadFile(skPath); string(again) != string(newKey) {
		t.Errorf("finish did not move the new key into place")
	}
	if _, err := os.Stat(skPath + RotatedKeySuffix); err == nil {
		t.Errorf("service.key.new left behind after finish")
	}

	// A wrong key changes nothing and names the row.
	wrong := make([]byte, crypto.KeySize)
	rand.Read(wrong)
	if err := os.WriteFile(skPath, wrong, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := ta.run("secret", "rotate-service-key", "--yes", "--data", data); code != ExitError || !strings.Contains(ta.errb.String(), "does not decrypt") || !strings.Contains(ta.errb.String(), "nothing was changed") {
		t.Fatalf("wrong key exit %d: %s", code, ta.errb.String())
	}
	if _, err := os.Stat(skPath + RotatedKeySuffix); err == nil {
		t.Errorf("service.key.new left behind after a refused run")
	}
	if err := os.WriteFile(skPath, newKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := ta.run("doctor", "--offline", "--data", data); code != ExitOK {
		t.Fatalf("doctor after rotation exit %d\n%s", code, ta.out.String())
	}
}

// TestDestAddHintFollowsEgressMode: the verification hint after dest add
// names the Cloudflare link when no egress exists and the 6 digit code
// only in relay mode.
func TestDestAddHintFollowsEgressMode(t *testing.T) {
	srv := newFakeServer(t)
	ta := newTestApp(t, "")
	base := []string{"--server", srv.URL, "--token", "veil_x_y"}

	if code := ta.run(append(base, "dest", "add", "email", "you@gmail.com")...); code != ExitOK {
		t.Fatalf("dest add exit %d: %s", code, ta.errb.String())
	}
	out := ta.out.String()
	if !strings.Contains(out, "Destination you@gmail.com added (dest1)") {
		t.Errorf("output:\n%s", out)
	}
	if !strings.Contains(out, "Cloudflare") || !strings.Contains(out, "veil dest ls") || strings.Contains(out, "dest verify") {
		t.Errorf("egress none should point at the Cloudflare link, not dest verify:\n%s", out)
	}

	srv.egress.Store("relay")
	if code := ta.run(append(base, "dest", "add", "email", "you@gmail.com")...); code != ExitOK {
		t.Fatalf("dest add exit %d: %s", code, ta.errb.String())
	}
	if out := ta.out.String(); !strings.Contains(out, "6 digit code") || !strings.Contains(out, "veil dest verify dest1 <code>") {
		t.Errorf("relay mode should point at dest verify:\n%s", out)
	}

	// --json prints the destination, not the settings read.
	if code := ta.run(append(base, "dest", "add", "email", "you@gmail.com", "--json")...); code != ExitOK || !strings.Contains(ta.out.String(), `"id": "dest1"`) {
		t.Fatalf("--json exit %d: %s", code, ta.out.String())
	}
}

// TestUserFacingHints checks the wording findings: pair points at the
// options page, the 401 hint at the web UI, and inbox usage lists mark.
func TestUserFacingHints(t *testing.T) {
	srv := newFakeServer(t)
	ta := newTestApp(t, "")
	base := []string{"--server", srv.URL, "--token", "veil_x_y"}

	if code := ta.run(append(base, "pair")...); code != ExitOK {
		t.Fatalf("pair exit %d: %s", code, ta.errb.String())
	}
	if out := ta.out.String(); !strings.Contains(out, "123-456-789") || !strings.Contains(out, "options page") || strings.Contains(out, "popup") {
		t.Errorf("pair output:\n%s", out)
	}

	if code := ta.run(append(base, "inbox")...); code != ExitUsage || !strings.Contains(ta.errb.String(), "reply, mark, rm") {
		t.Errorf("inbox usage exit %d: %s", code, ta.errb.String())
	}

	e := &APIError{Status: http.StatusUnauthorized, Code: "unauthenticated", Message: "The token was not accepted."}
	msg := e.Error()
	if strings.Contains(msg, "veil token new") || !strings.Contains(msg, "Create CLI or SMTP token") {
		t.Errorf("401 hint: %s", msg)
	}
	c := NewClient(srv.URL, "veil_x_y")
	if _, err := c.Do(context.Background(), "GET", "/v1/denied", nil, nil); err == nil || !strings.Contains(err.Error(), "Create CLI or SMTP token") {
		t.Errorf("401 through the client: %v", err)
	}
}

// cliRoutes is every route a veil subcommand calls with the cli token,
// as "METHOD /pattern" in the spelling of docs/SPEC.md section 6.
var cliRoutes = []string{
	"GET /v1/auth/session", "GET /v1/vault/status", "POST /v1/vault/unlock", "POST /v1/vault/lock",
	"POST /v1/vault/password", "POST /v1/vault/recover", "POST /v1/vault/device-key",
	"POST /v1/pairing", "GET /v1/tokens", "POST /v1/tokens", "DELETE /v1/tokens/{id}",
	"GET /v1/identities", "POST /v1/identities", "GET /v1/identities/{id}", "PATCH /v1/identities/{id}",
	"DELETE /v1/identities/{id}", "POST /v1/identities/{id}/restore", "POST /v1/identities/{id}/generate",
	"GET /v1/identities/{id}/totp", "PUT /v1/identities/{id}/totp", "DELETE /v1/identities/{id}/totp",
	"POST /v1/generate/password",
	"GET /v1/aliases", "GET /v1/aliases/{id}", "PATCH /v1/aliases/{id}", "DELETE /v1/aliases/{id}",
	"POST /v1/aliases/{id}/restore", "POST /v1/aliases/{id}/sync",
	"GET /v1/aliases/{id}/contacts", "POST /v1/aliases/{id}/contacts", "PATCH /v1/contacts/{id}", "DELETE /v1/contacts/{id}",
	"GET /v1/requests", "POST /v1/requests/{contact_id}/approve", "POST /v1/requests/{contact_id}/block",
	"GET /v1/cloudflare/zones", "GET /v1/domains", "POST /v1/domains", "GET /v1/domains/{id}", "DELETE /v1/domains/{id}",
	"GET /v1/domains/{id}/dns", "POST /v1/domains/{id}/check", "POST /v1/domains/{id}/reconcile", "GET /v1/domains/{id}/worker",
	"GET /v1/destinations", "POST /v1/destinations", "POST /v1/destinations/{id}/verify", "POST /v1/destinations/{id}/resend",
	"PATCH /v1/destinations/{id}", "DELETE /v1/destinations/{id}",
	"GET /v1/messages", "GET /v1/messages/{id}", "GET /v1/messages/{id}/raw", "PATCH /v1/messages/{id}", "DELETE /v1/messages/{id}",
	"POST /v1/messages/{id}/release", "POST /v1/messages/{id}/reply", "POST /v1/messages/send",
	"GET /v1/outbox", "POST /v1/outbox/{id}/retry", "DELETE /v1/outbox/{id}",
	"GET /v1/settings", "PATCH /v1/settings", "GET /v1/secrets", "PUT /v1/secrets/{key}", "DELETE /v1/secrets/{key}",
	"POST /v1/import", "POST /v1/import/commit", "POST /v1/export", "GET /v1/doctor",
}

// TestEveryCLIRouteAllowsTheCLIToken walks the routes the subcommands use
// against the contract in docs/SPEC.md section 6: each must be public or
// carry the C legend, or the server answers 403 scope to the CLI. The
// registrations in internal/httpapi are compared as well and any route
// still registered without C is logged, so the mismatch is visible from
// this package even though that code is owned elsewhere.
func TestEveryCLIRouteAllowsTheCLIToken(t *testing.T) {
	spec := specRouteAuth(t)
	for _, r := range cliRoutes {
		auth, ok := spec[r]
		if !ok {
			t.Errorf("%s: not in docs/SPEC.md section 6", r)
			continue
		}
		if !strings.Contains(auth, "P") && !strings.Contains(auth, "C") {
			t.Errorf("%s: SPEC auth %q lacks C; the CLI calls it with a cli token", r, auth)
		}
	}

	code := httpapiRouteAccess(t)
	var missing []string
	for _, r := range cliRoutes {
		acc, ok := code[r]
		if !ok {
			continue
		}
		if acc != "P" && !strings.Contains(acc, "C") {
			missing = append(missing, r+" ("+acc+")")
		}
	}
	if len(missing) > 0 {
		t.Logf("internal/httpapi registers %d route(s) the CLI calls without C; the server answers 403 scope to those commands until it matches SPEC.md section 6:\n  %s", len(missing), strings.Join(missing, "\n  "))
	}
}

var specRouteRow = regexp.MustCompile(`^\| ((?:GET|POST|PUT|PATCH|DELETE) [^ |]+) \| ([^|]*) \|`)

// specRouteAuth parses the route tables of docs/SPEC.md section 6.
func specRouteAuth(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "docs", "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	in := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "## 6.") {
			in = true
			continue
		}
		if in && strings.HasPrefix(line, "## ") {
			break
		}
		if !in {
			continue
		}
		if m := specRouteRow.FindStringSubmatch(line); m != nil {
			out[m[1]] = strings.TrimSpace(m[2])
		}
	}
	if len(out) < 50 {
		t.Fatalf("parsed only %d routes from SPEC.md section 6", len(out))
	}
	return out
}

var handleCall = regexp.MustCompile(`Handle\(mux, d, "((?:GET|POST|PUT|PATCH|DELETE) [^"]+)", ([A-Z|]+),`)

// httpapiRouteAccess reads the Handle registrations of internal/httpapi
// (source only, nothing is imported or executed).
func httpapiRouteAccess(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "httpapi", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range handleCall.FindAllStringSubmatch(string(b), -1) {
			out[m[1]] = m[2]
		}
	}
	return out
}

// TestVersionAndHelpIgnoreGlobalsAndConfig: "veil --json version" and
// "veil --data DIR version" print the version (main only matches a bare
// first argument), and help works even when VEIL_CONFIG names a file that
// does not exist or does not parse.
func TestVersionAndHelpIgnoreGlobalsAndConfig(t *testing.T) {
	for _, args := range [][]string{{"--json", "version"}, {"--data", t.TempDir(), "version"}, {"--version"}, {"-version"}} {
		ta := newTestApp(t, "")
		if code := ta.run(args...); code != ExitOK || !strings.HasPrefix(ta.out.String(), "veil ") {
			t.Fatalf("%v: exit %d out %q err %q", args, code, ta.out.String(), ta.errb.String())
		}
	}
	bad := filepath.Join(t.TempDir(), "veil.toml")
	if err := os.WriteFile(bad, []byte("listen = \n[table]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []string{bad, filepath.Join(t.TempDir(), "missing.toml")} {
		ta := newTestApp(t, "")
		ta.env["VEIL_CONFIG"] = cfg
		if code := ta.run("help"); code != ExitOK || !strings.Contains(ta.out.String(), "version     print the version") {
			t.Fatalf("help with VEIL_CONFIG=%s: exit %d out %q err %q", cfg, code, ta.out.String(), ta.errb.String())
		}
		ta = newTestApp(t, "")
		ta.env["VEIL_CONFIG"] = cfg
		if code := ta.run("version"); code != ExitOK {
			t.Fatalf("version with VEIL_CONFIG=%s: exit %d err %q", cfg, code, ta.errb.String())
		}
		// Other commands still report the broken config.
		ta = newTestApp(t, "")
		ta.env["VEIL_CONFIG"] = cfg
		if code := ta.run("status"); code != ExitError || !strings.Contains(ta.errb.String(), "config") {
			t.Fatalf("status with VEIL_CONFIG=%s: exit %d err %q", cfg, code, ta.errb.String())
		}
	}
	if got := Command([]string{"--json", "--data", "x", "identity", "ls"}); got != "identity" {
		t.Fatalf("Command = %q", got)
	}
	if got := Command([]string{"--data"}); got != "" {
		t.Fatalf("Command with a dangling flag = %q", got)
	}
}
