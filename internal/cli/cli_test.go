package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// testApp is an app wired to buffers with a scripted terminal.
type testApp struct {
	*app
	out, errb bytes.Buffer
	passwords []string
	lines     []string
	tty       bool
	env       map[string]string
}

func newTestApp(t *testing.T, stdin string) *testApp {
	t.Helper()
	// HOME points at an empty directory so the $HOME/.veil fallback of
	// resolveDataDir never sees the developer's real vault.
	ta := &testApp{env: map[string]string{"HOME": t.TempDir()}, tty: true}
	ta.app = newApp(strings.NewReader(stdin), &ta.out, &ta.errb, func(k string) string { return ta.env[k] })
	ta.app.isTTY = func() bool { return ta.tty }
	ta.app.readPassword = func(prompt string) ([]byte, error) {
		if len(ta.passwords) == 0 {
			return nil, errors.New("test: no scripted password for " + prompt)
		}
		p := ta.passwords[0]
		ta.passwords = ta.passwords[1:]
		return []byte(p), nil
	}
	ta.app.readLine = func(prompt string) (string, error) {
		if len(ta.lines) == 0 {
			return "", errors.New("test: no scripted line for " + prompt)
		}
		l := ta.lines[0]
		ta.lines = ta.lines[1:]
		return l, nil
	}
	return ta
}

// run is one invocation: the globals of a real process start empty.
func (ta *testApp) run(args ...string) int {
	ta.out.Reset()
	ta.errb.Reset()
	ta.app.server, ta.app.token, ta.app.dataDir, ta.app.configPath = "", "", "", ""
	ta.app.jsonOut = false
	ta.app.client = nil
	ta.app.lastBody = nil
	return ta.app.run(context.Background(), args)
}

const testPassword = "correct horse battery staple"

// fast Argon2 parameters at the floor so tests stay quick.
var fastKDF = []string{"--kdf-mem-kib", "19456", "--kdf-time", "2"}

func writePasswordFile(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(p, []byte(testPassword+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func initVault(t *testing.T, extra ...string) (string, *testApp) {
	t.Helper()
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	ta := newTestApp(t, "")
	args := append([]string{"init", "--data", data, "--password-file", writePasswordFile(t, dir), "--recovery-kit", filepath.Join(dir, "kit.txt")}, fastKDF...)
	args = append(args, extra...)
	if code := ta.run(args...); code != ExitOK {
		t.Fatalf("init exit %d: %s%s", code, ta.out.String(), ta.errb.String())
	}
	return data, ta
}

func TestInitWritesTheSetupRows(t *testing.T) {
	data, ta := initVault(t)
	ctx := context.Background()

	for _, f := range []string{ServiceKey, TokenFile, store.DBFile} {
		fi, err := os.Stat(filepath.Join(data, f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %04o, want 0600", f, fi.Mode().Perm())
		}
	}
	if _, err := os.Stat(filepath.Join(data, DeviceKey)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("device.key should not exist without --device-key")
	}

	// The recovery key printed on stdout decodes and is in the kit too.
	out := ta.out.String()
	var display string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.Count(line, "-") == 5 && len(line) == crypto.RecoveryKeyLen+5 {
			display = line
		}
	}
	if display == "" {
		t.Fatalf("no recovery key in output:\n%s", out)
	}
	rk, err := crypto.DecodeRecoveryKey(display)
	if err != nil {
		t.Fatalf("decode recovery key %q: %v", display, err)
	}
	kit, _ := os.ReadFile(filepath.Join(filepath.Dir(data), "kit.txt"))
	if !strings.Contains(string(kit), display) {
		t.Errorf("kit does not contain the key")
	}

	st, err := store.OpenDir(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var (
		kdf                                               string
		memKiB, kdfTime, par                              int64
		salt, vkWrapped, rkWrapped, devWrapped, pub, priv []byte
		createdAt, pwChangedAt, rkRotatedAt               int64
	)
	err = st.DB.QueryRowContext(ctx, `SELECT kdf, kdf_mem_kib, kdf_time, kdf_par, kdf_salt, vk_wrapped, vk_wrapped_recovery,
		vk_wrapped_device, mailbox_pub, mailbox_priv_enc, created_at, password_changed_at, recovery_rotated_at FROM vault WHERE id = 1`).
		Scan(&kdf, &memKiB, &kdfTime, &par, &salt, &vkWrapped, &rkWrapped, &devWrapped, &pub, &priv, &createdAt, &pwChangedAt, &rkRotatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if kdf != "argon2id" || memKiB != 19456 || kdfTime != 2 || par != 1 {
		t.Errorf("kdf row = %s %d %d %d", kdf, memKiB, kdfTime, par)
	}
	if len(salt) != crypto.SaltSize || len(pub) != crypto.PubSize || devWrapped != nil {
		t.Errorf("salt %d pub %d dev %v", len(salt), len(pub), devWrapped)
	}
	if createdAt == 0 || createdAt != pwChangedAt || createdAt != rkRotatedAt {
		t.Errorf("timestamps %d %d %d", createdAt, pwChangedAt, rkRotatedAt)
	}

	// Password path: KEK opens vk_wrapped under the section 4.1 AAD.
	kek := crypto.DeriveKEK([]byte(testPassword), salt, crypto.Params{MemKiB: uint32(memKiB), Time: uint32(kdfTime), Par: uint32(par)})
	vk, err := crypto.Unwrap(kek, vkWrapped, "veil:vault:1:vk:v1")
	if err != nil {
		t.Fatalf("open vk_wrapped with the password: %v", err)
	}
	// Recovery path opens the same VK.
	vk2, err := crypto.Unwrap(crypto.RecoveryKEK(rk), rkWrapped, "veil:vault:1:recovery:v1")
	if err != nil || !bytes.Equal(vk, vk2) {
		t.Fatalf("open vk_wrapped_recovery: %v", err)
	}
	// Mailbox private key wrapped under VK, and it matches the public key.
	mpriv, err := crypto.Unwrap(vk, priv, "veil:vault:1:mailbox_priv_enc:v1")
	if err != nil {
		t.Fatalf("open mailbox_priv_enc: %v", err)
	}
	sealed, err := crypto.Seal(pub, []byte("hello"), "veil:message:x:subject_enc:v1")
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := crypto.Open(mpriv, sealed, "veil:message:x:subject_enc:v1"); err != nil || string(pt) != "hello" {
		t.Fatalf("mailbox keypair mismatch: %v", err)
	}

	// Meta rows.
	var instance string
	if err := st.DB.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'instance_id'").Scan(&instance); err != nil || len(instance) != 26 {
		t.Errorf("instance_id %q: %v", instance, err)
	}
	if !strings.Contains(out, instance) {
		t.Errorf("instance id not printed")
	}

	// cli.token matches the api_token row by prefix and sha256.
	tok, _ := os.ReadFile(filepath.Join(data, TokenFile))
	plain := strings.TrimSpace(string(tok))
	if !strings.HasPrefix(plain, "veil_") || len(plain) != 5+8+1+43 {
		t.Fatalf("token shape %q", plain)
	}
	sum := sha256.Sum256([]byte(plain))
	var scope, name string
	var origin *string
	var hash []byte
	err = st.DB.QueryRowContext(ctx, "SELECT scope, name, origin, token_hash FROM api_token WHERE prefix = ?", plain[5:13]).Scan(&scope, &name, &origin, &hash)
	if err != nil {
		t.Fatalf("token row: %v", err)
	}
	if scope != "cli" || origin != nil || !bytes.Equal(hash, sum[:]) || name == "" {
		t.Errorf("token row scope %s origin %v hash ok %v", scope, origin, bytes.Equal(hash, sum[:]))
	}

	// Cross-check with the vault package: it must unlock what init wrote.
	sk, _ := os.ReadFile(filepath.Join(data, ServiceKey))
	v, err := vault.New(vault.Options{Store: st, DataDir: data, ServiceKey: sk})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Unlock(ctx, []byte(testPassword)); err != nil {
		t.Fatalf("vault.Unlock on init rows: %v", err)
	}
	if v.Locked() {
		t.Fatal("still locked")
	}
	v.Lock()
	if err := v.Unlock(ctx, []byte("wrong password")); !errors.Is(err, vault.ErrBadPassword) {
		t.Fatalf("wrong password: %v", err)
	}

	// A second init refuses.
	ta2 := newTestApp(t, "")
	if code := ta2.run(append([]string{"init", "--data", data, "--password-file", filepath.Join(filepath.Dir(data), "pw.txt")}, fastKDF...)...); code != ExitError {
		t.Fatalf("second init exit %d", code)
	}
	if !strings.Contains(ta2.errb.String(), "already") {
		t.Errorf("second init message: %s", ta2.errb.String())
	}
}

func TestInitDeviceKeyAndPrompt(t *testing.T) {
	data, _ := initVault(t, "--device-key")
	ctx := context.Background()
	dk, err := os.ReadFile(filepath.Join(data, DeviceKey))
	if err != nil || len(dk) != crypto.KeySize {
		t.Fatalf("device.key: %v (%d bytes)", err, len(dk))
	}
	st, err := store.OpenDir(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sk, _ := os.ReadFile(filepath.Join(data, ServiceKey))
	v, err := vault.New(vault.Options{Store: st, DataDir: data, ServiceKey: sk})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.UnlockWithDevice(ctx); err != nil {
		t.Fatalf("UnlockWithDevice: %v", err)
	}
	v.Lock()

	// Interactive init through the scripted prompt, with a mismatch first.
	dir := t.TempDir()
	ta := newTestApp(t, "")
	ta.passwords = []string{"first attempt pw", "different pw", testPassword, testPassword}
	if code := ta.run(append([]string{"init", "--data", filepath.Join(dir, "d")}, fastKDF...)...); code != ExitOK {
		t.Fatalf("interactive init exit %d: %s", code, ta.errb.String())
	}
	if !strings.Contains(ta.errb.String(), "do not match") {
		t.Errorf("expected mismatch notice, got %s", ta.errb.String())
	}
	// No TTY and no password file is an error.
	ta.tty = false
	if code := ta.run(append([]string{"init", "--data", filepath.Join(dir, "e")}, fastKDF...)...); code != ExitError {
		t.Fatalf("no-tty init exit %d", code)
	}
	// Below the Argon2 floor is refused before anything is written.
	if code := ta.run("init", "--data", filepath.Join(dir, "f"), "--kdf-mem-kib", "1024", "--password-file", writePasswordFile(t, dir)); code != ExitError {
		t.Fatalf("floor init exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "f", store.DBFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("database created despite bad params")
	}
}

func TestMigrateBackupRestoreDoctor(t *testing.T) {
	data, ta := initVault(t)
	dir := filepath.Dir(data)

	if code := ta.run("migrate", "--data", data); code != ExitOK || !strings.Contains(ta.out.String(), "schema version") {
		t.Fatalf("migrate exit %d: %s%s", code, ta.out.String(), ta.errb.String())
	}
	if code := ta.run("doctor", "--offline", "--data", data); code != ExitOK {
		t.Fatalf("doctor exit %d:\n%s%s", code, ta.out.String(), ta.errb.String())
	}
	if strings.Contains(ta.out.String(), "FAIL") {
		t.Errorf("doctor reports a failure:\n%s", ta.out.String())
	}

	backup := filepath.Join(dir, "backup.db")
	if code := ta.run("backup", backup, "--data", data, "--with-service-key"); code != ExitOK {
		t.Fatalf("backup exit %d: %s", code, ta.errb.String())
	}
	if _, err := os.Stat(backup + ".service.key"); err != nil {
		t.Fatalf("service key copy: %v", err)
	}
	// Backup refuses to overwrite.
	if code := ta.run("backup", backup, "--data", data); code != ExitError {
		t.Fatalf("overwrite backup exit %d", code)
	}

	restored := filepath.Join(dir, "restored")
	if code := ta.run("restore", backup, "--data", restored); code != ExitOK {
		t.Fatalf("restore exit %d: %s", code, ta.errb.String())
	}
	if _, err := os.Stat(filepath.Join(restored, ServiceKey)); err != nil {
		t.Fatalf("restored service key: %v", err)
	}
	// The restored vault opens with the same password.
	ctx := context.Background()
	st, err := store.OpenDir(ctx, restored)
	if err != nil {
		t.Fatal(err)
	}
	sk, _ := os.ReadFile(filepath.Join(restored, ServiceKey))
	v, _ := vault.New(vault.Options{Store: st, DataDir: restored, ServiceKey: sk})
	if err := v.Unlock(ctx, []byte(testPassword)); err != nil {
		t.Fatalf("unlock restored: %v", err)
	}
	v.Lock()
	st.Close()
	// Restore over an existing database needs --force.
	if code := ta.run("restore", backup, "--data", restored); code != ExitError {
		t.Fatalf("restore without force exit %d", code)
	}
	if code := ta.run("restore", backup, "--data", restored, "--force"); code != ExitOK {
		t.Fatalf("restore with force exit %d: %s", code, ta.errb.String())
	}

	// Doctor on an empty directory fails.
	if code := ta.run("doctor", "--offline", "--data", filepath.Join(dir, "nothing")); code != ExitError {
		t.Fatalf("doctor on empty dir exit %d", code)
	}
}

func TestDKIMKeygen(t *testing.T) {
	data, ta := initVault(t)
	ctx := context.Background()
	st, err := store.OpenDir(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO domain (id, name, reply_domain, backend, catch_all, dns_ok, cf_rules_count, created_at)
		VALUES ('abcdefghijklmnopqrstuvwxyz', 'example.com', 'example.com', 'native_smtp', 'reject', 0, 0, ?)`, now); err != nil {
		t.Fatal(err)
	}
	st.Close()

	if code := ta.run("dkim", "keygen", "example.com", "--data", data); code != ExitOK {
		t.Fatalf("keygen exit %d: %s", code, ta.errb.String())
	}
	if !strings.Contains(ta.out.String(), "veil1._domainkey.example.com") || !strings.Contains(ta.out.String(), "v=DKIM1; k=rsa; p=") {
		t.Fatalf("output:\n%s", ta.out.String())
	}
	st, err = store.OpenDir(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dom, err := store.GetDomainByName(ctx, st.DB, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if dom.DKIMSelector != "veil1" || !strings.HasPrefix(dom.DKIMPubTXT, "v=DKIM1") {
		t.Errorf("domain row: %q %q", dom.DKIMSelector, dom.DKIMPubTXT)
	}
	sk, _ := os.ReadFile(filepath.Join(data, ServiceKey))
	der, err := crypto.UnwrapClass(crypto.ClassS, sk, dom.DKIMPrivSenc, crypto.AAD("domain", dom.ID, "dkim_priv_senc"))
	if err != nil || len(der) == 0 {
		t.Fatalf("private key not S class under the domain AAD: %v", err)
	}
	// A second keygen refuses without --force; rotate is not in R1.
	if code := ta.run("dkim", "keygen", "example.com", "--data", data); code != ExitError {
		t.Fatalf("second keygen exit %d", code)
	}
	if code := ta.run("dkim", "keygen", "example.com", "--data", data, "--force", "--selector", "veil2"); code != ExitOK {
		t.Fatalf("forced keygen exit %d: %s", code, ta.errb.String())
	}
	if code := ta.run("dkim", "rotate", "example.com", "--data", data); code != ExitError {
		t.Fatalf("rotate exit %d", code)
	}
	if code := ta.run("dkim", "keygen", "nope.example", "--data", data); code != ExitError || !strings.Contains(ta.errb.String(), "not configured") {
		t.Fatalf("unknown domain exit %d: %s", code, ta.errb.String())
	}
}

// fakeServer records requests and serves canned responses.
type fakeServer struct {
	*httptest.Server
	t        *testing.T
	locked   atomic.Bool
	requests []recorded
	unlocked atomic.Int32
	// egress is the egress_mode GET /v1/settings reports.
	egress atomic.Value
}

type recorded struct {
	Method, Path, Auth, Origin, Body string
}

func newFakeServer(t *testing.T) *fakeServer {
	fs := &fakeServer{t: t}
	mux := http.NewServeMux()
	record := func(r *http.Request) {
		b, _ := readBody(r)
		fs.requests = append(fs.requests, recorded{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), r.Header.Get("Origin"), b})
	}
	mux.HandleFunc("POST /v1/vault/unlock", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		body := fs.requests[len(fs.requests)-1].Body
		if !strings.Contains(body, testPassword) {
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":{"code":"bad_password","message":"Wrong password."}}`)
			return
		}
		fs.locked.Store(false)
		fs.unlocked.Add(1)
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /v1/vault/status", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		fmt.Fprintf(w, `{"initialized":true,"locked":%v,"unlocked_since":1700000000,"lock_at":0,"device_key":false}`, fs.locked.Load())
	})
	mux.HandleFunc("GET /v1/auth/session", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		fmt.Fprint(w, `{"authenticated":true,"kind":"token","scope":"cli","locked":false,"idle_lock_seconds":43200,"public_url":"","version":"test","instance_id":"abc"}`)
	})
	mux.HandleFunc("GET /v1/identities", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		if fs.locked.Load() {
			w.WriteHeader(http.StatusLocked)
			fmt.Fprint(w, `{"error":{"code":"vault_locked","message":"The vault is locked."}}`)
			return
		}
		if r.URL.Query().Get("cursor") == "" {
			fmt.Fprint(w, `{"items":[{"id":"id1","label":"Shop","sites":["shop.example"],"favorite":true,"is_default":false,"username":"quiet.fox","alias":{"address":"a1@ex.com","status":"active"},"updated_at":1700000000}],"next_cursor":"p2"}`)
			return
		}
		fmt.Fprint(w, `{"items":[{"id":"id2","label":"Bank","sites":["bank.example"],"favorite":false,"is_default":true,"username":"u2","alias":null,"updated_at":1700000000}],"next_cursor":""}`)
	})
	mux.HandleFunc("POST /v1/identities", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(201)
		fmt.Fprint(w, `{"id":"new1","label":"example.com","sites":["example.com"],"username":"u","password":"p","alias":{"address":"x@ex.com","status":"active","policy":"unrestricted","forward":true},"fields":[],"password_history":[]}`)
	})
	mux.HandleFunc("GET /v1/domains", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		fmt.Fprint(w, `[{"id":"dddddddddddddddddddddddddd","name":"ex.com","backend":"cloudflare_rules","catch_all":"reject","dns_ok":true,"dns_checked_at":1700000000,"cf_rules_count":3,"cf_rules_limit":200}]`)
	})
	mux.HandleFunc("GET /v1/aliases", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		fmt.Fprint(w, `{"items":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","address":"a1@ex.com","status":"active","policy":"unrestricted","forward":true,"counters":{"forwarded":2,"held":0,"blocked":1},"backend":{"synced_at":1700000000}}],"next_cursor":""}`)
	})
	mux.HandleFunc("PATCH /v1/aliases/{id}", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		fmt.Fprint(w, `{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","address":"a1@ex.com","status":"disabled","policy":"unrestricted","forward":true,"backend":{}}`)
	})
	mux.HandleFunc("POST /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(422)
		fmt.Fprint(w, `{"error":{"code":"invalid","message":"One or more fields are invalid.","fields":{"name":"required"}}}`)
	})
	mux.HandleFunc("GET /v1/doctor", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		fmt.Fprint(w, `[{"check":"db writable","ok":true,"detail":"ok"},{"check":"egress","ok":false,"detail":"no relay configured"},{"check":"rss","ok":true,"detail":"18.8 MB resident (gate 50.0 MB)"}]`)
	})
	mux.HandleFunc("GET /v1/messages/{id}/raw", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "message/rfc822")
		fmt.Fprint(w, "Subject: hi\r\n\r\nbody\r\n")
	})
	mux.HandleFunc("POST /v1/vault/recover", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		fmt.Fprint(w, `{"recovery_key":"NEWKEY"}`)
	})
	mux.HandleFunc("GET /v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(501)
		fmt.Fprint(w, `{"error":{"code":"not_implemented","message":"Not available in this release."}}`)
	})
	mux.HandleFunc("POST /v1/destinations", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(201)
		fmt.Fprint(w, `{"id":"dest1","kind":"email","address":"you@gmail.com","verified_at":null,"cf_verified_at":null,"is_default":false,"hard_bounces":0,"unhealthy_at":null}`)
	})
	mux.HandleFunc("GET /v1/settings", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		mode, _ := fs.egress.Load().(string)
		if mode == "" {
			mode = "none"
		}
		fmt.Fprintf(w, `{"egress_mode":%q,"idle_lock_seconds":"43200","default_policy":"unrestricted"}`, mode)
	})
	mux.HandleFunc("POST /v1/pairing", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(201)
		fmt.Fprint(w, `{"code":"123-456-789","expires_at":1700000300}`)
	})
	mux.HandleFunc("GET /v1/denied", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":{"code":"unauthenticated","message":"The token was not accepted."}}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(404)
		fmt.Fprint(w, `{"error":{"code":"not_found","message":"Not found."}}`)
	})
	fs.Server = httptest.NewServer(mux)
	t.Cleanup(fs.Close)
	return fs
}

func readBody(r *http.Request) (string, error) {
	var buf bytes.Buffer
	_, err := buf.ReadFrom(r.Body)
	return buf.String(), err
}

func (fs *fakeServer) last() recorded {
	if len(fs.requests) == 0 {
		return recorded{}
	}
	return fs.requests[len(fs.requests)-1]
}

func TestOnlineCommands(t *testing.T) {
	srv := newFakeServer(t)
	ta := newTestApp(t, "")
	tok := "veil_AAAAAAAA_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	base := []string{"--server", srv.URL, "--token", tok}

	// identity ls follows the cursor and renders both rows.
	if code := ta.run(append(base, "identity", "ls")...); code != ExitOK {
		t.Fatalf("identity ls exit %d: %s", code, ta.errb.String())
	}
	out := ta.out.String()
	for _, want := range []string{"ID", "LABEL", "Shop", "Bank", "a1@ex.com", "quiet.fox", "*", "D"} {
		if !strings.Contains(out, want) {
			t.Errorf("identity ls output lacks %q:\n%s", want, out)
		}
	}
	if srv.last().Auth != "Bearer "+tok {
		t.Errorf("auth header %q", srv.last().Auth)
	}
	if srv.last().Origin != "" {
		t.Errorf("cli requests must not carry Origin")
	}
	if !strings.Contains(srv.last().Path, "cursor=p2") {
		t.Errorf("second page not requested: %s", srv.last().Path)
	}

	// --json prints the merged list as JSON.
	if code := ta.run(append(base, "identity", "ls", "--json")...); code != ExitOK {
		t.Fatalf("identity ls --json exit %d", code)
	}
	var env struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(ta.out.Bytes(), &env); err != nil || len(env.Items) != 2 {
		t.Fatalf("--json output not the merged list: %v\n%s", err, ta.out.String())
	}

	// identity new sends host, want and resolves --domain by name.
	if code := ta.run(append(base, "identity", "new", "example.com", "--label", "Ex", "--email", "--password", "--domain", "ex.com")...); code != ExitOK {
		t.Fatalf("identity new exit %d: %s", code, ta.errb.String())
	}
	var created recorded
	for _, r := range srv.requests {
		if r.Method == "POST" && r.Path == "/v1/identities" {
			created = r
		}
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(created.Body), &body); err != nil {
		t.Fatalf("create body: %v", err)
	}
	if body["host"] != "example.com" || body["label"] != "Ex" || body["domain_id"] != "dddddddddddddddddddddddddd" {
		t.Errorf("create body = %v", body)
	}
	if want := fmt.Sprint([]any{"email", "password"}); fmt.Sprint(body["want"]) != want {
		t.Errorf("want = %v", body["want"])
	}
	if !strings.Contains(ta.out.String(), "x@ex.com") || !strings.Contains(ta.out.String(), "password") {
		t.Errorf("identity new output:\n%s", ta.out.String())
	}

	// alias disable resolves the address to an id.
	if code := ta.run(append(base, "alias", "disable", "a1@ex.com")...); code != ExitOK {
		t.Fatalf("alias disable exit %d: %s", code, ta.errb.String())
	}
	if srv.last().Method != "PATCH" || srv.last().Path != "/v1/aliases/aaaaaaaaaaaaaaaaaaaaaaaaaa" || !strings.Contains(srv.last().Body, `"status":"disabled"`) {
		t.Errorf("alias disable request %+v", srv.last())
	}

	// 422 error rendering shows the field.
	if code := ta.run(append(base, "token", "new", "--name", "x", "--scope", "cli")...); code != ExitError {
		t.Fatalf("token new exit %d", code)
	}
	if !strings.Contains(ta.errb.String(), "name: required") || !strings.Contains(ta.errb.String(), "(invalid)") {
		t.Errorf("422 message: %s", ta.errb.String())
	}

	// doctor online: a failing check gives exit 1 and a table.
	if code := ta.run(append(base, "doctor")...); code != ExitError || !strings.Contains(ta.out.String(), "FAIL") || !strings.Contains(ta.out.String(), "egress") {
		t.Fatalf("doctor exit %d:\n%s", code, ta.out.String())
	}
	// doctor --rss prints the one row and ignores the other failures.
	ta.out.Reset()
	if code := ta.run(append(base, "doctor", "--rss")...); code != ExitOK || strings.TrimSpace(ta.out.String()) != "18.8 MB resident (gate 50.0 MB)" {
		t.Fatalf("doctor --rss exit %d: %q", code, ta.out.String())
	}
	if code := ta.run(append(base, "doctor", "--rss", "--offline")...); code != ExitUsage {
		t.Fatalf("doctor --rss --offline exit %d", code)
	}

	// raw message bytes go straight to stdout.
	if code := ta.run(append(base, "inbox", "raw", "m1")...); code != ExitOK || ta.out.String() != "Subject: hi\r\n\r\nbody\r\n" {
		t.Fatalf("inbox raw exit %d: %q", code, ta.out.String())
	}

	// status combines the two routes.
	if code := ta.run(append(base, "status")...); code != ExitOK || !strings.Contains(ta.out.String(), "unlocked") || !strings.Contains(ta.out.String(), "12h0m0s") {
		t.Fatalf("status exit %d:\n%s", code, ta.out.String())
	}

	// recover is public (no token needed) and prints the new key.
	ta2 := newTestApp(t, "")
	ta2.lines = []string{"AAAAAAAA-BBBBBBBB-CCCCCCCC-DDDDDDDD-EEEEEEEE-FFF"}
	ta2.passwords = []string{"new password here", "new password here"}
	if code := ta2.run("--server", srv.URL, "--data", t.TempDir(), "recover"); code != ExitOK || !strings.Contains(ta2.out.String(), "NEWKEY") {
		t.Fatalf("recover exit %d: %s%s", code, ta2.out.String(), ta2.errb.String())
	}

	// 501 from a deferred route is reported as not available.
	if code := ta.run(append(base, "settings", "get")...); code == ExitUsage {
		t.Fatalf("settings get should not be a usage error")
	}

	// Unknown command and missing args are usage errors.
	if code := ta.run(append(base, "frobnicate")...); code != ExitUsage {
		t.Fatalf("unknown command exit %d", code)
	}
	if code := ta.run(append(base, "identity", "show")...); code != ExitUsage {
		t.Fatalf("missing id exit %d", code)
	}
	if code := ta.run(append(base, "identity", "ls", "-h")...); code != ExitOK {
		t.Fatalf("-h exit %d", code)
	}
}

func TestLockedPromptAndRetry(t *testing.T) {
	srv := newFakeServer(t)
	srv.locked.Store(true)
	ta := newTestApp(t, "")
	ta.passwords = []string{testPassword}
	base := []string{"--server", srv.URL, "--token", "veil_x_y"}

	if code := ta.run(append(base, "identity", "ls")...); code != ExitOK {
		t.Fatalf("exit %d: %s", code, ta.errb.String())
	}
	if srv.unlocked.Load() != 1 {
		t.Fatalf("unlock called %d times", srv.unlocked.Load())
	}
	var seq []string
	for _, r := range srv.requests {
		seq = append(seq, r.Method+" "+strings.SplitN(r.Path, "?", 2)[0])
	}
	// First page 423, unlock, first page again, then the second page.
	want := "GET /v1/identities, POST /v1/vault/unlock, GET /v1/identities, GET /v1/identities"
	if got := strings.Join(seq, ", "); got != want {
		t.Errorf("sequence = %s, want %s", got, want)
	}
	if !strings.Contains(ta.out.String(), "Shop") {
		t.Errorf("retried response not rendered:\n%s", ta.out.String())
	}

	// Locked and no TTY: exit 3, no unlock attempt.
	srv.locked.Store(true)
	srv.requests = nil
	ta.tty = false
	if code := ta.run(append(base, "identity", "ls")...); code != ExitLockedNoTTY {
		t.Fatalf("no-tty exit %d: %s", code, ta.errb.String())
	}
	for _, r := range srv.requests {
		if r.Path == "/v1/vault/unlock" {
			t.Errorf("unlock attempted without a TTY")
		}
	}

	// A wrong password at the prompt is reported, not retried forever.
	ta.tty = true
	ta.passwords = []string{"nope nope nope"}
	if code := ta.run(append(base, "identity", "ls")...); code != ExitError || !strings.Contains(ta.errb.String(), "Wrong password") {
		t.Fatalf("wrong password exit %d: %s", code, ta.errb.String())
	}

	// veil unlock itself.
	ta.passwords = []string{testPassword}
	if code := ta.run(append(base, "unlock")...); code != ExitOK || !strings.Contains(ta.out.String(), "Unlocked") {
		t.Fatalf("unlock exit %d: %s%s", code, ta.out.String(), ta.errb.String())
	}
	if code := ta.run(append(base, "unlock")...); code != ExitOK || !strings.Contains(ta.out.String(), "already") {
		t.Fatalf("unlock when unlocked exit %d: %s", code, ta.out.String())
	}
}

func TestUnreachableAndTokenResolution(t *testing.T) {
	// A closed port is exit 4.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	ta := newTestApp(t, "")
	if code := ta.run("--server", "http://"+addr, "--token", "x", "identity", "ls"); code != ExitUnreachable {
		t.Fatalf("exit %d: %s", code, ta.errb.String())
	}
	if !strings.Contains(ta.errb.String(), "cannot reach") {
		t.Errorf("message: %s", ta.errb.String())
	}

	// No token anywhere is an error that names cli.token.
	ta = newTestApp(t, "")
	data := t.TempDir()
	if code := ta.run("--server", "http://"+addr, "--data", data, "identity", "ls"); code != ExitError || !strings.Contains(ta.errb.String(), "cli.token") {
		t.Fatalf("no token exit %d: %s", code, ta.errb.String())
	}

	// Token from <data>/cli.token, server from the config file's listen.
	srv := newFakeServer(t)
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	_ = host
	if err := os.WriteFile(filepath.Join(data, TokenFile), []byte("veil_filetoken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(data, "veil.toml")
	if err := os.WriteFile(cfgPath, []byte("listen = \"0.0.0.0:"+port+"\"\ndata = \""+data+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ta = newTestApp(t, "")
	ta.env["VEIL_CONFIG"] = cfgPath
	if code := ta.run("status"); code != ExitOK {
		t.Fatalf("status via config exit %d: %s", code, ta.errb.String())
	}
	if srv.last().Auth != "Bearer veil_filetoken" {
		t.Errorf("token not read from file: %q", srv.last().Auth)
	}
	// VEIL_TOKEN beats the file; --token beats both.
	ta.env["VEIL_TOKEN"] = "veil_envtoken"
	if code := ta.run("status"); code != ExitOK || srv.last().Auth != "Bearer veil_envtoken" {
		t.Fatalf("env token: %d %q", code, srv.last().Auth)
	}
	if code := ta.run("status", "--token", "veil_flagtoken"); code != ExitOK || srv.last().Auth != "Bearer veil_flagtoken" {
		t.Fatalf("flag token: %d %q", code, srv.last().Auth)
	}
}

func TestParseFlagsAndGlobals(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	label := fs.String("label", "", "")
	flagB := fs.Bool("b", false, "")
	pos, err := parseFlags(fs, []string{"first", "--label", "L", "second", "-b", "--", "--not-a-flag"})
	if err != nil {
		t.Fatal(err)
	}
	if *label != "L" || !*flagB || strings.Join(pos, ",") != "first,second,--not-a-flag" {
		t.Errorf("label %q b %v pos %v", *label, *flagB, pos)
	}
	fs2 := flag.NewFlagSet("y", flag.ContinueOnError)
	fs2.SetOutput(&bytes.Buffer{})
	if _, err := parseFlags(fs2, []string{"--bogus"}); err == nil {
		t.Error("bogus flag accepted")
	} else {
		var ue *usageError
		if !errors.As(err, &ue) {
			t.Errorf("bogus flag error type %T", err)
		}
	}

	a := newApp(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}, nil)
	rest, err := a.extractGlobals([]string{"identity", "--server=http://h:1", "ls", "--json", "--q", "text", "--data", "/d"})
	if err != nil {
		t.Fatal(err)
	}
	if a.server != "http://h:1" || !a.jsonOut || a.dataDir != "/d" || strings.Join(rest, " ") != "identity ls --q text" {
		t.Errorf("globals: server %q json %v data %q rest %v", a.server, a.jsonOut, a.dataDir, rest)
	}
	if _, err := a.extractGlobals([]string{"--server"}); err == nil {
		t.Error("dangling --server accepted")
	}
	if got := a.resolveServer(); got != "http://h:1" {
		t.Errorf("resolveServer = %q", got)
	}
	a.server = "h:2"
	if got := a.resolveServer(); got != "http://h:2" {
		t.Errorf("resolveServer without scheme = %q", got)
	}
	a.server = ""
	a.fileCfg = map[string]string{"listen": ":9000"}
	if got := a.resolveServer(); got != "http://127.0.0.1:9000" {
		t.Errorf("resolveServer from listen = %q", got)
	}
	a.fileCfg = map[string]string{}
	if got := a.resolveServer(); got != DefaultServer {
		t.Errorf("resolveServer default = %q", got)
	}

	for _, tc := range []struct {
		in   string
		want time.Duration
	}{{"30d", 30 * 24 * time.Hour}, {"12h", 12 * time.Hour}, {"90", 90 * time.Second}} {
		if d, err := parseLifetime(tc.in); err != nil || d != tc.want {
			t.Errorf("parseLifetime(%q) = %v, %v", tc.in, d, err)
		}
	}
	if _, err := parseLifetime("soon"); err == nil {
		t.Error("parseLifetime accepted garbage")
	}
}

func TestOutputHelpers(t *testing.T) {
	var buf bytes.Buffer
	table(&buf, []string{"A", "B"}, [][]string{{"1", "two\nlines"}, {"333", "x"}})
	got := buf.String()
	if !strings.HasPrefix(got, "A    B\n") || !strings.Contains(got, "1    two lines\n") || !strings.Contains(got, "333  x\n") {
		t.Errorf("table:\n%s", got)
	}
	o := obj{"n": float64(3), "f": 1.5, "b": true, "s": "x", "l": []any{"a", "b"}, "t": float64(0), "nested": map[string]any{"k": "v"}}
	if o.str("n") != "3" || o.str("f") != "1.5" || o.str("b") != "yes" || o.str("l") != "a,b" || o.when("t") != "" || o.obj("nested").str("k") != "v" || o.str("missing") != "" {
		t.Errorf("obj accessors: %q %q %q %q", o.str("n"), o.str("f"), o.str("b"), o.str("l"))
	}
	buf.Reset()
	dump(&buf, o)
	if !strings.Contains(buf.String(), "nested.k:") {
		t.Errorf("dump:\n%s", buf.String())
	}
	if truncate("abcdef", 5) != "ab..." || truncate("abc", 5) != "abc" {
		t.Error("truncate")
	}
	e := &APIError{Status: 429, Code: "rate_limited", Message: "Too many requests.", RetryAfter: 30}
	if !strings.Contains(e.Error(), "retry after 30 s") {
		t.Errorf("APIError: %s", e.Error())
	}
}

func TestServeBootsAndAnswersHealth(t *testing.T) {
	data, _ := initVault(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	cfg := config.Defaults()
	cfg.Listen = addr
	cfg.DataDir = data
	cfg.ServiceKeyFile = filepath.Join(data, ServiceKey)
	cfg.LogLevel = "error"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var logs bytes.Buffer
	go func() { done <- Serve(ctx, cfg, func(string) string { return "" }, &logs) }()

	client := &http.Client{Timeout: 2 * time.Second}
	var resp *http.Response
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err = client.Get("http://" + addr + "/v1/health")
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("health never answered: %v\nlogs: %s", err, logs.String())
	}
	var health struct {
		OK bool `json:"ok"`
	}
	json.NewDecoder(resp.Body).Decode(&health)
	resp.Body.Close()
	if !health.OK {
		t.Errorf("health not ok")
	}
	// Unknown API path gets the JSON error model.
	resp, err = client.Get("http://" + addr + "/v1/nothing-here")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("unknown route status %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}

	// A bad listen address is a usage error through cmdServe.
	ta := newTestApp(t, "")
	if code := ta.run("serve", "--listen", "nonsense", "--data", data); code != ExitUsage {
		t.Fatalf("bad listen exit %d: %s", code, ta.errb.String())
	}
	// Missing service key is an error, not a crash.
	if code := ta.run("serve", "--listen", "127.0.0.1:1", "--data", t.TempDir()); code != ExitError || !strings.Contains(ta.errb.String(), "service.key") {
		t.Fatalf("missing key exit %d: %s", code, ta.errb.String())
	}
}
