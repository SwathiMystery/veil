package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/store"
)

// testParams sit at the floor so each derivation takes milliseconds.
var testParams = crypto.Params{MemKiB: crypto.MinMemKiB, Time: crypto.MinTime, Par: 1}

var password = []byte("correct horse battery")

func newTest(t *testing.T) *Vault {
	t.Helper()
	sk, _ := crypto.NewKey()
	v, err := New(Options{ServiceKey: sk})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// newStoreVault opens a temp database and a vault over it with the given
// idle lock; the vault is locked and uninitialized.
func newStoreVault(t *testing.T, idle time.Duration) (*Vault, *store.Store, string) {
	return newStoreVaultHook(t, idle, nil)
}

// newStoreVaultHook is newStoreVault with an OnLock hook set at
// construction, so the idle timer goroutine never races a later write.
func newStoreVaultHook(t *testing.T, idle time.Duration, onLock func()) (*Vault, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.OpenDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sk, _ := crypto.NewKey()
	v, err := New(Options{Store: st, DataDir: dir, ServiceKey: sk, IdleLock: idle, OnLock: onLock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Lock)
	return v, st, dir
}

func initVault(t *testing.T, v *Vault) string {
	t.Helper()
	rk, err := v.Init(context.Background(), password, testParams)
	if err != nil {
		t.Fatal(err)
	}
	return rk
}

func TestNewRequiresServiceKey(t *testing.T) {
	if _, err := New(Options{ServiceKey: []byte("short")}); err == nil {
		t.Fatal("short service key accepted")
	}
	v := newTest(t)
	if !v.Locked() {
		t.Fatal("new vault must start locked")
	}
}

func TestSClassAndHMAC(t *testing.T) {
	v := newTest(t)
	blob, err := v.EncS("secret", "cf_api_token", "value_senc", []byte("token"))
	if err != nil {
		t.Fatal(err)
	}
	if blob[0] != byte(crypto.ClassS) {
		t.Fatalf("class = %d", blob[0])
	}
	pt, err := v.DecS("secret", "cf_api_token", "value_senc", blob)
	if err != nil || string(pt) != "token" {
		t.Fatalf("DecS = %q %v", pt, err)
	}
	if _, err := v.DecS("secret", "other", "value_senc", blob); !errors.Is(err, crypto.ErrTamper) {
		t.Fatalf("wrong row err = %v", err)
	}
	// Dec accepts S blobs too, locked or not.
	if pt, err := v.Dec("secret", "cf_api_token", "value_senc", blob); err != nil || string(pt) != "token" {
		t.Fatalf("Dec of S = %q %v", pt, err)
	}
	m1, m2 := v.HMAC([]byte("123456")), v.HMAC([]byte("123456"))
	if len(m1) != 32 || !bytes.Equal(m1, m2) || bytes.Equal(m1, v.HMAC([]byte("654321"))) {
		t.Fatal("HMAC")
	}
}

func TestWithoutStore(t *testing.T) {
	v := newTest(t)
	ctx := context.Background()
	if _, err := v.MailboxPub(ctx); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("MailboxPub without store = %v", err)
	}
	if err := v.Unlock(ctx, password); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Unlock = %v", err)
	}
	if _, err := v.Enc("identity", "x", "label_enc", []byte("x")); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Enc locked without mailbox key = %v", err)
	}
	if _, err := v.Init(ctx, password, testParams); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Init = %v", err)
	}
	st := v.Status(ctx)
	if st.Initialized || !st.Locked || st.DeviceKey {
		t.Fatalf("status = %+v", st)
	}
}

func TestInitUnlockLockCycle(t *testing.T) {
	v, _, _ := newStoreVault(t, 0)
	ctx := context.Background()
	if _, err := v.Init(ctx, []byte("short"), testParams); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("short password = %v", err)
	}
	if _, err := v.Init(ctx, password, crypto.Params{MemKiB: 1024, Time: 1, Par: 1}); !errors.Is(err, crypto.ErrParams) {
		t.Fatalf("below floor = %v", err)
	}
	rk := initVault(t, v)
	if len(strings.ReplaceAll(rk, "-", "")) != crypto.RecoveryKeyLen || strings.Count(rk, "-") != 5 {
		t.Fatalf("recovery key display %q", rk)
	}
	if v.Locked() {
		t.Fatal("Init must leave the vault unlocked")
	}
	if _, err := v.Init(ctx, password, testParams); !errors.Is(err, ErrInitialized) {
		t.Fatalf("second init = %v", err)
	}
	st := v.Status(ctx)
	if !st.Initialized || st.Locked || st.UnlockedSince == 0 || st.LockAt != 0 {
		t.Fatalf("status = %+v", st)
	}

	// Round trip a V blob, then lock and watch the keys go.
	blob, err := v.Enc("identity", "id1", "label_enc", []byte("GitHub"))
	if err != nil {
		t.Fatal(err)
	}
	if blob[0] != byte(crypto.ClassV) {
		t.Fatalf("unlocked Enc class = %d", blob[0])
	}
	v.mu.RLock()
	rkCopy, mpCopy := v.recordKey, v.mailboxPriv
	v.mu.RUnlock()
	called := false
	v.opts.OnLock = func() { called = true }
	v.Lock()
	if !v.Locked() || !called {
		t.Fatal("Lock state or hook")
	}
	for _, b := range append(append([]byte(nil), rkCopy...), mpCopy...) {
		if b != 0 {
			t.Fatal("keys not zeroed")
		}
	}
	if _, err := v.Dec("identity", "id1", "label_enc", blob); !errors.Is(err, ErrLocked) {
		t.Fatalf("Dec while locked = %v", err)
	}

	// Wrong password fails with ErrBadPassword and leaves the vault locked;
	// the right one restores access to the V blob.
	if err := v.Unlock(ctx, []byte("wrong password here")); !errors.Is(err, ErrBadPassword) {
		t.Fatalf("wrong password = %v", err)
	}
	if !v.Locked() {
		t.Fatal("unlocked by a wrong password")
	}
	if err := v.Unlock(ctx, password); err != nil {
		t.Fatal(err)
	}
	pt, err := v.Dec("identity", "id1", "label_enc", blob)
	if err != nil || string(pt) != "GitHub" {
		t.Fatalf("Dec after unlock = %q %v", pt, err)
	}
	if _, err := v.Dec("identity", "id2", "label_enc", blob); !errors.Is(err, ErrTamper) {
		t.Fatalf("wrong row = %v", err)
	}
	// Unlock while unlocked verifies the password only.
	if err := v.Unlock(ctx, []byte("wrong password here")); !errors.Is(err, ErrBadPassword) {
		t.Fatalf("verify via Unlock = %v", err)
	}
	if err := v.Unlock(ctx, password); err != nil || v.Locked() {
		t.Fatalf("re-unlock = %v", err)
	}
	if err := v.VerifyPassword(ctx, password); err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyPassword(ctx, []byte("nope nope nope")); !errors.Is(err, ErrBadPassword) {
		t.Fatalf("VerifyPassword = %v", err)
	}
}

func insertIdentity(t *testing.T, v *Vault, st *store.Store, label string, sites []string) string {
	t.Helper()
	id := ids.New()
	lab, err := v.Enc("identity", id, "label_enc", []byte(label))
	if err != nil {
		t.Fatal(err)
	}
	js, _ := json.Marshal(sites)
	sit, err := v.Enc("identity", id, "sites_enc", js)
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	_, err = st.DB.Exec("INSERT INTO identity (id, label_enc, sites_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?)", id, lab, sit, now, now)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestMClassSweep: rows written while locked are M class, decrypt after
// unlock, and the sweep rewrites them to V; the site index is built from
// them at unlock.
func TestMClassSweep(t *testing.T) {
	v, st, _ := newStoreVault(t, 0)
	initVault(t, v)
	v.Lock()

	id := insertIdentity(t, v, st, "auto: shop", []string{"https://www.shop.example.co.uk/login", "Mail.Example.org"})
	var lab []byte
	if err := st.DB.QueryRow("SELECT label_enc FROM identity WHERE id = ?", id).Scan(&lab); err != nil {
		t.Fatal(err)
	}
	if lab[0] != byte(crypto.ClassM) {
		t.Fatalf("locked Enc class = %d", lab[0])
	}
	if _, err := v.Dec("identity", id, "label_enc", lab); !errors.Is(err, ErrLocked) {
		t.Fatalf("Dec M while locked = %v", err)
	}
	if v.SiteLookup("example.co.uk") != nil {
		t.Fatal("index must be empty while locked")
	}

	if err := v.Unlock(context.Background(), password); err != nil {
		t.Fatal(err)
	}
	pt, err := v.Dec("identity", id, "label_enc", lab)
	if err != nil || string(pt) != "auto: shop" {
		t.Fatalf("Dec M after unlock = %q %v", pt, err)
	}
	v.WaitSweep()
	if err := st.DB.QueryRow("SELECT label_enc FROM identity WHERE id = ?", id).Scan(&lab); err != nil {
		t.Fatal(err)
	}
	if lab[0] != byte(crypto.ClassV) {
		t.Fatalf("after sweep class = %d", lab[0])
	}
	pt, err = v.Dec("identity", id, "label_enc", lab)
	if err != nil || string(pt) != "auto: shop" {
		t.Fatalf("Dec after sweep = %q %v", pt, err)
	}
	var sitesBlob []byte
	st.DB.QueryRow("SELECT sites_enc FROM identity WHERE id = ?", id).Scan(&sitesBlob)
	if sitesBlob[0] != byte(crypto.ClassV) {
		t.Fatal("sites_enc not swept")
	}
	// A second sweep finds nothing.
	if n, err := v.Sweep(context.Background()); err != nil || n != 0 {
		t.Fatalf("second sweep = %d %v", n, err)
	}
	// Site index built at unlock from the stored sites, normalized.
	if got := v.SiteLookup("example.co.uk"); len(got) != 1 || got[0] != id {
		t.Fatalf("index example.co.uk = %v", got)
	}
	if got := v.SiteLookup("example.org"); len(got) != 1 || got[0] != id {
		t.Fatalf("index example.org = %v", got)
	}
}

// TestSiteIndexIgnoresCallerCancel: the login request context may be
// cancelled by the time the vault is marked unlocked (client disconnect
// during the KDF). The index must still be built in full, because nothing
// rebuilds it before the next unlock.
func TestSiteIndexIgnoresCallerCancel(t *testing.T) {
	v, st, _ := newStoreVault(t, 0)
	initVault(t, v)
	var want []string
	for i := 0; i < 20; i++ {
		want = append(want, insertIdentity(t, v, st, "site", []string{"https://www.shop.example/login"}))
	}
	r, err := v.loadRow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	vk, err := v.openVK(context.Background(), password, r)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.Zero(vk)
	v.Lock()
	if v.SiteLookup("shop.example") != nil {
		t.Fatal("index must be empty while locked")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := v.unlockWith(ctx, vk, r.MailboxPrivEnc); err != nil {
		t.Fatal(err)
	}
	if v.Locked() {
		t.Fatal("vault should be unlocked")
	}
	got := v.SiteLookup("shop.example")
	if len(got) != len(want) {
		t.Fatalf("index has %d of %d identities after a cancelled unlock context", len(got), len(want))
	}
}

func TestSiteIndexUpdates(t *testing.T) {
	v, _, _ := newStoreVault(t, 0)
	initVault(t, v)
	v.SiteSet("id1", []string{"example.com", "shop.example"})
	v.SiteSet("id2", []string{"example.com"})
	if got := v.SiteLookup("example.com"); len(got) != 2 {
		t.Fatalf("lookup = %v", got)
	}
	v.SiteSet("id1", []string{"other.example", "other.example", ""})
	if got := v.SiteLookup("example.com"); len(got) != 1 || got[0] != "id2" {
		t.Fatalf("after reset = %v", got)
	}
	if got := v.SiteLookup("shop.example"); got != nil {
		t.Fatalf("stale entry = %v", got)
	}
	got := v.SiteLookup("other.example")
	if len(got) != 1 {
		t.Fatalf("dedupe: %v", got)
	}
	got[0] = "mutated"
	if v.SiteLookup("other.example")[0] != "id1" {
		t.Fatal("SiteLookup must return a copy")
	}
	v.SiteSet("id1", nil)
	if v.SiteLookup("other.example") != nil {
		t.Fatal("empty list must remove the identity")
	}
	v.Lock()
	if v.SiteLookup("example.com") != nil {
		t.Fatal("index not dropped")
	}
}

func TestSiteKey(t *testing.T) {
	cases := map[string]string{
		"https://accounts.google.com/signin?x=1": "google.com",
		"shop.example.co.uk":                     "example.co.uk",
		"GitHub.com.":                            "github.com",
		"foo.github.io":                          "foo.github.io",
		"user@mail.example.org:8443":             "example.org",
		"localhost":                              "localhost",
		"192.168.1.10":                           "192.168.1.10",
		"[2001:db8::1]:443":                      "2001:db8::1",
		"co.uk":                                  "co.uk",
		"":                                       "",
	}
	for in, want := range cases {
		if got := SiteKey(in); got != want {
			t.Errorf("SiteKey(%q) = %q, want %q", in, got, want)
		}
	}
	keys := SiteKeys([]string{"a.example.com", "b.example.com", "", "x.org"})
	if len(keys) != 2 || keys[0] != "example.com" || keys[1] != "x.org" {
		t.Fatalf("SiteKeys = %v", keys)
	}
}

func TestIdleTimerFires(t *testing.T) {
	locked := make(chan struct{}, 4)
	v, _, _ := newStoreVaultHook(t, 200*time.Millisecond, func() { locked <- struct{}{} })
	initVault(t, v)
	st := v.Status(context.Background())
	if st.LockAt == 0 {
		t.Fatalf("LockAt missing: %+v", st)
	}
	// Touching keeps it alive past the first deadline.
	time.Sleep(120 * time.Millisecond)
	v.Touch()
	select {
	case <-locked:
		t.Fatal("locked despite Touch")
	case <-time.After(120 * time.Millisecond):
	}
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		t.Fatal("idle timer did not fire")
	}
	if !v.Locked() {
		t.Fatal("not locked")
	}
	// SetIdleLock re-arms at runtime.
	if err := v.Unlock(context.Background(), password); err != nil {
		t.Fatal(err)
	}
	v.SetIdleLock(0)
	time.Sleep(300 * time.Millisecond)
	if v.Locked() {
		t.Fatal("locked with idle lock off")
	}
	v.SetIdleLock(30 * time.Millisecond)
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		t.Fatal("re-armed timer did not fire")
	}
}

func TestPasswordChangeRecoveryAndRotate(t *testing.T) {
	v, _, _ := newStoreVault(t, 0)
	ctx := context.Background()
	rk := initVault(t, v)
	blob, _ := v.Enc("identity", "id", "notes_enc", []byte("keep me"))
	next := []byte("a brand new password")

	if err := v.ChangePassword(ctx, []byte("wrong wrong wrong"), next, nil); !errors.Is(err, ErrBadPassword) {
		t.Fatalf("change with wrong current = %v", err)
	}
	if err := v.ChangePassword(ctx, password, []byte("tiny"), nil); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("short new = %v", err)
	}
	p := crypto.Params{Time: 3}
	if err := v.ChangePassword(ctx, password, next, &p); err != nil {
		t.Fatal(err)
	}
	r, _ := v.loadRow(ctx)
	if r.KDFTime != 3 || r.KDFMemKiB != int64(testParams.MemKiB) {
		t.Fatalf("params after change: %+v", r)
	}
	v.Lock()
	if err := v.Unlock(ctx, password); !errors.Is(err, ErrBadPassword) {
		t.Fatal("old password still works")
	}
	if err := v.Unlock(ctx, next); err != nil {
		t.Fatal(err)
	}
	if pt, err := v.Dec("identity", "id", "notes_enc", blob); err != nil || string(pt) != "keep me" {
		t.Fatalf("record after password change = %q %v", pt, err)
	}

	// Rotate the recovery key: the old one stops working.
	rk2, err := v.RotateRecoveryKey(ctx, next)
	if err != nil || rk2 == rk {
		t.Fatalf("rotate = %q %v", rk2, err)
	}
	if _, err := v.Recover(ctx, rk, []byte("recovered password")); !errors.Is(err, ErrBadRecoveryKey) {
		t.Fatalf("old rk = %v", err)
	}
	if _, err := v.Recover(ctx, "not a key", []byte("recovered password")); !errors.Is(err, ErrBadRecoveryKey) {
		t.Fatalf("garbage rk = %v", err)
	}
	// Recovery accepts any spacing and hyphens, sets the password and
	// rotates RK (single use).
	spaced := strings.ReplaceAll(rk2, "-", " ")
	rk3, err := v.Recover(ctx, spaced, []byte("recovered password"))
	if err != nil || rk3 == rk2 {
		t.Fatalf("recover = %q %v", rk3, err)
	}
	if _, err := v.Recover(ctx, rk2, []byte("recovered password")); !errors.Is(err, ErrBadRecoveryKey) {
		t.Fatal("recovery key reusable")
	}
	v.Lock()
	if err := v.Unlock(ctx, next); !errors.Is(err, ErrBadPassword) {
		t.Fatal("pre-recovery password still works")
	}
	if err := v.Unlock(ctx, []byte("recovered password")); err != nil {
		t.Fatal(err)
	}
	if pt, err := v.Dec("identity", "id", "notes_enc", blob); err != nil || string(pt) != "keep me" {
		t.Fatalf("record after recovery = %q %v", pt, err)
	}
}

func TestDeviceKey(t *testing.T) {
	v, _, dir := newStoreVault(t, 0)
	ctx := context.Background()
	initVault(t, v)
	v.Lock()
	if err := v.UnlockWithDevice(ctx); !errors.Is(err, ErrNoDeviceKey) {
		t.Fatalf("no device key = %v", err)
	}
	if err := v.SetDeviceKey(ctx, []byte("wrong wrong wrong"), true); !errors.Is(err, ErrBadPassword) {
		t.Fatalf("enable with wrong password = %v", err)
	}
	if err := v.SetDeviceKey(ctx, password, true); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, DeviceKeyFile))
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Size() != crypto.KeySize {
		t.Fatalf("device.key stat = %v %v", fi, err)
	}
	if !v.Status(ctx).DeviceKey {
		t.Fatal("status device_key false")
	}
	if err := v.UnlockWithDevice(ctx); err != nil {
		t.Fatal(err)
	}
	if v.Locked() {
		t.Fatal("still locked")
	}
	v.Lock()
	// A corrupted key file is refused.
	os.WriteFile(filepath.Join(dir, DeviceKeyFile), bytes.Repeat([]byte{7}, crypto.KeySize), 0o600)
	if err := v.UnlockWithDevice(ctx); !errors.Is(err, ErrTamper) {
		t.Fatalf("bad device key = %v", err)
	}
	if err := v.SetDeviceKey(ctx, password, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, DeviceKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("device.key not removed")
	}
	if v.Status(ctx).DeviceKey {
		t.Fatal("status device_key true after disable")
	}
	if err := v.UnlockWithDevice(ctx); !errors.Is(err, ErrNoDeviceKey) {
		t.Fatalf("after disable = %v", err)
	}
}

// TestArgonAdmission: one running, four waiting, the sixth is ErrBusy.
func TestArgonAdmission(t *testing.T) {
	v := newTest(t)
	ctx := context.Background()
	release, err := v.acquireArgon(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, ArgonQueue)
	for i := 0; i < ArgonQueue; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := v.acquireArgon(ctx)
			if err == nil {
				rel()
			}
			results <- err
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for int(v.argonWaiting.Load()) < ArgonConcurrency+ArgonQueue {
		if time.Now().After(deadline) {
			t.Fatalf("waiting = %d", v.argonWaiting.Load())
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := v.acquireArgon(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("sixth caller = %v", err)
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	release()
	wg.Wait()
	for i := 0; i < ArgonQueue; i++ {
		if err := <-results; err != nil {
			t.Fatalf("queued caller = %v", err)
		}
	}
	if v.argonWaiting.Load() != 0 {
		t.Fatalf("waiting after drain = %d", v.argonWaiting.Load())
	}
	// A cancelled context while waiting returns the context error.
	rel, _ := v.acquireArgon(ctx)
	if _, err := v.acquireArgon(cctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled wait = %v", err)
	}
	rel()
}

func TestEncStringHelpers(t *testing.T) {
	v, _, _ := newStoreVault(t, 0)
	initVault(t, v)
	if s, err := v.DecString("identity", "x", "notes_enc", nil); err != nil || s != "" {
		t.Fatalf("nil blob = %q %v", s, err)
	}
	blob, err := v.EncString("identity", "x", "notes_enc", "hello")
	if err != nil {
		t.Fatal(err)
	}
	if s, err := v.DecString("identity", "x", "notes_enc", blob); err != nil || s != "hello" {
		t.Fatalf("round trip = %q %v", s, err)
	}
	if _, err := v.Dec("identity", "x", "notes_enc", []byte{9, 1, 2}); err == nil {
		t.Fatal("unknown class accepted")
	}
}

// TestBenchmark: the benchmark runs under the Argon2 semaphore (one at a
// time, ArgonQueue waiting, ErrBusy beyond), rejects parameters outside the
// crypto bounds before any work, and returns a positive duration.
func TestBenchmark(t *testing.T) {
	v := newTest(t)
	ctx := context.Background()
	d, err := v.Benchmark(ctx, crypto.Params{MemKiB: crypto.MinMemKiB, Time: crypto.MinTime})
	if err != nil || d <= 0 {
		t.Fatalf("benchmark: %v %v", d, err)
	}
	if _, err := v.Benchmark(ctx, crypto.Params{MemKiB: crypto.MaxMemKiB * 2, Time: 2, Par: 1}); !errors.Is(err, crypto.ErrParams) {
		t.Fatalf("over the ceiling: %v", err)
	}
	if _, err := v.Benchmark(ctx, crypto.Params{MemKiB: crypto.MinMemKiB, Time: crypto.MaxTime + 1, Par: 1}); !errors.Is(err, crypto.ErrParams) {
		t.Fatalf("time over the ceiling: %v", err)
	}
	// Hold the slot and fill the queue; the next caller is refused at once.
	release, err := v.acquireArgon(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < ArgonQueue; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := v.acquireArgon(ctx)
			if err != nil {
				t.Errorf("queued acquire: %v", err)
				return
			}
			rel()
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for int(v.argonWaiting.Load()) < ArgonConcurrency+ArgonQueue {
		if time.Now().After(deadline) {
			t.Fatal("queue never filled")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := v.Benchmark(ctx, testParams); !errors.Is(err, ErrBusy) {
		t.Fatalf("over capacity: %v", err)
	}
	release()
	wg.Wait()
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := v.Benchmark(cctx, testParams); err == nil {
		t.Fatal("cancelled benchmark ran")
	}
	if v.argonWaiting.Load() != 0 {
		t.Fatalf("waiting count leaked: %d", v.argonWaiting.Load())
	}
}

// TestOnUnlockHook: the hook set with SetOnUnlock runs once per unlock, not
// on a wrong password and not when the vault is already open.
func TestOnUnlockHook(t *testing.T) {
	v, _, _ := newStoreVault(t, 0)
	fired := make(chan struct{}, 8)
	v.SetOnUnlock(func() { fired <- struct{}{} })
	ctx := context.Background()
	initVault(t, v) // Init leaves the vault unlocked and fires the hook.
	select {
	case <-fired:
	case <-time.After(5 * time.Second):
		t.Fatal("hook did not fire after Init")
	}
	if err := v.Unlock(ctx, password); err != nil {
		t.Fatal(err)
	}
	select {
	case <-fired:
		t.Fatal("hook fired for an unlock of an already open vault")
	case <-time.After(50 * time.Millisecond):
	}
	v.Lock()
	if err := v.Unlock(ctx, []byte("wrong password here")); !errors.Is(err, ErrBadPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	select {
	case <-fired:
		t.Fatal("hook fired for a failed unlock")
	case <-time.After(50 * time.Millisecond):
	}
	if err := v.Unlock(ctx, password); err != nil {
		t.Fatal(err)
	}
	select {
	case <-fired:
	case <-time.After(5 * time.Second):
		t.Fatal("hook did not fire after Unlock")
	}
}
