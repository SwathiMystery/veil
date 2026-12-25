package extension

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestManifest(t *testing.T) {
	m, err := ReadManifest()
	if err != nil {
		t.Fatal(err)
	}
	if m.ManifestVersion != 3 || m.Name != "veil" {
		t.Fatalf("manifest_version=%d name=%q", m.ManifestVersion, m.Name)
	}
	want := []string{"activeTab", "contextMenus", "storage"}
	got := append([]string(nil), m.Permissions...)
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("permissions = %v, want %v", m.Permissions, want)
	}
	if len(m.HostPermissions) != 0 {
		t.Errorf("host_permissions must be empty (optional_host_permissions only), got %v", m.HostPermissions)
	}
	wantOpt := []string{"http://127.0.0.1/*", "http://localhost/*", "https://*/*"}
	if strings.Join(m.OptionalHostPermissions, ",") != strings.Join(wantOpt, ",") {
		t.Errorf("optional_host_permissions = %v", m.OptionalHostPermissions)
	}
	for _, p := range []string{"tabs", "webRequest", "declarativeNetRequest", "scripting", "privacy", "unlimitedStorage", "alarms"} {
		for _, have := range m.Permissions {
			if have == p {
				t.Errorf("permission %q must not be requested", p)
			}
		}
	}
	if m.Background.ServiceWorker != "sw.js" || m.OptionsPage != "options.html" || m.Action.DefaultPopup != "popup.html" {
		t.Errorf("background/options/popup wiring wrong: %+v", m)
	}
	if len(m.ContentScripts) != 1 {
		t.Fatalf("content_scripts = %d entries", len(m.ContentScripts))
	}
	cs := m.ContentScripts[0]
	if strings.Join(cs.JS, ",") != "shared/detect.js,shared/fill.js,content.js" || cs.RunAt != "document_idle" || !cs.AllFrames || strings.Join(cs.Matches, ",") != "<all_urls>" {
		t.Errorf("content script entry = %+v", cs)
	}
	for _, c := range []string{"fill", "new-identity"} {
		if _, ok := m.Commands[c]; !ok {
			t.Errorf("command %q missing", c)
		}
	}
	// Every referenced file exists in the embedded tree.
	refs := []string{m.Background.ServiceWorker, m.OptionsPage, m.Action.DefaultPopup}
	refs = append(refs, cs.JS...)
	for _, v := range m.Icons {
		refs = append(refs, v)
	}
	for _, r := range refs {
		if _, err := Files.ReadFile(r); err != nil {
			t.Errorf("manifest references %s: %v", r, err)
		}
	}
}

func TestSizeBudget(t *testing.T) {
	n, err := TotalBytes()
	if err != nil {
		t.Fatal(err)
	}
	if n > MaxBytes {
		t.Fatalf("extension is %d bytes, budget %d", n, MaxBytes)
	}
	t.Logf("extension total %d bytes (budget %d)", n, MaxBytes)
}

// Only sw.js holds the token and talks to the network (SPEC 9.1). The other
// scripts must not read storage, carry an Authorization header or call fetch.
func TestTokenStaysInServiceWorker(t *testing.T) {
	for _, p := range []string{"content.js", "shared/detect.js", "shared/fill.js", "popup.js", "options.js", "shim.js"} {
		b, err := Files.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, bad := range []string{"storage.local", "storage.session", "Authorization", "fetch(", "XMLHttpRequest", "innerHTML", "postMessage"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s contains %q", p, bad)
			}
		}
	}
	sw, _ := Files.ReadFile("sw.js")
	for _, need := range []string{"s.id === chrome.runtime.id", "hostOf(s.url)", `"top:" + tabId`} {
		if !strings.Contains(string(sw), need) {
			t.Errorf("sw.js is missing %q", need)
		}
	}
	cs, _ := Files.ReadFile("content.js")
	if !strings.Contains(string(cs), `attachShadow({ mode: "closed" })`) || !strings.Contains(string(cs), `"v-" + rand(8)`) {
		t.Error("content.js must use a random tag name with a closed shadow root")
	}
}

var banned = regexp.MustCompile(`[\x{2013}\x{2014}\x{2026}\x{2190}-\x{21FF}\x{2600}-\x{27BF}\x{1F000}-\x{1FAFF}]`)

func TestPlainPunctuation(t *testing.T) {
	paths, err := Paths()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		// Binary assets (icons, the bundled font) are not source.
		if strings.HasSuffix(p, ".png") || strings.HasSuffix(p, ".woff2") {
			continue
		}
		b, _ := Files.ReadFile(p)
		if loc := banned.FindIndex(b); loc != nil {
			t.Errorf("%s has banned punctuation at byte %d", p, loc[0])
		}
	}
	extra, _ := filepath.Glob(filepath.Join("..", "testdata", "extension", "*"))
	extra = append(extra, filepath.Join("..", "docs", "EXTENSION.md"))
	for _, p := range extra {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if loc := banned.FindIndex(b); loc != nil {
			t.Errorf("%s has banned punctuation at byte %d", p, loc[0])
		}
	}
}

// Headless Chrome harness. Set CHROME_BIN to run; skipped otherwise.

func chromeBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("CHROME_BIN")
	if bin == "" {
		t.Skip("CHROME_BIN not set")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("CHROME_BIN=%s: %v", bin, err)
	}
	return bin
}

func absPath(t *testing.T, rel string) string {
	t.Helper()
	p, err := filepath.Abs(rel)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// dumpDOM loads an HTML string in headless Chrome and returns the JSON the page
// wrote into <pre id="veil-test-result">.
func dumpDOM(t *testing.T, bin, page string) string {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "page.html")
	if err := os.WriteFile(file, []byte(page), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run",
		"--disable-extensions", "--user-data-dir="+filepath.Join(dir, "profile"), "--allow-file-access-from-files",
		"--virtual-time-budget=4000", "--dump-dom", "file://"+file)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("chrome: %v", err)
	}
	m := regexp.MustCompile(`(?s)<pre id="veil-test-result">(.*?)</pre>`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("no result block in DOM dump:\n%s", out)
	}
	return html.UnescapeString(string(m[1]))
}

const harnessJS = `(async function () {
  const D = window.VeilDetect, F = window.VeilFill, plan = window.__veilPlan || {};
  const out = { fields: [], forms: {}, values: {}, mirrors: {} };
  const name = el => el.id || el.getAttribute("name") || el.tagName.toLowerCase();
  const all = D.collect(document), find = sel => all.find(el => el.matches(sel));
  for (const f of D.scan(document)) out.fields.push({ name: name(f.el), kind: f.kind });
  const conts = new Set(); all.forEach(el => conts.add(D.container(el)));
  let i = 0;
  for (const c of conts) {
    const fs = D.fieldsOf(c), key = c.nodeType === 9 ? "document" : c.nodeType === 11 ? "shadow" : (c.id || "form" + i++);
    const foc = plan.focused ? fs.find(x => x.el.matches(plan.focused)) : null;
    out.forms[key] = D.formKind(fs, foc ? foc.kind : null, c);
  }
  if (plan.fills) {
    const pairs = [];
    for (const sel in plan.fills) { const el = find(sel); if (el) pairs.push({ el, value: plan.fills[sel] }); }
    await F.fillAll(pairs);
    for (const sel in plan.fills) { const el = find(sel); out.values[sel] = el ? el.value : null; }
  }
  (plan.mirrors || []).forEach(sel => { const el = document.querySelector(sel); out.mirrors[sel] = el ? el.textContent : null; });
  const pre = document.createElement("pre"); pre.id = "veil-test-result"; pre.textContent = JSON.stringify(out);
  document.body.appendChild(pre);
})();`

type harnessOut struct {
	Fields  []struct{ Name, Kind string } `json:"fields"`
	Forms   map[string]string             `json:"forms"`
	Values  map[string]string             `json:"values"`
	Mirrors map[string]string             `json:"mirrors"`
}

func runFixture(t *testing.T, bin, fixture, plan string) harnessOut {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "testdata", "extension", fixture))
	if err != nil {
		t.Fatal(err)
	}
	shared := absPath(t, "shared")
	inject := fmt.Sprintf(`<script src="file://%s/detect.js"></script><script src="file://%s/fill.js"></script><script>window.__veilPlan = %s;</script><script>%s</script></body>`,
		shared, shared, plan, harnessJS)
	page := strings.Replace(string(src), "</body>", inject, 1)
	if page == string(src) {
		t.Fatalf("%s has no </body>", fixture)
	}
	var out harnessOut
	if err := json.Unmarshal([]byte(dumpDOM(t, bin, page)), &out); err != nil {
		t.Fatalf("parse harness output: %v", err)
	}
	return out
}

func TestHeadlessDetect(t *testing.T) {
	bin := chromeBin(t)
	cases := []struct {
		fixture string
		plan    string
		fields  map[string]string
		forms   map[string]string
	}{
		{"login.html", "{}", map[string]string{"email": "email", "password": "password"}, map[string]string{"login": "login"}},
		{"signup.html", "{}", map[string]string{"username": "username", "email": "email", "pw": "new-password", "pw2": "new-password"}, map[string]string{"signup": "signup"}},
		{"otp.html", `{"focused":"#otc"}`, map[string]string{"otc": "totp", "code": "totp"}, map[string]string{"otp": "otp", "emailcode": "login"}},
		{"iframe-login.html", "{}", map[string]string{"login": "username", "pwd": "password"}, map[string]string{"framelogin": "login"}},
		{"cross-origin-iframe.html", "{}", map[string]string{}, map[string]string{}},
		{"search-decoy.html", "{}", map[string]string{"member": "username", "secret": "password"}, map[string]string{"memberlogin": "login"}},
		{"shadow.html", "{}", map[string]string{"suser": "username", "spass": "password"}, map[string]string{"shadowlogin": "login"}},
		{"react.html", "{}", map[string]string{"user": "email", "pass": "password"}, map[string]string{"react": "login"}},
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			out := runFixture(t, bin, c.fixture, c.plan)
			got := map[string]string{}
			for _, f := range out.Fields {
				got[f.Name] = f.Kind
			}
			if len(got) != len(c.fields) {
				t.Errorf("fields = %v, want %v", got, c.fields)
			}
			for n, k := range c.fields {
				if got[n] != k {
					t.Errorf("field %s = %q, want %q (all: %v)", n, got[n], k, got)
				}
			}
			for f, k := range c.forms {
				if out.Forms[f] != k {
					t.Errorf("form %s kind = %q, want %q (all: %v)", f, out.Forms[f], k, out.Forms)
				}
			}
		})
	}
}

func TestHeadlessFillSurvivesControlledInputs(t *testing.T) {
	bin := chromeBin(t)
	out := runFixture(t, bin, "react.html", `{"fills":{"#user":"shop.k7q2@alias.example","#pass":"Tr0ub4dor&3"},"mirrors":["#m-user","#m-pass"]}`)
	if out.Mirrors["#m-user"] != "shop.k7q2@alias.example" || out.Mirrors["#m-pass"] != "Tr0ub4dor&3" {
		t.Fatalf("component state after fill = %v", out.Mirrors)
	}
	if out.Values["#user"] != "shop.k7q2@alias.example" {
		t.Fatalf("input value after fill = %v", out.Values)
	}
	shadow := runFixture(t, bin, "shadow.html", `{"fills":{"#suser":"alice","#spass":"pw"}}`)
	if shadow.Values["#suser"] != "alice" || shadow.Values["#spass"] != "pw" {
		t.Fatalf("shadow fill values = %v", shadow.Values)
	}
}

// swHarnessJS runs sw.js against a mocked chrome API and a mocked server and
// exercises the trust rules of SPEC 9.2 and A5.
const swHarnessJS = `(async function () {
  const store = { local: { veil: { server: "https://veil.test", token: "veil_abcdefgh_SECRET", public_url: "https://veil.test" } }, session: {} };
  const area = a => ({
    get: async k => { const ks = Array.isArray(k) ? k : [k]; const o = {}; ks.forEach(x => { if (x in store[a]) o[x] = store[a][x]; }); return o; },
    set: async o => { Object.assign(store[a], o); },
    remove: async k => { (Array.isArray(k) ? k : [k]).forEach(x => delete store[a][x]); } });
  const L = {}, ev = n => ({ addListener: fn => { L[n] = fn; } });
  const sent = [];
  window.chrome = { runtime: { id: "extid", getURL: p => "chrome-extension://extid/" + p, onMessage: ev("message"), onInstalled: ev("installed") },
    storage: { local: area("local"), session: area("session") },
    tabs: { onRemoved: ev("removed"), sendMessage: async (tab, msg, opt) => { sent.push({ tab, type: msg.type, frame: opt && opt.frameId }); return { ok: true }; }, get: async () => ({ url: "" }), query: async () => [] },
    contextMenus: { removeAll: fn => fn && fn(), create: () => {}, onClicked: ev("menu") }, commands: { onCommand: ev("command") } };
  window.importScripts = () => {};
  const calls = [];
  const etld = h => h.split(".").slice(-2).join(".");
  const json = (status, body) => ({ ok: status < 400, status, headers: { get: () => null }, json: async () => body });
  window.fetch = async (url, opt) => {
    calls.push({ url, method: opt.method, auth: opt.headers.Authorization });
    const u = new URL(url), host = u.searchParams.get("host"), top = u.searchParams.get("top_host");
    if (u.pathname === "/v1/identities" && opt.method === "GET") {
      if (host === "locked.example") return json(423, { error: { code: "vault_locked", message: "locked" } });
      const allowed = etld(host) === etld(top);
      return json(200, { items: [{ id: "id1", label: "Shop", has_totp: true, username: "u", alias: { address: "a@x.test" }, match: { allowed, reason: allowed ? "" : "cross_origin_frame" } }] });
    }
    if (u.pathname === "/v1/identities/id1/fill") return json(200, { username: "u", email: "a@x.test", password: "p", totp: null });
    return json(404, { error: { code: "not_found", message: "" } });
  };
  await new Promise((res, rej) => { const s = document.createElement("script"); s.src = window.__swURL; s.onload = res; s.onerror = () => rej(new Error("sw.js failed to load")); document.head.appendChild(s); });
  const ask = (msg, sender) => new Promise(res => { const r = L.message(msg, sender, res); if (r !== true) res({ __noreply: true, ret: r }); });
  const top = { id: "extid", tab: { id: 7 }, frameId: 0, url: "https://shop.example/login" };
  const frame = { id: "extid", tab: { id: 7 }, frameId: 3, url: "https://evil.example/embed" };
  const sameFrame = { id: "extid", tab: { id: 7 }, frameId: 4, url: "https://login.shop.example/embed" };
  const popup = { id: "extid", url: "chrome-extension://extid/popup.html" };
  const foreign = { id: "otherext", tab: { id: 7 }, frameId: 0, url: "https://shop.example/login" };
  const out = {};
  out.hello = await ask({ type: "hello" }, top);
  out.ctxTop = await ask({ type: "ctx" }, top);
  out.ctxFrame = await ask({ type: "ctx", host: "shop.example", top_host: "shop.example" }, frame);
  out.ctxFrameURL = calls[calls.length - 1].url;
  out.ctxSameSite = await ask({ type: "ctx" }, sameFrame);
  out.fillFrame = await ask({ type: "fill", id: "id1", override: true }, frame);
  out.fillTop = await ask({ type: "fill", id: "id1" }, top);
  out.fillTopAuth = calls[calls.length - 1].auth;
  out.fillUnknown = await ask({ type: "fill", id: "zzz" }, top);
  out.foreign = await ask({ type: "ctx" }, foreign);
  await ask({ type: "focus" }, frame);
  out.popupFill = await ask({ type: "fill", tabId: 7, id: "id1" }, popup);
  out.popupSent = sent[sent.length - 1];
  out.locked = await ask({ type: "ctx" }, { id: "extid", tab: { id: 8 }, frameId: 0, url: "https://locked.example/" });
  out.pending = await ask({ type: "pending-save", username: "u2", password: "p2" }, top);
  out.helloAgain = await ask({ type: "hello" }, { id: "extid", tab: { id: 7 }, frameId: 0, url: "https://shop.example/home" });
  const pre = document.createElement("pre"); pre.id = "veil-test-result"; pre.textContent = JSON.stringify(out);
  document.body.appendChild(pre);
})().catch(e => { const pre = document.createElement("pre"); pre.id = "veil-test-result"; pre.textContent = JSON.stringify({ fatal: String(e && e.stack || e) }); document.body.appendChild(pre); });`

func TestHeadlessServiceWorkerTrust(t *testing.T) {
	bin := chromeBin(t)
	swURL := "file://" + absPath(t, "sw.js")
	page := fmt.Sprintf(`<!doctype html><html><head><meta charset="utf-8"></head><body><script>window.__swURL = %q;</script><script>%s</script></body></html>`, swURL, swHarnessJS)
	raw := dumpDOM(t, bin, page)
	var out map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("parse: %v\n%s", err, raw)
	}
	if f, ok := out["fatal"]; ok {
		t.Fatalf("harness failed: %s", f)
	}
	get := func(key string) map[string]any {
		var m map[string]any
		if err := json.Unmarshal(out[key], &m); err != nil {
			t.Fatalf("%s: %v (%s)", key, err, out[key])
		}
		return m
	}
	str := func(key string) string {
		var s string
		_ = json.Unmarshal(out[key], &s)
		return s
	}
	if get("hello")["enabled"] != true {
		t.Errorf("hello = %s", out["hello"])
	}
	if c := get("ctxTop"); c["allowed"] != true || c["enabled"] != true {
		t.Errorf("top ctx = %s", out["ctxTop"])
	}
	if c := get("ctxFrame"); c["allowed"] != false {
		t.Errorf("cross-origin frame ctx must not be allowed: %s", out["ctxFrame"])
	}
	if u := str("ctxFrameURL"); !strings.Contains(u, "host=evil.example") || !strings.Contains(u, "top_host=shop.example") {
		t.Errorf("payload host must be ignored; server asked with %s", u)
	}
	if c := get("ctxSameSite"); c["allowed"] != true {
		t.Errorf("same-site frame ctx should be allowed: %s", out["ctxSameSite"])
	}
	if e := get("fillFrame")["error"]; e != "cross_origin_frame" {
		t.Errorf("fill from cross-origin frame (with forged override) = %s", out["fillFrame"])
	}
	if f := get("fillTop"); f["password"] != "p" || f["label"] != "Shop" {
		t.Errorf("fill from top = %s", out["fillTop"])
	}
	if a := str("fillTopAuth"); a != "Bearer veil_abcdefgh_SECRET" {
		t.Errorf("Authorization header = %q", a)
	}
	if e := get("fillUnknown")["error"]; e != "not_matched" {
		t.Errorf("fill with an id the site does not match = %s", out["fillUnknown"])
	}
	if f := get("foreign"); f["__noreply"] != true {
		t.Errorf("message from another extension must be ignored, got %s", out["foreign"])
	}
	if p := get("popupFill"); p["ok"] != true {
		t.Errorf("popup fill with override = %s", out["popupFill"])
	}
	if s := get("popupSent"); s["type"] != "do-fill" || s["frame"] != float64(3) {
		t.Errorf("popup fill should reach the focused frame 3: %s", out["popupSent"])
	}
	if l := get("locked"); l["locked"] != true || l["allowed"] != false {
		t.Errorf("locked ctx = %s", out["locked"])
	}
	if p := get("pending"); p["pending"] == nil {
		t.Errorf("pending-save = %s", out["pending"])
	} else if pm := p["pending"].(map[string]any); pm["id"] != "id1" || pm["label"] != "Shop" {
		t.Errorf("pending should target the single match: %s", out["pending"])
	}
	if h := get("helloAgain"); h["pending"] == nil {
		t.Errorf("hello after navigation on the same site should carry the pending save: %s", out["helloAgain"])
	}
	// The token must never leave the service worker in any reply.
	for k, v := range out {
		if k != "fillTopAuth" && strings.Contains(string(v), "SECRET") {
			t.Errorf("reply %s leaks the token: %s", k, v)
		}
	}
}
