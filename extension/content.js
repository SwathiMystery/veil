/* veil content.js: inline button, fill and autosave bar (SPEC 9.4). Holds no token and
   never talks to the network; sw.js derives this frame's host from sender.url. */
(function () {
  "use strict";
  if (window.__veil) return;
  window.__veil = 1;
  const D = window.VeilDetect, F = window.VeilFill;
  if (!D || !F || typeof chrome === "undefined" || !chrome.runtime || !chrome.runtime.sendMessage) return;

  const TAG = "v-" + rand(8);
  let enabled = false, fields = [], ui = null, bar = null, lastFill = null, lastField = null;

  const CSS = ":host{all:initial;position:fixed;z-index:2147483647;font:13px/1.3 Inter,system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;color:#f2f4fb;-webkit-font-smoothing:antialiased}" +
    "button{all:unset;cursor:pointer;box-sizing:border-box}" +
    ".b{height:22px;padding:0 8px 0 5px;border-radius:999px;background:#0f131d;border:1px solid rgba(255,255,255,.16);color:#f2f4fb;display:flex;align-items:center;gap:5px;font-size:11px;font-weight:600;letter-spacing:-.2px;box-shadow:0 1px 3px rgba(0,0,0,.35);white-space:nowrap}" +
    ".b svg{width:13px;height:13px;flex:none;display:block}" +
    ".b .r{stroke:#f2f4fb}.b .v{fill:url(#vg)}" +
    ".b:hover,.b:focus-visible{background:linear-gradient(135deg,#7c8cff,#5ee7df);color:#07090f;border-color:transparent;box-shadow:0 2px 8px rgba(124,140,255,.35)}" +
    ".b:hover .r,.b:focus-visible .r{stroke:#07090f}.b:hover .v,.b:focus-visible .v{fill:#07090f;opacity:.85}" +
    ".m{position:absolute;top:27px;right:0;min-width:220px;max-width:340px;background:#0f131d;color:#f2f4fb;border:1px solid rgba(255,255,255,.14);border-radius:12px;box-shadow:0 12px 32px rgba(0,0,0,.45);padding:4px;display:none}" +
    ".m.open{display:block}" +
    ".i{display:block;width:100%;padding:8px 10px;border-radius:8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:13px}" +
    ".i:hover{background:#151b28}.i.s{color:#7b84a3;cursor:default}.i.s:hover{background:none}" +
    ".bar{background:#0f131d;color:#f2f4fb;border:1px solid rgba(255,255,255,.14);border-radius:14px;padding:10px 12px;display:flex;gap:8px;align-items:center;box-shadow:0 12px 32px rgba(0,0,0,.45);max-width:380px}" +
    ".bar button{padding:6px 10px;border-radius:8px;background:#151b28;border:1px solid rgba(255,255,255,.14);font-size:12px;font-weight:600}" +
    ".bar button.p{background:linear-gradient(135deg,#7c8cff,#5ee7df);color:#07090f;border-color:transparent}.bar button:hover{filter:brightness(1.08)}";

  function rand(n) {
    const a = "abcdefghijklmnopqrstuvwxyz", r = new Uint8Array(n);
    crypto.getRandomValues(r);
    let s = "";
    for (let i = 0; i < n; i++) s += a[r[i] % 26];
    return s;
  }
  function send(msg) {
    return new Promise(res => {
      try { chrome.runtime.sendMessage(msg, r => { void chrome.runtime.lastError; res(r || null); }); } catch (e) { res(null); }
    });
  }
  function el(tag, cls, txt) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (txt != null) e.textContent = txt;
    return e;
  }
  // The brand mark (docs/DESIGN.md), solid variant: built with createElementNS, no markup strings.
  function mark() {
    const NS = "http://www.w3.org/2000/svg";
    const n = (tag, attrs) => { const e = document.createElementNS(NS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; };
    const svg = n("svg", { viewBox: "0 0 120 120", "aria-hidden": "true" }), defs = n("defs", {});
    const g = n("linearGradient", { id: "vg", x1: "0", y1: "0", x2: "1", y2: "1" });
    g.append(n("stop", { offset: "0", "stop-color": "#7c8cff" }), n("stop", { offset: "1", "stop-color": "#5ee7df" }));
    defs.append(g);
    svg.append(defs, n("circle", { class: "r", cx: "46", cy: "60", r: "33", fill: "none", "stroke-width": "13" }),
      n("rect", { class: "v", x: "56", y: "12", width: "52", height: "96", rx: "24", transform: "rotate(-12 82 60)" }));
    return svg;
  }
  function item(label, cls) { return el("button", "i" + (cls ? " " + cls : ""), label); }
  function deepActive() {
    let a = document.activeElement;
    while (a && a.shadowRoot && a.shadowRoot.activeElement) a = a.shadowRoot.activeElement;
    return a;
  }
  function isField(n) { return !!n && n.nodeType === 1 && (n.tagName === "INPUT" || n.tagName === "TEXTAREA" || n.tagName === "SELECT"); }
  function target(e) { return e.composedPath ? e.composedPath()[0] : e.target; }
  function kindOf(e) { for (const f of fields) if (f.el === e) return f.kind; return D.classify(e); }
  function rescan() { try { fields = D.scan(document); } catch (e) { fields = []; } }
  function debounce(fn, ms) { let t; return () => { clearTimeout(t); t = setTimeout(fn, ms); }; }

  // Closed shadow root; constructed stylesheet and createElement only, so strict CSP
  // and Trusted Types pages still work.
  function shadow(host) {
    const root = host.attachShadow({ mode: "closed" });
    try { const s = new CSSStyleSheet(); s.replaceSync(CSS); root.adoptedStyleSheets = [s]; }
    catch (e) { const st = document.createElement("style"); st.textContent = CSS; root.appendChild(st); }
    root.addEventListener("mousedown", ev => ev.preventDefault());
    return root;
  }

  function place() {
    if (!ui) return;
    if (!ui.field.isConnected) return hide();
    const r = ui.field.getBoundingClientRect();
    if (!r.width || !r.height) return hide();
    const w = ui.btn.offsetWidth || 58;
    ui.host.style.left = (r.right - w - 4) + "px";
    ui.host.style.top = (r.top + (r.height - 22) / 2) + "px";
  }
  function show(field, kind) {
    if (ui && ui.field === field) { ui.kind = kind; place(); return; }
    hide();
    const host = document.createElement(TAG), root = shadow(host);
    const btn = el("button", "b"), menu = el("div", "m");
    btn.append(mark(), el("span", null, "veil"));
    btn.title = "veil";
    root.append(btn, menu);
    ui = { host, btn, menu, field, kind, hover: false, open: false };
    host.addEventListener("mouseenter", () => { if (ui) ui.hover = true; });
    host.addEventListener("mouseleave", () => { if (ui) ui.hover = false; });
    btn.addEventListener("click", ev => { ev.stopPropagation(); if (ui.open) closeMenu(); else openMenu(); });
    document.documentElement.appendChild(host);
    place();
  }
  function hide() { if (ui) { ui.host.remove(); ui = null; } }
  function closeMenu() { if (ui) { ui.menu.classList.remove("open"); ui.open = false; } }
  function setMenu(children) {
    if (!ui) return;
    ui.menu.replaceChildren(...children);
    ui.menu.classList.add("open");
    ui.open = true;
  }
  function msgFor(r) {
    if (!r) return "veil is not reachable";
    const e = r.error;
    if (e === "vault_locked") return "Vault is locked. Unlock from the veil popup.";
    if (e === "cross_origin_frame") return "Blocked: this frame belongs to another site.";
    if (e === "unpaired" || e === "unauthenticated") return "Not paired. Open the veil options page.";
    if (e === "not_matched") return "That identity does not belong to this site.";
    return "veil: " + (r.message || e || "error");
  }
  function notice(r) { setMenu([item(msgFor(r), "s")]); setTimeout(closeMenu, 2500); }

  async function openMenu() {
    if (!ui) return;
    setMenu([item("Loading", "s")]);
    const c = await send({ type: "ctx" });
    if (!ui) return;
    const out = [];
    const add = (label, fn, cls) => {
      const b = item(label, cls);
      if (fn) b.addEventListener("click", ev => { ev.stopPropagation(); fn(); });
      out.push(b);
    };
    if (c) enabled = c.enabled !== false;
    if (!enabled) return hide();
    if (!c || c.unpaired || c.locked || c.error || !c.allowed) {
      add(msgFor(!c ? null : c.unpaired ? { error: "unpaired" } : c.locked ? { error: "vault_locked" } :
        c.error ? c : { error: "cross_origin_frame" }), null, "s");
      return setMenu(out);
    }
    const cont = D.container(ui.field);
    const kind = D.formKind(D.fieldsOf(cont), ui.kind, cont);
    const site = c.site || location.hostname, m = c.matches || [];
    const fresh = () => add("New identity for " + site, doNew);
    const fills = () => { for (const x of m) add("Fill " + (x.label || "identity"), () => doFill(x.id)); };
    const codes = () => {
      const t = m.filter(x => x.has_totp);
      for (const x of t) add("Fill code" + (t.length > 1 ? " for " + x.label : ""), () => doTotp(x.id));
    };
    if (kind === "otp") {
      codes();
      if (m.length) add("Code from inbox", () => doInbox(m)); else add("No identity for " + site, null, "s");
    } else if (kind === "signup") {
      fresh(); fills();
    } else {
      fills();
      if (!m.length) add("No saved identity for " + site, null, "s");
      codes(); fresh();
    }
    setMenu(out);
  }

  function remember(r) { lastFill = { id: r.id, label: r.label, user: r.username || r.email || "", password: r.password || "" }; }
  function fillInto(tgt, data) {
    const c = tgt ? D.container(tgt) : document, fs = D.fieldsOf(c), pairs = [];
    const user = data.username || data.email, email = data.email || data.username;
    const code = data.totp && data.totp.code;
    for (const f of fs) {
      if (f.kind === "email" && email) pairs.push({ el: f.el, value: email });
      else if (f.kind === "username" && user) pairs.push({ el: f.el, value: user });
      else if ((f.kind === "password" || f.kind === "new-password") && data.password) pairs.push({ el: f.el, value: data.password });
      else if (f.kind === "totp" && code) pairs.push({ el: f.el, value: code });
    }
    if (!pairs.length && tgt) {
      const k = kindOf(tgt);
      const v = k === "password" || k === "new-password" ? data.password : k === "totp" ? code : k === "email" ? email : user;
      if (v) pairs.push({ el: tgt, value: v });
    }
    return F.fillAll(pairs);
  }
  function fillCode(tgt, code) {
    let f = tgt && kindOf(tgt) === "totp" ? tgt : null;
    if (!f) { const t = D.fieldsOf(tgt ? D.container(tgt) : document).find(x => x.kind === "totp"); f = t ? t.el : tgt; }
    if (f && code) F.fill(f, code);
  }
  async function doFill(id) {
    const tgt = ui ? ui.field : lastField;
    closeMenu();
    const r = await send({ type: "fill", id });
    if (!r || r.error) return notice(r);
    remember(r);
    await fillInto(tgt, r);
  }
  async function doNew() {
    const tgt = ui ? ui.field : lastField;
    closeMenu();
    const fs = D.fieldsOf(tgt ? D.container(tgt) : document), want = [];
    const has = k => fs.some(f => f.kind === k);
    if (has("email")) want.push("email");
    if (has("username")) want.push("username");
    if (has("password") || has("new-password")) want.push("password");
    if (!want.length) want.push("email", "password");
    const r = await send({ type: "new", want });
    if (!r || r.error) return notice(r);
    remember(r);
    await fillInto(tgt, r);
  }
  async function doTotp(id) {
    const tgt = ui ? ui.field : lastField;
    closeMenu();
    const r = await send({ type: "totp", id });
    if (!r || r.error) return notice(r);
    fillCode(tgt, r.code);
  }
  async function doInbox(matches) {
    if (!ui) return;
    setMenu([item("Checking inbox", "s")]);
    const lists = await Promise.all(matches.map(x => send({ type: "otp-codes", id: x.id })));
    if (!ui) return;
    const tgt = ui.field, out = [];
    for (const l of lists) {
      if (!l || l.error || !Array.isArray(l.codes)) continue;
      for (const c of l.codes) {
        const b = item(c.code + "  from " + (c.from || "unknown sender"));
        b.addEventListener("click", () => { closeMenu(); fillCode(tgt, c.code); });
        out.push(b);
      }
    }
    if (!out.length) out.push(item("No code received in the last 15 minutes", "s"));
    setMenu(out);
  }

  function creds(c) {
    let u = "", p = "";
    for (const f of D.fieldsOf(c)) {
      if ((f.kind === "password" || f.kind === "new-password") && !p) p = f.el.value;
      else if ((f.kind === "username" || f.kind === "email") && !u) u = f.el.value;
    }
    return { u, p };
  }
  function maybeSave(c) {
    if (!enabled || !c) return;
    const { u, p } = creds(c);
    if (!p) return;
    if (lastFill && lastFill.password === p && (!u || lastFill.user === u)) return;
    const id = lastFill ? lastFill.id : undefined;
    send({ type: "pending-save", id, username: u, password: p }).then(r => { if (r && !r.error && r.pending) showBar(r.pending); });
  }
  function showBar(p) {
    hideBar();
    const host = document.createElement(TAG), root = shadow(host);
    host.style.top = "12px";
    host.style.right = "12px";
    const box = el("div", "bar");
    const txt = el("span", null, p.id ? "Save to " + (p.label || "identity") + "?" : "Save as new identity for " + (p.site || location.hostname) + "?");
    const save = el("button", "p", "Save"), no = el("button", null, "Not now");
    box.append(txt, save, no);
    root.appendChild(box);
    document.documentElement.appendChild(host);
    bar = host;
    no.addEventListener("click", () => { send({ type: "dismiss-save" }); hideBar(); });
    save.addEventListener("click", async () => {
      txt.textContent = "Saving";
      save.remove();
      const r = await send({ type: "save", id: p.id, username: p.username, password: p.password });
      txt.textContent = r && !r.error ? "Saved to " + (r.label || "veil") : msgFor(r);
      no.textContent = "Close";
      if (r && !r.error) { remember({ id: r.id, label: r.label, username: p.username, password: p.password }); setTimeout(hideBar, 2500); }
    });
  }
  function hideBar() { if (bar) { bar.remove(); bar = null; } }

  async function cmdFill() {
    const a = deepActive();
    if (isField(a)) lastField = a;
    if (!lastField) {
      rescan();
      const f = fields.find(x => x.kind === "username" || x.kind === "email" || x.kind === "password");
      if (f) lastField = f.el;
    }
    if (!lastField) return;
    const c = await send({ type: "ctx" });
    if (c && c.enabled && c.allowed && !c.locked && c.matches && c.matches.length === 1) return doFill(c.matches[0].id);
    const k = kindOf(lastField);
    if (k) { show(lastField, k); openMenu(); }
  }

  document.addEventListener("focusin", e => {
    const t = target(e);
    if (!enabled || !isField(t)) return;
    const kind = kindOf(t);
    if (!kind || !D.visible(t)) { if (!(ui && ui.hover)) hide(); return; }
    lastField = t;
    send({ type: "focus" });
    show(t, kind);
  }, true);
  document.addEventListener("focusout", () => {
    setTimeout(() => { if (ui && !ui.hover && !ui.open && deepActive() !== ui.field) hide(); }, 150);
  }, true);
  document.addEventListener("click", e => {
    const path = e.composedPath ? e.composedPath() : [e.target];
    if (ui && path.includes(ui.host)) return;
    if (ui && ui.open) { closeMenu(); if (deepActive() !== ui.field) hide(); }
    const t = path[0];
    const b = t && t.closest ? t.closest("button,input[type=submit]") : null;
    if (b && (b.type === "submit" || (b.tagName === "BUTTON" && !b.getAttribute("type")))) {
      const f = b.form || b.closest("form");
      if (f) maybeSave(f);
    }
  }, true);
  document.addEventListener("submit", e => { if (e.target && e.target.tagName === "FORM") maybeSave(e.target); }, true);
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") closeMenu();
    if (e.key === "Enter") { const t = target(e); if (isField(t) && t.type === "password") maybeSave(D.container(t)); }
  }, true);
  addEventListener("scroll", place, { passive: true, capture: true });
  addEventListener("resize", place, { passive: true });

  // Only sw.js (no sender.tab) may drive this frame.
  chrome.runtime.onMessage.addListener((msg, sender, reply) => {
    if (!msg || sender.id !== chrome.runtime.id || sender.tab) return false;
    if (msg.type === "set-enabled") {
      enabled = !!msg.enabled;
      if (!enabled) { hide(); hideBar(); }
    } else if (msg.type === "do-fill" && msg.data) {
      const a = deepActive(), t = isField(a) ? a : lastField;
      remember(msg.data);
      fillInto(t, msg.data).then(n => reply({ ok: true, filled: n }));
      return true;
    } else if (msg.type === "cmd-fill") {
      cmdFill();
    } else if (msg.type === "cmd-new") {
      const a = deepActive();
      if (isField(a)) lastField = a;
      doNew();
    }
    reply({ ok: true });
    return false;
  });

  function init() {
    rescan();
    new MutationObserver(debounce(() => {
      rescan();
      if (ui && (!ui.field.isConnected || !D.visible(ui.field))) hide(); else place();
    }, 250)).observe(document.documentElement, { childList: true, subtree: true });
    send({ type: "hello" }).then(r => {
      if (!r) return;
      enabled = !!r.enabled;
      if (r.pending) showBar(r.pending);
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
