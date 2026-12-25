/* veil popup.js: trusted UI, talks only to sw.js; the token never reaches this page. */
(function () {
  "use strict";
  const $ = id => document.getElementById(id), main = $("main"), footEl = $("foot");
  const SVG = "http://www.w3.org/2000/svg", RING = 47.12;
  let tabId = null, state = null, timers = [], gen = 0;

  function send(msg) {
    return new Promise(res => chrome.runtime.sendMessage(Object.assign({ tabId }, msg), r => { void chrome.runtime.lastError; res(r || null); }));
  }
  function h(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    for (const k in attrs || {}) {
      if (k === "class") e.className = attrs[k]; else if (k === "onclick") e.addEventListener("click", attrs[k]); else e.setAttribute(k, attrs[k]);
    }
    for (const k of kids) if (k != null) e.append(k);
    return e;
  }
  function svg(tag, attrs, ...kids) {
    const e = document.createElementNS(SVG, tag);
    for (const k in attrs || {}) e.setAttribute(k, attrs[k]);
    for (const k of kids) e.append(k);
    return e;
  }
  function plus() { return svg("svg", { viewBox: "0 0 16 16", "aria-hidden": "true" }, svg("path", { d: "M8 2v12M2 8h12", stroke: "currentColor", "stroke-width": "2.2", "stroke-linecap": "round" })); }
  function ring() {
    const arc = svg("circle", { class: "arc", cx: 10, cy: 10, r: 7.5, fill: "none", "stroke-width": 3, "stroke-linecap": "round", "stroke-dasharray": "0 " + RING, transform: "rotate(-90 10 10)" });
    const el = svg("svg", { class: "ring", viewBox: "0 0 20 20", "aria-hidden": "true" }, svg("circle", { class: "trk", cx: 10, cy: 10, r: 7.5, fill: "none", "stroke-width": 3 }), arc);
    return { el, arc };
  }
  function msgFor(r) {
    if (!r) return "veil is not reachable";
    if (r.error === "unreachable") return "veil server is not reachable";
    if (r.error === "rate_limited") return "Too many attempts. Try again in " + (r.retry || 60) + " seconds.";
    if (r.error === "vault_locked") return "Vault is locked";
    return r.message || r.error || "error";
  }
  function flash(btn, text) { const t = btn.textContent; btn.textContent = text; btn.disabled = true; setTimeout(() => { btn.textContent = t; btn.disabled = false; }, 1200); }
  async function copy(btn, getter) {
    const v = await getter();
    if (v == null || v.error) return flash(btn, msgFor(v));
    try { await navigator.clipboard.writeText(String(v)); flash(btn, "Copied"); } catch (e) { flash(btn, "Copy failed"); }
  }
  async function secret(id, field) { const r = await send({ type: "secret", id }); return r && !r.error ? r[field] || "" : r; }
  async function totp(id) { return send({ type: "totp", id }); }
  async function code(id) { const r = await totp(id); return r && !r.error ? r.code : r; }
  function hostOf(u) { try { return new URL(u).host; } catch (e) { return String(u || ""); } }
  function ago(ts) {
    const m = Math.max(0, Math.round((Date.now() / 1000 - ts) / 60));
    if (m < 1) return "just now";
    if (m < 60) return m + " min ago";
    const hr = Math.round(m / 60);
    if (hr < 24) return hr + " h ago";
    return Math.round(hr / 24) + " d ago";
  }
  function group(c) { return c.length === 6 || c.length === 8 ? c.slice(0, c.length / 2) + " " + c.slice(c.length / 2) : c; }
  function setState(text, cls) {
    const s = $("state");
    if (!text) { s.hidden = true; return; }
    s.hidden = false; s.className = "state" + (cls ? " " + cls : ""); $("stateText").textContent = text;
  }
  function cpBtn(getter) { return h("button", { class: "cp", type: "button", onclick: ev => copy(ev.target, getter) }, "Copy"); }

  function render() {
    const s = state;
    timers.forEach(clearInterval); timers = []; gen += 1;
    main.replaceChildren(); footEl.replaceChildren();
    if (!s || !s.paired || s.unpaired) {
      setState(s && s.unpaired ? "unpaired" : "", "warn");
      main.append(h("div", { class: "note" }, h("p", null, s && s.unpaired ? "This browser is no longer paired. " : "This browser is not paired with a veil server. "),
        h("button", { class: "btn p", type: "button", onclick: () => chrome.runtime.openOptionsPage() }, s && s.unpaired ? "Pair again" : "Open options")));
      return;
    }
    setState(s.locked ? "locked" : s.error === "unreachable" ? "offline" : s.error ? "error" : "unlocked", s.locked ? "warn" : s.error ? "danger" : "");
    footEl.append(h("span", null, "Paired with " + (hostOf(s.server) || s.server_name || "veil")),
      h("a", { id: "dash", href: s.public_url || s.server, target: "_blank", rel: "noopener" }, "Open veil"));
    if (s.disabled_all) {
      main.append(h("div", { class: "note" }, h("p", null, "veil is turned off everywhere."), h("button", { class: "btn", type: "button", onclick: async () => { await send({ type: "toggle-all", off: false }); load(); } }, "Turn on")));
      return;
    }
    if (!s.host) { main.append(h("div", { class: "note" }, h("p", { class: "muted" }, "No website in this tab."))); return; }
    if (!s.enabled) {
      main.append(h("div", { class: "note" }, h("p", null, "veil is turned off on " + s.site + "."), h("button", { class: "btn", type: "button", onclick: async () => { await send({ type: "toggle-site", site: s.site, off: false }); load(); } }, "Turn on for this site")));
      return;
    }
    const m = s.matches || [];
    main.append(h("div", { class: "site" }, h("div", { class: "lbl" }, "This site"),
      h("div", { class: "host" }, h("b", { title: s.site }, s.site), s.locked || s.error ? null : h("span", { class: "pill acc" }, m.length + (m.length === 1 ? " match" : " matches")))));
    if (s.locked) return renderUnlock();
    const stack = h("div", { class: "stack" });
    main.append(stack);
    if (s.error) { stack.append(h("p", { class: "err" }, msgFor(s)), h("button", { class: "btn", type: "button", onclick: load }, "Retry")); return foot(); }
    if (!m.length) stack.append(h("div", { class: "empty" }, "No identity for " + s.site + " yet."));
    m.forEach((x, i) => stack.append(card(x, i === 0)));
    stack.append(h("button", { class: "btn", type: "button", onclick: async ev => {
      const b = ev.currentTarget; b.disabled = true; b.replaceChildren("Creating");
      const r = await send({ type: "new" });
      if (!r || r.error) { b.replaceChildren(msgFor(r)); return; }
      load();
    } }, plus(), "New identity for " + s.site));
    foot();
    arrivals(m.filter(x => x.inbox).slice(0, 3), gen);
  }
  function card(x, first) {
    const c = h("div", { class: "card" + (first ? " hit" : ""), "data-id": x.id },
      h("div", { class: "ttl" }, h("b", null, x.label || "identity"), x.is_default ? h("span", { class: "pill tag" }, "default") : null));
    const kv = h("div", { class: "kv" });
    const row = (k, v, btn) => kv.append(h("span", { class: "k" }, k), v, btn || h("span"));
    if (x.email) row("email", h("span", { class: "v", title: x.email }, x.email), cpBtn(() => x.email));
    if (x.username) row("user", h("span", { class: "v", title: x.username }, x.username), cpBtn(() => x.username));
    if (!x.email && !x.username) row("user", h("span", { class: "v muted" }, "no username"));
    if (x.has_password) row("pass", h("span", { class: "v pw" }, "************"), cpBtn(() => secret(x.id, "password")));
    if (x.has_totp) {
      const r = ring(), num = h("span", null, "------");
      row("code", h("span", { class: "v code" }, r.el, num), cpBtn(() => code(x.id)));
      liveCode(x.id, num, r.arc);
    }
    c.append(kv, h("button", { class: "btn p", type: "button", onclick: async ev => {
      const r = await send({ type: "fill", id: x.id });
      if (!r || r.error) flash(ev.currentTarget, msgFor(r)); else window.close();
    } }, "Fill login"));
    return c;
  }
  // Shows the current TOTP code with its countdown; refetches when the period ends.
  async function liveCode(id, num, arc) {
    const r = await totp(id);
    if (!num.isConnected) return;
    if (!r || r.error || !r.code) { num.textContent = "------"; num.title = msgFor(r); return; }
    const period = r.period || 30;
    let left = typeof r.seconds_left === "number" ? r.seconds_left : period;
    num.textContent = group(String(r.code));
    const draw = () => arc.setAttribute("stroke-dasharray", (RING * Math.max(0, left) / period).toFixed(2) + " " + RING);
    draw();
    const t = setInterval(() => {
      left -= 1;
      if (left <= 0) { clearInterval(t); timers = timers.filter(x => x !== t); if (num.isConnected) liveCode(id, num, arc); return; }
      draw();
    }, 1000);
    timers.push(t);
  }
  // Latest inbox messages for aliases on a backend with an inbox; a 4 to 8 digit
  // code in the subject is shown as a code with a Copy button.
  async function arrivals(xs, g) {
    if (!xs.length) return;
    const lists = await Promise.all(xs.map(x => send({ type: "messages", id: x.id })));
    if (g !== gen) return;
    const items = [];
    lists.forEach(r => { if (r && !r.error && Array.isArray(r.items)) items.push(...r.items); });
    if (!items.length) return;
    const rows = items.map(m => {
      const from = m.contact && (m.contact.name || m.contact.address) || "unknown";
      const when = m.received_at ? new Date(m.received_at * 1000).toLocaleString() : "";
      const subject = m.subject || "(no subject)";
      // 4 to 8 digits, also when written as two groups ("731 904", "731-904").
      const code = ((/(?:^|[^\d-])(\d{3,4}[ -]\d{3,4}|\d{4,8})(?![\d-])/.exec(subject) || [])[1] || "").replace(/[ -]/, "");
      const row = h("div", { class: "msg", title: when });
      if (code) row.append(h("span", { class: "big" }, code), h("span", { class: "sub" }, "from " + from + (m.received_at ? ", " + ago(m.received_at) : "")), cpBtn(() => code));
      else {
        if (!m.read) row.append(h("span", { class: "new", title: "unread" }));
        row.append(h("span", { class: "subj" }, subject, h("small", null, "from " + from + (m.received_at ? ", " + ago(m.received_at) : ""))));
      }
      return { row, code: !!code };
    });
    const sec = h("div", { class: "arr" }, h("div", { class: "lbl" }, rows.some(r => r.code) ? "Codes that just arrived" : "Just arrived"));
    rows.forEach(r => sec.append(r.row));
    main.append(sec);
  }
  function renderUnlock() {
    const pw = h("input", { type: "password", placeholder: "Master password", autocomplete: "current-password", "aria-label": "Master password" });
    const err = h("p", { class: "err" }), btn = h("button", { class: "btn p", type: "submit" }, "Unlock");
    const form = h("form", null, h("p", { class: "muted" }, "The vault is locked."), pw, btn, err);
    form.addEventListener("submit", async ev => {
      ev.preventDefault(); btn.disabled = true; err.textContent = "";
      const r = await send({ type: "unlock", password: pw.value });
      pw.value = "";
      if (!r || r.error) { btn.disabled = false; err.textContent = r && r.error === "unauthenticated" ? "Wrong password" : msgFor(r); return; }
      load();
    });
    main.append(h("div", { class: "stack" }, h("div", { class: "card" }, form)));
    setTimeout(() => pw.focus(), 50);
    foot();
  }
  function foot() {
    const s = state;
    main.append(h("div", { class: "links" },
      h("button", { class: "lnk", type: "button", onclick: async () => { await send({ type: "toggle-site", site: s.site, off: true }); load(); } }, "Turn off on this site"),
      s.locked ? null : h("button", { class: "lnk", type: "button", onclick: async () => { await send({ type: "lock" }); load(); } }, "Lock vault")));
  }
  async function load() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    tabId = tabs[0] ? tabs[0].id : null;
    state = tabId === null ? { paired: true, host: "" } : await send({ type: "state" });
    render();
  }
  $("settings").addEventListener("click", () => chrome.runtime.openOptionsPage());
  load();
})();
