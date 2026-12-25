/* veil popup.js: trusted UI, talks only to sw.js; the token never reaches this page. */
(function () {
  "use strict";
  const $ = id => document.getElementById(id), main = $("main");
  let tabId = null, state = null;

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
  async function code(id) { const r = await send({ type: "totp", id }); return r && !r.error ? r.code : r; }

  function render() {
    const s = state;
    main.replaceChildren();
    $("site").textContent = (s && s.site) || "";
    if (!s || !s.paired || s.unpaired) {
      main.append(h("p", null, s && s.unpaired ? "This browser is no longer paired. " : "This browser is not paired with a veil server. "),
        h("button", { onclick: () => chrome.runtime.openOptionsPage() }, s && s.unpaired ? "Pair again" : "Open options"));
      return;
    }
    $("dash").hidden = false;
    $("dash").href = s.public_url || s.server;
    if (s.disabled_all) {
      main.append(h("p", null, "veil is turned off everywhere."), h("button", { onclick: async () => { await send({ type: "toggle-all", off: false }); load(); } }, "Turn on"));
      return;
    }
    if (!s.host) { main.append(h("p", { class: "muted" }, "No website in this tab.")); return; }
    if (!s.enabled) {
      main.append(h("p", null, "veil is turned off on " + s.site + "."), h("button", { onclick: async () => { await send({ type: "toggle-site", site: s.site, off: false }); load(); } }, "Turn on for this site"));
      return;
    }
    if (s.locked) return renderUnlock();
    if (s.error) { main.append(h("p", { class: "err" }, msgFor(s)), h("button", { class: "s", onclick: load }, "Retry")); return foot(); }
    const m = s.matches || [];
    if (!m.length) main.append(h("p", { class: "muted" }, "No identity for " + s.site + " yet."));
    m.forEach(x => main.append(card(x)));
    main.append(h("button", { onclick: async ev => {
      ev.target.disabled = true; ev.target.textContent = "Creating";
      const r = await send({ type: "new" });
      if (!r || r.error) { ev.target.textContent = msgFor(r); return; }
      load();
    } }, "New identity for " + s.site));
    foot();
    m.filter(x => x.inbox).slice(0, 3).forEach(x => inbox(x));
  }
  function card(x) {
    const c = h("div", { class: "card", "data-id": x.id }, h("h3", null, x.label || "identity"),
      h("div", { class: "sub muted" }, [x.username, x.email].filter(Boolean).join("  ") || "no username"));
    const row = h("div", { class: "row" });
    row.append(h("button", { onclick: async ev => { const r = await send({ type: "fill", id: x.id }); if (!r || r.error) flash(ev.target, msgFor(r)); else window.close(); } }, "Fill"));
    if (x.username) row.append(h("button", { class: "s", onclick: ev => copy(ev.target, () => x.username) }, "Copy username"));
    if (x.email) row.append(h("button", { class: "s", onclick: ev => copy(ev.target, () => x.email) }, "Copy email"));
    if (x.has_password) row.append(h("button", { class: "s", onclick: ev => copy(ev.target, () => secret(x.id, "password")) }, "Copy password"));
    if (x.has_totp) row.append(h("button", { class: "s", onclick: ev => copy(ev.target, () => code(x.id)) }, "Copy code"));
    c.append(row);
    return c;
  }
  async function inbox(x) {
    const r = await send({ type: "messages", id: x.id });
    const c = main.querySelector('[data-id="' + x.id + '"]');
    if (!c || !r || r.error || !r.items || !r.items.length) return;
    const box = h("div", { class: "msg" });
    r.items.forEach(m => {
      const from = m.contact && (m.contact.name || m.contact.address) || "unknown";
      const when = m.received_at ? new Date(m.received_at * 1000).toLocaleString() : "";
      box.append(h("div", { class: "sub", title: when }, (m.read ? "" : "* ") + (m.subject || "(no subject)") + "  " + from));
    });
    c.append(box);
  }
  function renderUnlock() {
    const pw = h("input", { type: "password", placeholder: "Master password", autocomplete: "current-password" });
    const err = h("p", { class: "err" }), btn = h("button", null, "Unlock");
    const form = h("form", null, h("p", null, "The vault is locked."), pw, btn, err);
    form.addEventListener("submit", async ev => {
      ev.preventDefault(); btn.disabled = true; err.textContent = "";
      const r = await send({ type: "unlock", password: pw.value });
      pw.value = "";
      if (!r || r.error) { btn.disabled = false; err.textContent = r && r.error === "unauthenticated" ? "Wrong password" : msgFor(r); return; }
      load();
    });
    main.append(form);
    setTimeout(() => pw.focus(), 50);
    foot();
  }
  function foot() {
    const s = state;
    main.append(h("div", { class: "foot" },
      h("button", { class: "link", onclick: async () => { await send({ type: "toggle-site", site: s.site, off: true }); load(); } }, "Turn off on this site"),
      s.locked ? null : h("button", { class: "link", onclick: async () => { await send({ type: "lock" }); load(); } }, "Lock vault")));
  }
  async function load() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    tabId = tabs[0] ? tabs[0].id : null;
    state = tabId === null ? { paired: true, host: "" } : await send({ type: "state" });
    render();
  }
  load();
})();
