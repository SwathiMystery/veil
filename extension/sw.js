/* veil sw.js: owns the token and makes every network call (SPEC 9.1, 9.2). Frame host
   comes from sender.url, top host from the frameId 0 registry, never from a payload.
   Only popup handlers may set override. */
"use strict";
importScripts("shim.js");

const frames = new Map();   // "tab:frame" -> context (see context())
const CTX_TTL = 60000, PENDING_TTL = 120000;

// Registrable-domain guess for the disabled-site list and the pending-save check; the
// server's publicsuffix answer (match.allowed) decides fills.
function etld1(h) {
  h = (h || "").toLowerCase().replace(/\.$/, "");
  if (!h || /^[\d.]+$/.test(h) || h.indexOf(":") >= 0) return h;
  const p = h.split(".");
  if (p.length <= 2) return h;
  const n = p[p.length - 1].length === 2 && /^(co|com|org|net|gov|edu|ac|ne|or|go)$/.test(p[p.length - 2]) ? 3 : 2;
  return p.slice(-n).join(".");
}
function hostOf(u) { try { return new URL(u).hostname.toLowerCase(); } catch (e) { return ""; } }
async function cfg() { return (await chrome.storage.local.get("veil")).veil || null; }
async function disabled() { return (await chrome.storage.local.get("veil.disabled"))["veil.disabled"] || { all: false, sites: [] }; }
async function sget(k) { return (await chrome.storage.session.get(k))[k]; }
function sset(k, v) { return chrome.storage.session.set({ [k]: v }); }
function trusted(s) { return !!s && s.id === chrome.runtime.id; }
function fromUI(s) { return trusted(s) && !s.tab && typeof s.url === "string" && s.url.indexOf(chrome.runtime.getURL("")) === 0; }

async function api(method, path, body) {
  const c = await cfg();
  if (!c || !c.token) return { status: 0, error: "unpaired" };
  const opt = { method, headers: { Authorization: "Bearer " + c.token, Accept: "application/json" }, credentials: "omit", cache: "no-store" };
  if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  let res;
  try { res = await fetch(c.server + path, opt); } catch (e) { return { status: 0, error: "unreachable" }; }
  let data = null;
  try { data = res.status === 204 ? null : await res.json(); } catch (e) { data = null; }
  if (res.ok) return { status: res.status, data };
  let code = data && data.error && data.error.code;
  if (res.status === 423) code = "vault_locked";
  if (res.status === 401) code = "unauthenticated";
  return { status: res.status, error: code || "http_" + res.status, message: (data && data.error && data.error.message) || "",
    retry: parseInt(res.headers.get("Retry-After"), 10) || 0 };
}

function sendTab(tabId, msg, frameId) {
  const p = frameId === undefined ? chrome.tabs.sendMessage(tabId, msg) : chrome.tabs.sendMessage(tabId, msg, { frameId });
  return Promise.resolve(p).catch(() => null);
}
function pub(f) {
  return { enabled: f.enabled, allowed: f.allowed, locked: !!f.locked, unpaired: !!f.unpaired, error: f.error, message: f.message,
    site: f.site, matches: f.items.map(i => ({ id: i.id, label: i.label, has_totp: !!i.has_totp })) };
}

async function context(tabId, frameId, host) {
  const key = tabId + ":" + frameId, dis = await disabled();
  const top = frameId === 0 ? host : (await sget("top:" + tabId)) || "";
  const f = { ts: Date.now(), host, top, site: etld1(host), enabled: true, allowed: false, items: [], ids: new Set() };
  const off = !host || dis.all || dis.sites.indexOf(f.site) >= 0 || (top && dis.sites.indexOf(etld1(top)) >= 0);
  if (off) { f.enabled = false; frames.set(key, f); return f; }
  const r = await api("GET", "/v1/identities?host=" + encodeURIComponent(host) + "&top_host=" + encodeURIComponent(top || host) + "&limit=50");
  if (r.error) {
    f.error = r.error; f.message = r.message; f.retry = r.retry;
    f.locked = r.error === "vault_locked";
    f.unpaired = r.error === "unpaired" || r.error === "unauthenticated";
    frames.set(key, f);
    return f;
  }
  f.items = (r.data && r.data.items) || [];
  if (r.data && typeof r.data.site === "string" && r.data.site) f.site = r.data.site;
  for (const i of f.items) f.ids.add(i.id);
  if (frameId !== 0 && !top) f.allowed = false;
  else if (f.items.length) f.allowed = f.items.every(i => !i.match || i.match.allowed !== false);
  else f.allowed = !top || etld1(top) === f.site;
  frames.set(key, f);
  return f;
}
async function fresh(tabId, frameId, host) {
  const f = frames.get(tabId + ":" + frameId);
  return f && f.host === host && Date.now() - f.ts < CTX_TTL ? f : context(tabId, frameId, host);
}
// Gate for fill, totp, otp-codes, new and save.
async function guard(tabId, frameId, host, id, override) {
  const f = await fresh(tabId, frameId, host);
  if (!f.enabled) return { error: "disabled", message: "veil is turned off on this site" };
  if (f.error) return { error: f.error, message: f.message, retry: f.retry };
  if (id !== undefined) {
    let ok = f.ids.has(id);
    if (!ok && override && frameId !== 0) { const t = frames.get(tabId + ":0"); ok = !!(t && t.ids.has(id)); }
    if (!ok) return { error: "not_matched", message: "identity does not match this site" };
  }
  if (!f.allowed && !override) return { error: "cross_origin_frame", message: "frame belongs to another site" };
  return { ok: true, f };
}
function shape(id) {
  return { id: id.id, label: id.label, username: id.username || "", password: id.password || "", email: id.alias ? id.alias.address : "" };
}
async function fillData(tabId, frameId, host, id, override) {
  const g = await guard(tabId, frameId, host, id, override);
  if (!g.ok) return g;
  const r = await api("GET", "/v1/identities/" + encodeURIComponent(id) + "/fill");
  if (r.error) return r;
  const it = g.f.items.find(i => i.id === id);
  return Object.assign({ id, label: it ? it.label : "" }, r.data || {});
}
async function create(tabId, frameId, host, want, override) {
  const g = await guard(tabId, frameId, host, undefined, override);
  if (!g.ok) return g;
  const r = await api("POST", "/v1/identities", { host, want: Array.isArray(want) && want.length ? want : ["email", "username", "password"] });
  if (r.error) return r;
  const id = r.data || {};
  g.f.items.push({ id: id.id, label: id.label, has_totp: false, username: id.username, alias: id.alias });
  g.f.ids.add(id.id);
  return shape(id);
}
async function save(tabId, frameId, host, msg) {
  const patch = {};
  if (msg.username) patch.username = String(msg.username);
  if (msg.password) patch.password = String(msg.password);
  let id = msg.id, label = "";
  if (id) {
    const g = await guard(tabId, frameId, host, id, false);
    if (!g.ok) return g;
  } else {
    const g = await guard(tabId, frameId, host, undefined, false);
    if (!g.ok) return g;
    const r = await api("POST", "/v1/identities", { host, want: [] });
    if (r.error) return r;
    id = r.data.id; label = r.data.label;
    g.f.items.push({ id, label, has_totp: false }); g.f.ids.add(id);
  }
  const p = await api("PATCH", "/v1/identities/" + encodeURIComponent(id), patch);
  if (p.error) return p;
  await chrome.storage.session.remove("pend:" + tabId);
  return { id, label: (p.data && p.data.label) || label };
}
async function pending(tabId) {
  const p = await sget("pend:" + tabId);
  if (!p || Date.now() - p.ts > PENDING_TTL) { if (p) chrome.storage.session.remove("pend:" + tabId); return null; }
  return p;
}
function stripPending(p) { return { id: p.id, label: p.label, site: p.site, username: p.username, password: p.password }; }

async function handleContent(msg, s) {
  const tabId = s.tab.id, frameId = s.frameId || 0, host = hostOf(s.url);
  switch (msg.type) {
    case "hello": {
      const c = await cfg(), dis = await disabled();
      if (frameId === 0) {
        await sset("top:" + tabId, host);
        for (const k of [...frames.keys()]) if (k.startsWith(tabId + ":")) frames.delete(k);
      }
      const out = { enabled: !!(c && c.token) && !!host && !dis.all && dis.sites.indexOf(etld1(host)) < 0 };
      if (frameId === 0 && out.enabled) {
        const p = await pending(tabId);
        if (p && p.site === etld1(host)) out.pending = stripPending(p);
      }
      return out;
    }
    case "focus": await sset("focus:" + tabId, frameId); return {};
    case "ctx": return pub(await context(tabId, frameId, host));
    case "new": return create(tabId, frameId, host, msg.want, false);
    case "fill": return fillData(tabId, frameId, host, msg.id, false);
    case "totp": {
      const g = await guard(tabId, frameId, host, msg.id, false);
      if (!g.ok) return g;
      const r = await api("GET", "/v1/identities/" + encodeURIComponent(msg.id) + "/totp");
      return r.error ? r : r.data;
    }
    case "otp-codes": {
      const g = await guard(tabId, frameId, host, msg.id, false);
      if (!g.ok) return g;
      const r = await api("GET", "/v1/identities/" + encodeURIComponent(msg.id) + "/otp-codes");
      return r.error ? r : { codes: Array.isArray(r.data) ? r.data : (r.data && r.data.items) || [] };
    }
    case "save": return save(tabId, frameId, host, msg);
    case "pending-save": {
      const f = await fresh(tabId, frameId, host);
      if (!f.enabled || f.error || !f.allowed || !msg.password) return { error: f.error || "disabled" };
      let id = msg.id && f.ids.has(msg.id) ? msg.id : undefined, label = "";
      if (!id && f.items.length === 1) id = f.items[0].id;
      if (id) { const it = f.items.find(i => i.id === id); label = it ? it.label : ""; }
      const p = { ts: Date.now(), id, label, site: f.site, username: String(msg.username || ""), password: String(msg.password) };
      await sset("pend:" + tabId, p);
      return { pending: stripPending(p) };
    }
    case "dismiss-save": await chrome.storage.session.remove("pend:" + tabId); return {};
    case "disable-site": {
      const f = await fresh(tabId, frameId, host);
      return setSite(tabId, f.site, true);
    }
    default: return { error: "unknown_type" };
  }
}

async function setSite(tabId, site, off) {
  const dis = await disabled();
  dis.sites = dis.sites.filter(x => x !== site);
  if (off) dis.sites.push(site);
  await chrome.storage.local.set({ "veil.disabled": dis });
  frames.clear();
  if (tabId !== undefined) sendTab(tabId, { type: "set-enabled", enabled: !off });
  return { disabled: dis };
}
async function tabHost(tabId) {
  let host = await sget("top:" + tabId);
  if (!host) { try { const t = await chrome.tabs.get(tabId); host = hostOf(t.url || t.pendingUrl); } catch (e) { host = ""; } }
  return host || "";
}
async function focusFrame(tabId) { return (await sget("focus:" + tabId)) || 0; }

async function handleUI(msg) {
  const c = await cfg();
  switch (msg.type) {
    case "pair": {
      const server = String(msg.server || "").replace(/\/+$/, "");
      let u; try { u = new URL(server); } catch (e) { return { error: "bad_url", message: "enter a full URL like https://veil.example.com" }; }
      if (u.protocol !== "https:" && !(u.protocol === "http:" && /^(127\.0\.0\.1|localhost|\[::1\])$/.test(u.hostname)))
        return { error: "insecure", message: "http:// is allowed only for 127.0.0.1 and localhost" };
      let res, data = null;
      try {
        res = await fetch(server + "/v1/pair", { method: "POST", credentials: "omit", headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({ code: String(msg.code || "").trim(), name: String(msg.name || "browser") }) });
        try { data = await res.json(); } catch (e) { data = null; }
      } catch (e) { return { error: "unreachable", message: "could not reach " + server }; }
      if (!res.ok) return { error: (data && data.error && data.error.code) || "http_" + res.status, message: (data && data.error && data.error.message) || "pairing failed" };
      const v = { server, token: data.token, public_url: data.public_url || server, server_name: data.server_name || "", paired_at: Date.now() };
      await chrome.storage.local.set({ veil: v });
      frames.clear();
      return { server, public_url: v.public_url, server_name: v.server_name };
    }
    case "unpair": await chrome.storage.local.remove("veil"); frames.clear(); return {};
    case "config": return { paired: !!(c && c.token), server: c && c.server, public_url: c && c.public_url, server_name: c && c.server_name, paired_at: c && c.paired_at, disabled: await disabled() };
    case "status": { const r = await api("GET", "/v1/vault/status"); return r.error ? r : r.data; }
    case "unlock": { const r = await api("POST", "/v1/vault/unlock", { password: String(msg.password || "") }); frames.clear(); return r.error ? r : {}; }
    case "lock": { const r = await api("POST", "/v1/vault/lock"); frames.clear(); return r.error ? r : {}; }
    case "toggle-all": { const dis = await disabled(); dis.all = !!msg.off; await chrome.storage.local.set({ "veil.disabled": dis }); frames.clear(); if (msg.tabId !== undefined) sendTab(msg.tabId, { type: "set-enabled", enabled: !dis.all }); return { disabled: dis }; }
    case "toggle-site": return setSite(msg.tabId, String(msg.site || ""), !!msg.off);
  }
  if (!c || !c.token) return { paired: false, error: "unpaired" };
  const tabId = msg.tabId;
  if (typeof tabId !== "number") return { error: "bad_request", message: "tabId required" };
  const host = await tabHost(tabId);
  switch (msg.type) {
    case "state": {
      const f = await context(tabId, 0, host), dis = await disabled();
      return { paired: true, server: c.server, public_url: c.public_url, server_name: c.server_name, host, site: f.site, enabled: f.enabled,
        locked: !!f.locked, unpaired: !!f.unpaired, error: f.error, message: f.message, retry: f.retry, disabled_all: dis.all,
        matches: f.items.map(i => ({ id: i.id, label: i.label, username: i.username || "", email: i.alias ? i.alias.address : "", is_default: !!i.is_default,
          has_totp: !!i.has_totp, has_password: !!i.has_password, inbox: !!(i.alias && i.alias.domain_backend && i.alias.domain_backend !== "cloudflare_rules") })) };
    }
    case "fill": {
      const frameId = await focusFrame(tabId), fr = frames.get(tabId + ":" + frameId);
      const fhost = frameId === 0 ? host : fr ? fr.host : "";
      const r = fhost ? await fillData(tabId, frameId, fhost, msg.id, true) : await fillData(tabId, 0, host, msg.id, true);
      if (r.error) return r;
      const ack = await sendTab(tabId, { type: "do-fill", data: r }, fhost ? frameId : 0);
      return ack ? { ok: true } : { error: "no_content_script", message: "veil cannot fill on this page" };
    }
    case "secret": return fillData(tabId, 0, host, msg.id, true);
    case "totp": {
      const g = await guard(tabId, 0, host, msg.id, true);
      if (!g.ok) return g;
      const r = await api("GET", "/v1/identities/" + encodeURIComponent(msg.id) + "/totp");
      return r.error ? r : r.data;
    }
    case "messages": {
      const g = await guard(tabId, 0, host, msg.id, true);
      if (!g.ok) return g;
      const r = await api("GET", "/v1/identities/" + encodeURIComponent(msg.id) + "/messages?limit=3");
      return r.error ? r : { items: Array.isArray(r.data) ? r.data : (r.data && r.data.items) || [] };
    }
    case "new": {
      const r = await create(tabId, 0, host, ["email", "username", "password"], true);
      if (r.error) return r;
      const frameId = await focusFrame(tabId);
      r.filled = !!(await sendTab(tabId, { type: "do-fill", data: r }, frameId));
      return r;
    }
    default: return { error: "unknown_type" };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (!trusted(sender) || !msg || typeof msg.type !== "string") return false;
  let p;
  if (fromUI(sender)) p = handleUI(msg);
  else if (sender.tab && typeof sender.tab.id === "number" && sender.url) p = handleContent(msg, sender);
  else p = Promise.resolve({ error: "forbidden" });
  p.then(r => reply(r === undefined ? {} : r), e => reply({ error: "internal", message: String((e && e.message) || e) }));
  return true;
});

chrome.tabs.onRemoved.addListener(tabId => {
  for (const k of [...frames.keys()]) if (k.startsWith(tabId + ":")) frames.delete(k);
  chrome.storage.session.remove(["top:" + tabId, "pend:" + tabId, "focus:" + tabId]);
});
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: "veil-fill", title: "Fill with veil", contexts: ["editable"] });
    chrome.contextMenus.create({ id: "veil-new", title: "New veil identity for this site", contexts: ["editable"] });
  });
});
chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (tab && typeof tab.id === "number") sendTab(tab.id, { type: info.menuItemId === "veil-new" ? "cmd-new" : "cmd-fill" }, info.frameId || 0);
});
chrome.commands.onCommand.addListener(async cmd => {
  const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (!tabs[0]) return;
  sendTab(tabs[0].id, { type: cmd === "new-identity" ? "cmd-new" : "cmd-fill" }, await focusFrame(tabs[0].id));
});
