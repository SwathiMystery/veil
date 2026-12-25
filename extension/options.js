/* veil options.js: server URL and pairing code (SPEC 9.1); the pair call runs in sw.js. */
(function () {
  "use strict";
  const $ = id => document.getElementById(id);
  const send = msg => new Promise(res => chrome.runtime.sendMessage(msg, r => { void chrome.runtime.lastError; res(r || null); }));

  function deviceName() {
    const ua = navigator.userAgent, d = navigator.userAgentData;
    let browser = "Chrome";
    if (d && d.brands) { const b = d.brands.find(x => !/Not|Chromium/.test(x.brand)); if (b) browser = b.brand; }
    else if (/Edg\//.test(ua)) browser = "Edge"; else if (/Firefox\//.test(ua)) browser = "Firefox";
    const platform = (d && d.platform) || navigator.platform || "unknown platform";
    return browser + " on " + platform;
  }
  function normalize(s) {
    const server = String(s || "").trim().replace(/\/+$/, "");
    let u;
    try { u = new URL(server); } catch (e) { return { error: "Enter a full URL like https://veil.example.com" }; }
    if (u.protocol === "http:" && !/^(127\.0\.0\.1|localhost|\[::1\])$/.test(u.hostname)) return { error: "http:// is allowed only for 127.0.0.1 and localhost. Use https." };
    if (u.protocol !== "http:" && u.protocol !== "https:") return { error: "Use http or https." };
    return { server, origin: u.origin };
  }
  async function refresh() {
    const c = await send({ type: "config" });
    const paired = !!(c && c.paired);
    $("pair").hidden = paired;
    $("paired").hidden = !paired;
    if (paired) {
      $("pname").textContent = c.server_name || "veil";
      $("purl").textContent = c.server;
      const s = await send({ type: "status" });
      $("vstatus").textContent = !s || s.error ? "Server status: " + (s && s.message || (s && s.error) || "not reachable") :
        "Vault is " + (s.locked ? "locked" : "unlocked") + (s.device_key ? ", device key enabled" : "") + ".";
      if (s && s.error === "unauthenticated") { $("pair").hidden = false; $("status").textContent = "The server no longer accepts this token. Pair again."; }
    }
    const dis = (c && c.disabled) || { all: false, sites: [] };
    $("off").checked = !!dis.all;
    const ul = $("sites");
    ul.replaceChildren();
    if (!dis.sites.length) ul.append(Object.assign(document.createElement("li"), { textContent: "none", className: "muted" }));
    dis.sites.forEach(site => {
      const li = document.createElement("li"), b = document.createElement("button");
      b.className = "link"; b.textContent = "turn on"; b.style.marginLeft = "8px";
      b.addEventListener("click", async () => { await send({ type: "toggle-site", site, off: false }); refresh(); });
      li.append(site, b);
      ul.append(li);
    });
  }
  $("form").addEventListener("submit", async ev => {
    ev.preventDefault();
    const st = $("status"), n = normalize($("server").value);
    st.className = "err";
    if (n.error) { st.textContent = n.error; return; }
    $("save").disabled = true;
    st.textContent = "";
    let granted = false;
    try { granted = await chrome.permissions.request({ origins: [n.origin + "/*"] }); } catch (e) { granted = false; }
    if (!granted) { st.textContent = "veil needs permission to talk to " + n.origin; $("save").disabled = false; return; }
    const r = await send({ type: "pair", server: n.server, code: $("code").value, name: deviceName() });
    $("save").disabled = false;
    if (!r || r.error) { st.textContent = r ? (r.message || r.error) : "veil is not reachable"; return; }
    st.className = "ok";
    st.textContent = "Paired with " + (r.server_name || r.server) + ".";
    $("code").value = "";
    refresh();
  });
  $("unpair").addEventListener("click", async () => { await send({ type: "unpair" }); $("status").textContent = ""; refresh(); });
  $("off").addEventListener("change", async ev => { await send({ type: "toggle-all", off: ev.target.checked }); refresh(); });
  refresh();
})();
