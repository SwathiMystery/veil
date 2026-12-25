/* veil web UI core: api() wrapper, hash router, DOM helpers, dialogs.
   Views register themselves on Veil.views[name] = { render(root, params), destroy() }.
   Everything is plain script, no build step, no inline code. */
(() => {
  'use strict';

  var Veil = {
    views: {},
    state: { session: null, setup: null, requestsCount: 0 },
    current: null
  };
  window.Veil = Veil;

  /* ---------- DOM helpers ---------- */

  // h(tag, attrs, ...children): attrs may contain class, dataset, on* handlers,
  // and any attribute. Children are nodes, strings, arrays or null.
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k === 'dataset') Object.keys(v).forEach((d) => { el.dataset[d] = v[d]; });
        else if (k.indexOf('on') === 0 && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
        else if (k === 'value') el.value = v;
        else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'required' || k === 'readOnly' || k === 'multiple') el[k] = !!v;
        else el.setAttribute(k, v === true ? '' : v);
      });
    }
    for (var i = 2; i < arguments.length; i++) append(el, arguments[i]);
    return el;
  }

  function append(el, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) { c.forEach((x) => { append(el, x); }); return; }
    if (c instanceof Node) { el.appendChild(c); return; }
    el.appendChild(document.createTextNode(String(c)));
  }

  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }

  // btn is h('button') with type=button so buttons inside forms never submit.
  function btn(attrs) { attrs = attrs || {}; attrs.type = 'button'; return h.apply(null, ['button', attrs].concat([].slice.call(arguments, 1))); }

  // fail is the default rejection handler: show the error as a toast.
  function fail(e) { toast(errorMessage(e), 'error'); }

  // done(msg) is the default success handler: toast msg, then redraw the screen.
  function done(msg) { return () => { if (msg) toast(msg); render(); }; }

  function tpl(id) {
    var t = document.getElementById(id);
    var frag = t.content.cloneNode(true);
    var root = frag.firstElementChild;
    root.slotEl = (name) => root.querySelector('[data-slot="' + name + '"]');
    return root;
  }

  function option(value, label, selected) {
    return h('option', { value: value, selected: !!selected }, label);
  }

  function select(attrs, options, value) {
    var s = h('select', attrs);
    options.forEach((o) => {
      var v = Array.isArray(o) ? o[0] : o;
      var l = Array.isArray(o) ? o[1] : o;
      s.appendChild(option(v, l, String(v) === String(value)));
    });
    return s;
  }

  function field(label, input, help) {
    var id = input.id || ('f' + Math.random().toString(36).slice(2, 8));
    input.id = id;
    return h('div', { class: 'field' }, h('label', { 'for': id }, label), input, help ? h('div', { class: 'help' }, help) : null);
  }

  function checkbox(label, checked, onchange) {
    var cb = h('input', { type: 'checkbox', checked: checked, onChange: onchange });
    return h('label', { class: 'row small' }, cb, label);
  }

  /* ---------- formatting ---------- */

  function pad(n) { return n < 10 ? '0' + n : '' + n; }

  function fmtTime(unix) {
    if (!unix) return '';
    var d = new Date(unix * 1000);
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }

  function fmtDate(unix) {
    if (!unix) return '';
    var d = new Date(unix * 1000);
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
  }

  function fmtAgo(unix) {
    if (!unix) return 'never';
    var s = Math.floor(Date.now() / 1000) - unix;
    if (s < 0) s = 0;
    if (s < 60) return 'just now';
    if (s < 3600) return Math.floor(s / 60) + ' min ago';
    if (s < 86400) return Math.floor(s / 3600) + ' h ago';
    if (s < 86400 * 14) return Math.floor(s / 86400) + ' d ago';
    return fmtDate(unix);
  }

  function fmtBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / (1024 * 1024)).toFixed(1) + ' MB';
  }

  function plural(n, word) { return n + ' ' + word + (n === 1 ? '' : 's'); }

  function debounce(fn, ms) {
    var t;
    return function () {
      var args = arguments, self = this;
      clearTimeout(t);
      t = setTimeout(() => { fn.apply(self, args); }, ms);
    };
  }

  /* ---------- toasts, copy, download ---------- */

  function toast(msg, kind, ms) {
    var box = document.getElementById('toasts');
    var el = h('div', { class: 'toast' + (kind ? ' ' + kind : '') }, msg);
    box.appendChild(el);
    setTimeout(() => { if (el.parentNode) el.parentNode.removeChild(el); }, ms || 3500);
  }

  function copy(text, what) {
    var done = () => { toast((what || 'Value') + ' copied'); };
    var fail = () => { toast('Copy failed. Select and copy by hand.', 'error'); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fail);
    } else {
      var ta = h('textarea', { value: text, readOnly: true });
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); done(); } catch (e) { fail(); }
      document.body.removeChild(ta);
    }
  }

  function download(name, blob) {
    var url = URL.createObjectURL(blob);
    var a = h('a', { href: url, download: name });
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => { URL.revokeObjectURL(url); }, 2000);
  }

  function downloadText(name, text) {
    download(name, new Blob([text], { type: 'text/plain' }));
  }

  /* ---------- dialogs ---------- */

  function confirmDialog(text, title, okLabel) {
    return new Promise((resolve) => {
      var dlg = document.getElementById('confirm-dialog');
      document.getElementById('confirm-title').textContent = title || 'Confirm';
      document.getElementById('confirm-text').textContent = text;
      var ok = document.getElementById('confirm-ok');
      var cancel = document.getElementById('confirm-cancel');
      ok.textContent = okLabel || 'OK';
      ok.className = okLabel && /delete|purge|burn|remove|revoke|block/i.test(okLabel) ? 'danger' : 'primary';
      function done(v) {
        ok.onclick = null; cancel.onclick = null; dlg.onclose = null;
        if (dlg.open) dlg.close();
        resolve(v);
      }
      ok.onclick = () => { done(true); };
      cancel.onclick = () => { done(false); };
      dlg.onclose = () => { done(false); };
      dlg.showModal();
    });
  }

  // modal({title, body, submit, cancel, onSubmit}) shows a form dialog.
  // onSubmit may return a promise; a thrown error shows in the dialog.
  // Resolves with the onSubmit result, or null on cancel.
  function modal(opts) {
    return new Promise((resolve) => {
      var dlg = document.getElementById('modal-dialog');
      var body = clear(document.getElementById('modal-body'));
      var buttons = clear(document.getElementById('modal-buttons'));
      var err = document.getElementById('modal-error');
      err.textContent = '';
      document.getElementById('modal-title').textContent = opts.title || '';
      append(body, opts.body);
      var busy = false;
      function finish(v) { dlg.onclose = null; if (dlg.open) dlg.close(); resolve(v); }
      var cancelBtn = btn({ onClick: () => { finish(null); } }, opts.cancel || 'Cancel');
      var okBtn = btn({ class: opts.danger ? 'danger' : 'primary', onClick: submit }, opts.submit || 'Save');
      function submit() {
        if (busy) return;
        busy = true; okBtn.disabled = true; err.textContent = '';
        Promise.resolve().then(() => opts.onSubmit ? opts.onSubmit() : true).then((res) => {
          busy = false; okBtn.disabled = false;
          if (res === false) return;
          finish(res === undefined ? true : res);
        }, (e) => {
          busy = false; okBtn.disabled = false;
          err.textContent = errorMessage(e);
        });
      }
      buttons.appendChild(cancelBtn);
      if (opts.submit !== false) buttons.appendChild(okBtn);
      body.onkeydown = (ev) => {
        if (ev.key === 'Enter' && ev.target.tagName !== 'TEXTAREA' && opts.submit !== false) { ev.preventDefault(); submit(); }
      };
      dlg.onclose = () => { finish(null); };
      dlg.showModal();
      var first = body.querySelector('input, select, textarea');
      if (first) first.focus();
    });
  }

  /* ---------- api ---------- */

  function ApiError(status, code, message, fields, retryAfter) {
    this.status = status; this.code = code; this.message = message; this.fields = fields || null; this.retryAfter = retryAfter || 0;
  }
  ApiError.prototype = Object.create(Error.prototype);

  function errorMessage(e) {
    if (!e) return 'Unknown error';
    if (e instanceof ApiError) {
      var m = e.message || e.code || ('HTTP ' + e.status);
      if (e.fields) {
        var parts = Object.keys(e.fields).map((k) => k + ': ' + e.fields[k]);
        if (parts.length) m += ' (' + parts.join(', ') + ')';
      }
      return m;
    }
    return e.message || String(e);
  }

  var unlockPending = null;

  // promptUnlock shows the unlock dialog and resolves true when the vault is
  // unlocked, false when the user cancels. Concurrent callers share one dialog.
  function promptUnlock() {
    if (unlockPending) return unlockPending;
    unlockPending = new Promise((resolve) => {
      var dlg = document.getElementById('unlock-dialog');
      var form = document.getElementById('unlock-dialog-form');
      var pw = document.getElementById('unlock-dialog-password');
      var err = document.getElementById('unlock-dialog-error');
      var cancel = document.getElementById('unlock-dialog-cancel');
      pw.value = ''; err.textContent = '';
      function done(v) {
        form.onsubmit = null; cancel.onclick = null; dlg.onclose = null;
        if (dlg.open) dlg.close();
        unlockPending = null;
        resolve(v);
      }
      form.onsubmit = (ev) => {
        ev.preventDefault();
        err.textContent = '';
        rawApi('POST', '/v1/vault/unlock', { password: pw.value }).then(() => {
          if (Veil.state.session) Veil.state.session.locked = false;
          renderVaultState();
          done(true);
        }, (e) => {
          if (e instanceof ApiError && e.status === 401) {
            // A wrong master password is also a 401. Only when the session
            // itself is gone does the user go back to the login page.
            rawApi('GET', '/v1/auth/session').then(() => {
              err.textContent = e.message || 'Wrong password.';
              pw.value = ''; pw.focus();
            }, () => {
              Veil.state.session = null;
              Veil.state.returnTo = location.hash;
              done(false); go('#/unlock');
            });
            return;
          }
          err.textContent = errorMessage(e);
        });
      };
      cancel.onclick = () => { done(false); };
      dlg.onclose = () => { done(false); };
      dlg.showModal();
      pw.focus();
    });
    return unlockPending;
  }

  // rawApi performs one request and maps errors; it does not handle 401/423.
  function rawApi(method, path, body, opts) {
    opts = opts || {};
    var headers = { 'X-Veil-Request': '1', 'Accept': 'application/json' };
    var init = { method: method, headers: headers, credentials: 'same-origin' };
    if (body !== undefined && body !== null) {
      if (body instanceof FormData) init.body = body;
      else { headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
    }
    return fetch(path, init).then((res) => {
      if (res.ok) {
        if (opts.raw) return res;
        if (res.status === 204) return null;
        var ct = res.headers.get('Content-Type') || '';
        if (ct.indexOf('json') < 0) return res.blob();
        return res.json();
      }
      var retry = parseInt(res.headers.get('Retry-After') || '0', 10) || 0;
      return res.text().then((t) => {
        var code = '', msg = '', fields = null;
        try {
          var j = JSON.parse(t);
          if (j && j.error) { code = j.error.code || ''; msg = j.error.message || ''; fields = j.error.fields || null; }
        } catch (e) { /* not json */ }
        if (!code) code = res.status === 401 ? 'unauthenticated' : res.status === 423 ? 'vault_locked' : res.status === 429 ? 'rate_limited' : 'http_' + res.status;
        throw new ApiError(res.status, code, msg, fields, retry);
      });
    });
  }

  // api(method, path, body, opts): adds X-Veil-Request, goes to unlock on 401,
  // offers the unlock dialog on 423 then retries once, toasts on 429.
  function api(method, path, body, opts) {
    return rawApi(method, path, body, opts).catch((e) => {
      if (!(e instanceof ApiError)) throw e;
      if (e.status === 401) {
        Veil.state.session = null;
        Veil.state.returnTo = location.hash;
        go('#/unlock');
        throw e;
      }
      if (e.status === 423) {
        if (Veil.state.session) Veil.state.session.locked = true;
        renderVaultState();
        return promptUnlock().then((ok) => {
          if (!ok) throw e;
          return rawApi(method, path, body, opts);
        });
      }
      if (e.status === 429) {
        toast('Too many requests. Try again in ' + (e.retryAfter || 60) + ' seconds.', 'error', 6000);
        throw e;
      }
      if (e.status === 503 && e.retryAfter) {
        toast('Server busy. Try again in ' + e.retryAfter + ' seconds.', 'error');
        throw e;
      }
      throw e;
    });
  }

  // apiAll fetches every page of a list endpoint ({items,next_cursor}).
  function apiAll(path, max) {
    var items = [];
    var sep = path.indexOf('?') >= 0 ? '&' : '?';
    function page(cursor) {
      var p = path + sep + 'limit=200' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : '');
      return api('GET', p).then((res) => {
        var list = Array.isArray(res) ? res : (res && res.items) || [];
        items = items.concat(list);
        var next = res && !Array.isArray(res) ? res.next_cursor : '';
        if (next && items.length < (max || 2000)) return page(next);
        return items;
      });
    }
    return page('');
  }

  function qs(params) {
    var parts = [];
    Object.keys(params).forEach((k) => {
      var v = params[k];
      if (v === undefined || v === null || v === '' || v === false) return;
      parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(v === true ? '1' : v));
    });
    return parts.length ? '?' + parts.join('&') : '';
  }

  /* ---------- router ---------- */

  var routes = [
    [/^#\/setup$/, 'setup'],
    [/^#\/unlock$/, 'unlock'],
    [/^#\/recover$/, 'unlock', { recover: true }],
    [/^#\/identities$/, 'identities'],
    [/^#\/identities\/([a-z0-9]+)(?:\/(messages|contacts))?$/, 'identity', { id: 1, tab: 2 }],
    [/^#\/inbox$/, 'inbox'],
    [/^#\/inbox\/requests$/, 'requests'],
    [/^#\/inbox\/compose$/, 'inbox', { compose: true }],
    [/^#\/inbox\/([a-z0-9]+)$/, 'inbox', { id: 1 }],
    [/^#\/trash$/, 'trash'],
    [/^#\/settings(?:\/([a-z-]+))?$/, 'settings', { section: 1 }]
  ];

  function parseRoute(hash) {
    for (var i = 0; i < routes.length; i++) {
      var m = routes[i][0].exec(hash);
      if (!m) continue;
      var params = {};
      var spec = routes[i][2] || {};
      Object.keys(spec).forEach((k) => {
        params[k] = typeof spec[k] === 'number' ? (m[spec[k]] || '') : spec[k];
      });
      return { name: routes[i][1], params: params };
    }
    return null;
  }

  function go(hash) {
    if (location.hash === hash) render(); else location.hash = hash;
  }

  var publicViews = { setup: true, unlock: true };

  function render() {
    var hash = location.hash || '#/identities';
    var r = parseRoute(hash);
    if (!r) { location.hash = '#/identities'; return; }
    if (Veil.state.setup && !Veil.state.setup.initialized && r.name !== 'setup') { location.hash = '#/setup'; return; }
    if (!publicViews[r.name] && !Veil.state.session) { Veil.state.returnTo = hash; location.hash = '#/unlock'; return; }
    if (publicViews[r.name] && r.name !== 'setup' && Veil.state.session && !Veil.state.session.locked) { location.hash = Veil.state.returnTo || '#/identities'; return; }
    var view = Veil.views[r.name];
    if (!view) { toast('Screen not loaded: ' + r.name, 'error'); return; }
    if (Veil.current && Veil.current.destroy) { try { Veil.current.destroy(); } catch (e) { /* ignore */ } }
    Veil.current = view;
    var root = clear(document.getElementById('app'));
    document.getElementById('sidebar').classList.toggle('hidden', !!publicViews[r.name]);
    var section = r.name === 'identity' ? 'identities' : r.name;
    document.querySelectorAll('#nav a').forEach((a) => { a.classList.toggle('active', a.dataset.nav === section); });
    window.scrollTo(0, 0);
    try {
      var p = view.render(root, r.params);
      if (p && p.catch) p.catch((e) => { if (!(e instanceof ApiError && (e.status === 401 || e.status === 423))) showError(root, e); });
    } catch (e) { showError(root, e); }
    if (!publicViews[r.name]) refreshShell();
  }

  function showError(root, e) {
    root.appendChild(h('div', { class: 'card' }, h('div', { class: 'error' }, errorMessage(e))));
  }

  /* ---------- shell state ---------- */

  // renderVaultState draws the sidebar vault card: lock state, when the
  // idle lock fires (from /v1/vault/status) and the Lock now button.
  function renderVaultState() {
    var s = Veil.state.session, v = Veil.state.vault || {};
    var locked = !!(s && s.locked);
    document.getElementById('vault-dot').className = 'dot ' + (locked ? 'pending' : 'active');
    document.getElementById('vault-line').classList.toggle('locked', locked);
    document.getElementById('vault-state').textContent = locked ? 'Vault locked' : 'Vault unlocked';
    var left = !locked && v.lock_at ? v.lock_at - Date.now() / 1000 : 0;
    var when = left <= 0 ? '' : 'Locks itself in ' + (left < 3600 ? Math.max(1, Math.round(left / 60)) + ' min' : left < 86400 ? Math.round(left / 3600) + ' h' : Math.round(left / 86400) + ' d') + '. ';
    document.getElementById('vault-help').textContent = when + 'Mail keeps arriving while locked.';
    document.getElementById('lock-btn').disabled = locked;
  }

  // refreshShell updates the live numbers in the sidebar: the held badge
  // and the vault card. Failures are ignored; the shell is decoration.
  function refreshShell() {
    refreshRequestsBadge();
    rawApi('GET', '/v1/vault/status').then((v) => { Veil.state.vault = v; renderVaultState(); }, () => { /* ignore */ });
  }

  // setCount shows the live identity count next to the Identities nav item.
  function setCount(n) { document.getElementById('identities-count').textContent = n === undefined || n === null ? '' : String(n); }

  function refreshRequestsBadge() {
    rawApi('GET', '/v1/requests').then((list) => {
      var n = Array.isArray(list) ? list.length : 0;
      Veil.state.requestsCount = n;
      var b = document.getElementById('requests-badge');
      b.textContent = String(n);
      b.classList.toggle('zero', n === 0);
    }, () => { /* ignore */ });
  }

  function loadSession() {
    return rawApi('GET', '/v1/auth/session').then((s) => {
      Veil.state.session = s;
      renderVaultState();
      return s;
    }, (e) => {
      Veil.state.session = null;
      if (e instanceof ApiError && e.status === 401) return null;
      throw e;
    });
  }

  // Appearance: "system" (default), "light" or "dark", kept per browser.
  function applyTheme(t) {
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
    else document.documentElement.removeAttribute('data-theme');
  }
  function getTheme() { try { return localStorage.getItem('veil.theme') || 'system'; } catch (e) { return 'system'; } }
  function setTheme(t) { try { if (t === 'system') localStorage.removeItem('veil.theme'); else localStorage.setItem('veil.theme', t); } catch (e) {} applyTheme(t); }

  function boot() {
    applyTheme(getTheme());
    document.getElementById('lock-btn').addEventListener('click', () => {
      api('POST', '/v1/vault/lock').then(() => {
        if (Veil.state.session) Veil.state.session.locked = true;
        renderVaultState();
        toast('Vault locked');
        Veil.state.returnTo = location.hash;
        go('#/unlock');
      }, (e) => { toast(errorMessage(e), 'error'); });
    });
    document.getElementById('logout-btn').addEventListener('click', () => {
      rawApi('POST', '/v1/auth/logout').catch(() => { }).then(() => {
        Veil.state.session = null;
        Veil.state.returnTo = '';
        go('#/unlock');
      });
    });
    // /setup and /unlock are served as the same page: map the path to a hash.
    if (location.pathname === '/setup' || location.pathname === '/unlock') {
      var target = '#' + location.pathname;
      history.replaceState(null, '', '/' + target);
    }
    rawApi('GET', '/v1/setup').then((s) => {
      Veil.state.setup = s;
      if (!s.initialized) { Veil.state.session = null; return null; }
      return loadSession();
    }).catch(() => { Veil.state.setup = { initialized: true }; return null; }).then(() => {
      window.addEventListener('hashchange', render);
      render();
      setInterval(() => { if (Veil.state.session) refreshShell(); }, 60000);
    });
    // "/" focuses the search box of the current screen, like the hint says.
    document.addEventListener('keydown', (ev) => {
      if (ev.key !== '/' || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      var t = ev.target, tag = t && t.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (t && t.isContentEditable)) return;
      var s = document.querySelector('#app input[type="search"]');
      if (s) { ev.preventDefault(); s.focus(); s.select(); }
    });
  }

  /* ---------- shared widgets ---------- */

  // icon(name, size) builds one of the stroke icons of the design as an
  // inline SVG (class ic, currentColor stroke).
  var ICONS = {
    copy: 'M9 9h11v11H9zM5 15V5h10', clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2',
    star: 'M12 2.5l2.9 6 6.6.9-4.8 4.6 1.2 6.5L12 17.4 6.1 20.5l1.2-6.5L2.5 9.4l6.6-.9z', plus: 'M12 5v14M5 12h14',
    search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l4.5 4.5', warn: 'M12 9v4M12 17h.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', x: 'M6 6l12 12M18 6L6 18'
  };
  function icon(name, size) {
    var ns = 'http://www.w3.org/2000/svg';
    var svg = document.createElementNS(ns, 'svg'), path = document.createElementNS(ns, 'path');
    svg.setAttribute('class', 'ic'); svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('aria-hidden', 'true');
    if (size) { svg.setAttribute('width', size); svg.setAttribute('height', size); }
    path.setAttribute('d', ICONS[name] || '');
    svg.appendChild(path);
    return svg;
  }

  // lockup is the mark plus wordmark shown above the setup and unlock cards.
  function lockup() { return h('div', { class: 'lockup' }, tpl('tpl-mark'), h('span', { class: 'wordmark' }, 'veil')); }

  // secretRow renders a masked value with Reveal and Copy buttons.
  function maskedValue(value, extraOps) {
    var shown = false;
    var span = h('span', { class: 'secret masked' }, value ? mask(value) : h('span', { class: 'muted' }, 'none'));
    var reveal = btn({ class: 'small', onClick: () => {
      shown = !shown;
      span.textContent = shown ? value : mask(value);
      span.classList.toggle('masked', !shown);
      reveal.textContent = shown ? 'Hide' : 'Reveal';
    } }, 'Reveal');
    var ops = [btn({ class: 'small', disabled: !value, onClick: () => { copy(value, 'Value'); } }, 'Copy')];
    if (value) ops.unshift(reveal);
    return { value: span, ops: ops.concat(extraOps || []) };
  }

  function mask(v) { return v ? new Array(Math.min(v.length, 16) + 1).join('*') : ''; }

  function fieldRow(name, value, ops) {
    var r = tpl('tpl-field-row');
    append(r.slotEl('name'), name);
    append(r.slotEl('value'), value);
    append(r.slotEl('ops'), ops);
    return r;
  }

  // table wraps a thead built from heads (string, [label, class] or a Node,
  // which gets the narrow check column) and the given tbody.
  function table(heads, tbody) {
    return h('div', { class: 'table-wrap' }, h('table', null, h('thead', null, h('tr', null, heads.map((x) => Array.isArray(x) ? h('th', { class: x[1] }, x[0]) : (x instanceof Node ? h('th', { class: 'check' }, x) : h('th', null, x))))), tbody));
  }

  function emptyState(text) { return h('div', { class: 'empty' }, text); }

  function spinner() { return h('div', { class: 'empty' }, 'Loading'); }

  // passwordStrength is a zxcvbn-style length and character class estimate.
  function passwordStrength(pw) {
    if (!pw) return { score: 0, label: 'Enter a password' };
    var classes = 0;
    if (/[a-z]/.test(pw)) classes++;
    if (/[A-Z]/.test(pw)) classes++;
    if (/[0-9]/.test(pw)) classes++;
    if (/[^A-Za-z0-9]/.test(pw)) classes++;
    var words = pw.trim().split(/[\s\-_.]+/).filter(Boolean).length;
    var bits = pw.length * Math.log2(Math.max(classes * 26 - (classes > 2 ? 20 : 0), 10));
    if (words >= 4 && pw.length >= 16) bits = Math.max(bits, words * 12);
    if (/^(.)\1+$/.test(pw) || /^(?:0123|1234|abcd|qwer|pass|letme)/i.test(pw)) bits = Math.min(bits, 20);
    var score = bits < 28 ? 1 : bits < 45 ? 2 : bits < 65 ? 3 : 4;
    if (pw.length < 8) score = 1;
    var labels = ['', 'Weak', 'Fair', 'Good', 'Strong'];
    return { score: score, label: labels[score] + ' (about ' + Math.round(bits) + ' bits)' };
  }

  function strengthMeter(input) {
    var meter = h('div', { class: 'meter' }, h('i'));
    var label = h('div', { class: 'help' }, 'Enter a password');
    input.addEventListener('input', () => {
      var s = passwordStrength(input.value);
      meter.className = 'meter s' + s.score;
      label.textContent = s.label;
    });
    return h('div', null, meter, label);
  }

  Object.assign(Veil, {
    h: h, append: append, clear: clear, tpl: tpl, btn: btn, getTheme: getTheme, setTheme: setTheme, fail: fail, done: done, option: option, select: select, field: field, checkbox: checkbox,
    fmtTime: fmtTime, fmtDate: fmtDate, fmtAgo: fmtAgo, fmtBytes: fmtBytes, plural: plural, debounce: debounce,
    toast: toast, copy: copy, download: download, downloadText: downloadText,
    confirm: confirmDialog, modal: modal, promptUnlock: promptUnlock,
    api: api, rawApi: rawApi, apiAll: apiAll, qs: qs, ApiError: ApiError, errorMessage: errorMessage,
    go: go, render: render, loadSession: loadSession, refreshRequestsBadge: refreshRequestsBadge, refreshShell: refreshShell, renderVaultState: renderVaultState, setCount: setCount, icon: icon, lockup: lockup,
    maskedValue: maskedValue, mask: mask, fieldRow: fieldRow, table: table, emptyState: emptyState, spinner: spinner,
    passwordStrength: passwordStrength, strengthMeter: strengthMeter
  });

  document.addEventListener('DOMContentLoaded', boot);
})();
