// check.mjs: static checks for the veil web UI. No browser needed.
//   node ui/check.mjs
// Verifies: no inline scripts, handlers or style attributes (CSP), every
// referenced asset exists, no forbidden typography characters, no innerHTML
// or setAttribute('style') in JS, every screen registers a view, each JS
// file parses, and the whole UI stays under 224 KB uncompressed.
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const dir = dirname(fileURLToPath(import.meta.url));
const problems = [];
const fail = (m) => problems.push(m);

function walk(d) {
  return readdirSync(d).flatMap((n) => {
    const p = join(d, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

const files = walk(dir).filter((f) => /\.(html|js|css|mjs)$/.test(f));
const html = readFileSync(join(dir, 'index.html'), 'utf8');

// 1. Script tags must be external, with no body.
for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
  if (!/\bsrc\s*=/.test(m[1])) fail('inline <script> without src in index.html');
  if (m[2].trim() !== '') fail('inline script body in index.html');
}
if (/<[^>]+\son[a-z]+\s*=/i.test(html)) fail('inline event handler attribute in index.html');
if (/<[^>]+\sstyle\s*=/i.test(html)) fail('inline style attribute in index.html');
if (/javascript:/i.test(html)) fail('javascript: URL in index.html');
if (/<style\b/i.test(html)) fail('<style> block in index.html (CSP style-src self)');

// 2. Referenced assets exist under ui/ (served at /app/*).
for (const m of html.matchAll(/(?:src|href)="\/app\/([^"?]+)(?:\?[^"]*)?"/g)) {
  if (!existsSync(join(dir, m[1]))) fail('missing asset referenced by index.html: ' + m[1]);
}

// 3. Forbidden characters: en/em dash, ellipsis, arrows, emoji ranges.
const ranges = [[0x2013, 0x2014], [0x2026, 0x2026], [0x2190, 0x21FF], [0x2600, 0x27BF], [0x1F000, 0x1FAFF]];
const hasForbidden = (s) => Array.from(s).some((ch) => { const c = ch.codePointAt(0); return ranges.some(([a, b]) => c >= a && c <= b); });
for (const f of files) {
  const text = readFileSync(f, 'utf8');
  const lines = text.split('\n');
  lines.forEach((line, i) => {
    if (hasForbidden(line)) fail(`forbidden character in ${f.slice(dir.length + 1)}:${i + 1}`);
  });
}

// 4. JS hygiene: no innerHTML, insertAdjacentHTML, document.write, eval,
//    setAttribute('style'), new Function.
for (const f of files.filter((x) => x.endsWith('.js'))) {
  const text = readFileSync(f, 'utf8');
  for (const bad of [/\binnerHTML\b/, /insertAdjacentHTML/, /document\.write/, /\beval\(/, /setAttribute\(\s*['"]style['"]/, /new Function\(/]) {
    if (bad.test(text)) fail(`${f.slice(dir.length + 1)} uses ${bad.source}`);
  }
  // List endpoints that answer {items,next_cursor} must go through V.apiAll.
  const env = /V\.api\('GET', '\/v1\/(aliases|identities|messages)(\?[^']*)?'\)/.exec(text);
  if (env) fail(`${f.slice(dir.length + 1)} reads a list envelope as an array: ${env[0]} (use V.apiAll)`);
  try { execFileSync(process.execPath, ['--check', f], { stdio: 'pipe' }); } catch (e) { fail(`${f} does not parse: ${e.stderr}`); }
}

// 5. Every screen of SPEC section 11 has a registered view.
const views = ['setup', 'unlock', 'identities', 'identity', 'inbox', 'requests', 'trash', 'settings'];
const allJs = files.filter((x) => x.endsWith('.js')).map((f) => readFileSync(f, 'utf8')).join('\n');
for (const v of views) {
  if (!new RegExp('V\\.views\\.' + v + '\\s*=').test(allJs)) fail('no view registered for ' + v);
}
// Outbox lives under Settings > Delivery; the sandboxed mail view uses /view/{id}?t=.
if (!/\/v1\/outbox/.test(allJs)) fail('outbox screen missing');
if (!/sandbox: ''/.test(allJs) || !/\/view\/' \+ m\.id \+ '\?t=/.test(allJs)) fail('sandboxed iframe mail view missing');
if (!/X-Veil-Request/.test(allJs)) fail('api() does not send X-Veil-Request');
for (const code of ['401', '423', '429']) {
  if (!new RegExp('status === ' + code).test(allJs)) fail('api() does not handle ' + code);
}

// 6. Size gate: everything served (scripts, styles, markup, the favicon and
//    the bundled fonts) must stay under 224 KB uncompressed. The budget was
//    150 KB before the 38 KB Bricolage Grotesque woff2 was bundled; the font
//    is why it grew, plus about 25 KB for the design system of docs/DESIGN.md
//    (sidebar with inline icons, stat strip, pills, two-column detail).
const budget = 224 * 1024;
const served = walk(dir).filter((f) => !/check\.mjs$|embed\.go$/.test(f));
const total = served.reduce((n, f) => n + statSync(f).size, 0);
if (total > budget) fail(`ui is ${total} bytes, limit is ${budget}`);

for (const f of served) console.log(String(statSync(f).size).padStart(7), f.slice(dir.length + 1));
console.log(String(total).padStart(7), `total (limit ${budget})`);
if (problems.length) {
  for (const p of problems) console.error('FAIL ' + p);
  process.exit(1);
}
console.log('ui check: ok');

// 7. Smoke load: run every script in a sandbox with a small fake DOM and
//    make sure the namespace and the eight views come up without throwing.
import vm from 'node:vm';

class Node {
  constructor() { this.parentNode = null; }
}
class Text extends Node {
  constructor(s) { super(); this.data = String(s); }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
}
class Element extends Node {
  constructor(tag) {
    super();
    this.tagName = String(tag).toUpperCase(); this.childNodes = []; this.attrs = {}; this.dataset = {}; this.style = {};
    this.listeners = {}; this.value = ''; this.disabled = false; this.checked = false; this.open = false;
    const classes = new Set();
    this.classList = {
      add: (...c) => c.forEach((x) => classes.add(x)), remove: (...c) => c.forEach((x) => classes.delete(x)),
      contains: (c) => classes.has(c), toggle: (c, on) => { if (on === undefined) on = !classes.has(c); if (on) classes.add(c); else classes.delete(c); return on; }
    };
    Object.defineProperty(this, 'className', { get: () => Array.from(classes).join(' '), set: (v) => { classes.clear(); String(v).split(/\s+/).filter(Boolean).forEach((x) => classes.add(x)); } });
  }
  get firstChild() { return this.childNodes[0] || null; }
  get firstElementChild() { return this.childNodes.find((c) => c instanceof Element) || null; }
  get children() { return this.childNodes.filter((c) => c instanceof Element); }
  appendChild(c) { if (c.parentNode) c.parentNode.removeChild(c); c.parentNode = this; this.childNodes.push(c); return c; }
  insertBefore(c, ref) { if (c.parentNode) c.parentNode.removeChild(c); c.parentNode = this; const i = this.childNodes.indexOf(ref); if (i < 0) this.childNodes.push(c); else this.childNodes.splice(i, 0, c); return c; }
  removeChild(c) { const i = this.childNodes.indexOf(c); if (i >= 0) { this.childNodes.splice(i, 1); c.parentNode = null; } return c; }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(''); }
  set textContent(v) { this.childNodes = []; if (v !== '' && v !== null && v !== undefined) this.appendChild(new Text(v)); }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === 'id') this.id = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); }
  removeEventListener() {}
  focus() {} blur() {} click() {} select() {} showModal() { this.open = true; } close() { this.open = false; }
  matches(sel) {
    return sel.split(',').map((s) => s.trim()).some((s) => {
      if (s.startsWith('#')) return this.id === s.slice(1);
      if (s.startsWith('.')) return this.classList.contains(s.slice(1));
      const m = /^\[data-slot="([^"]+)"\]$/.exec(s);
      if (m) return this.dataset.slot === m[1];
      return this.tagName === s.toUpperCase();
    });
  }
  querySelectorAll(sel) { const out = []; const walk = (n) => { n.childNodes.forEach((c) => { if (c instanceof Element) { if (c.matches(sel)) out.push(c); walk(c); } }); }; walk(this); return out; }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  cloneNode() { return this; }
}
const byId = {};
const document = {
  body: new Element('body'),
  addEventListener() {},
  getElementById: (id) => byId[id] || (byId[id] = new Element('div')),
  querySelectorAll: () => [],
  createElement: (t) => new Element(t),
  createTextNode: (s) => new Text(s),
  createElementNS: (ns, t) => new Element(t),
  execCommand: () => true
};
// Documented response shapes (docs/API.md): list endpoints answer the
// {items,next_cursor} envelope, the rest answer bare arrays or objects.
const identities = [{ id: 'i1', label: 'Shop', is_default: true, favorite: false, has_totp: false, username: 'me', sites: ['shop.test'], created_at: 1700000000,
  alias: { id: 'a1', address: 'shop@alias.test', status: 'active' }, phone: null }];
const aliases = [{ id: 'a1', identity_id: 'i1', address: 'shop@alias.test', status: 'active', destination_id: 'd1', last_inbound_at: 0, backend: { synced_at: 1700000000, error: '' } }];
const destinations = [{ id: 'd1', address: 'me@mail.test', verified: true, is_default: true }];
const requests = [{ contact: { id: 'c1', address: 'sender@example.test', name: '', reverse_alias: 'r.abc@alias.test', status: 'pending', n_in: 1, n_out: 0, first_seen_at: 1, last_inbound_at: 1, last_outbound_at: 0 },
  held_count: 1, latest_subject: 'Hello', latest_at: 1700000000, alias_address: 'shop@alias.test', identity_label: 'Shop' }];
const fetched = [];
function fakeFetch(path) {
  fetched.push(path);
  const p = path.split('?')[0];
  let body;
  if (p === '/v1/identities') body = { items: identities, next_cursor: '' };
  else if (p === '/v1/aliases') body = { items: aliases, next_cursor: '' };
  else if (p === '/v1/messages') body = { items: [], next_cursor: '' };
  else if (p === '/v1/destinations') body = destinations;
  else if (p === '/v1/requests') body = requests;
  else if (p === '/v1/domains' || p === '/v1/outbox' || p === '/v1/tokens' || p === '/v1/secrets') body = [];
  else if (p === '/v1/settings') body = {};
  else return Promise.resolve({ ok: false, status: 404, headers: { get: () => '' }, text: () => Promise.resolve('{"error":{"code":"not_found","message":"no route"}}') });
  return Promise.resolve({ ok: true, status: 200, headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json; charset=utf-8' : '') }, json: () => Promise.resolve(body), text: () => Promise.resolve(JSON.stringify(body)) });
}
const sandbox = {
  console, setTimeout, clearTimeout, setInterval, clearInterval, Promise, Object, Array, String, Number, Math, Date, JSON, RegExp, Error, TypeError,
  parseInt, parseFloat, encodeURIComponent, decodeURIComponent, isNaN, URL,
  Node, Element, Blob: class {}, FormData: class { append() {} }, FileReader: class {}, history: { replaceState() {} },
  location: { hash: '', pathname: '/', origin: 'http://localhost', search: '' }, navigator: {}, fetch: fakeFetch, document,
  scrollTo() {}
};
sandbox.window = sandbox;
vm.createContext(sandbox);
const order = [...html.matchAll(/<script[^>]*src="\/app\/([^"?]+)/g)].map((m) => m[1]);
for (const rel of order) {
  try { vm.runInContext(readFileSync(join(dir, rel), 'utf8'), sandbox, { filename: rel }); } catch (e) { fail(`${rel} threw at load: ${e.message}`); }
}
const Veil = sandbox.Veil;
if (!Veil || typeof Veil.api !== 'function') fail('window.Veil.api missing after load');
for (const v of views) if (!Veil || !Veil.views[v] || typeof Veil.views[v].render !== 'function') fail('view ' + v + ' has no render()');
if (problems.length) {
  for (const p of problems) console.error('FAIL ' + p);
  process.exit(1);
}
console.log('smoke load: ok');

// 8. Render the data screens against the documented response shapes. This
//    is what catches a view reading a list envelope as an array.
async function renderView(name, params) {
  const root = new Element('div');
  try {
    await Veil.views[name].render(root, params || {});
    await new Promise((r) => setTimeout(r, 0));
  } catch (e) { fail(`${name} render threw: ${e && e.stack || e}`); }
  return root;
}
Veil.state.session = { authenticated: true, locked: false };
let root = await renderView('identities');
let text = root.textContent;
if (!text.includes('shop@alias.test') || !text.includes('New identity')) fail('identities view did not draw the list: ' + text.slice(0, 200));
if (!text.includes('me@mail.test')) fail('identities view did not resolve the destination through the alias row');
root = await renderView('inbox', { compose: true });
text = root.textContent;
if (text.includes('No active alias to send from')) fail('compose shows the empty state although an active alias exists');
if (!text.includes('shop@alias.test') || !text.includes('Send')) fail('compose did not list the alias to send from: ' + text.slice(0, 200));
root = await renderView('requests');
text = root.textContent;
if (!text.includes('shop@alias.test') || !text.includes('sender@example.test') || !text.includes('Approve')) fail('requests view did not group by alias: ' + text.slice(0, 200));
if (!fetched.some((p) => p.startsWith('/v1/aliases?'))) fail('no alias list request was made');
if (problems.length) {
  for (const p of problems) console.error('FAIL ' + p);
  process.exit(1);
}
console.log('view smoke: ok');
