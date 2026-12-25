/* veil shared/detect.js: field detection heuristics (SPEC 9.3). Pure DOM code, no
   extension APIs; fixture pages load it directly. Exposes window.VeilDetect. */
(function (global) {
  "use strict";
  var SEL = "input:not([type=hidden]):not([type=submit]):not([type=reset]):not([type=button])" +
    ":not([type=image]):not([type=file]):not([type=search]):not([type=url]):not([type=date])" +
    ":not([type=time]):not([type=datetime-local]):not([type=range]):not([type=color])" +
    ":not([type=checkbox]):not([type=radio]),textarea,select";
  var AC = { username: "username", email: "email", tel: "phone", "current-password": "password",
    "new-password": "new-password", "one-time-code": "totp" };
  var EXCLUDE = /search|captcha|coupon|promo|zip|postal|card|cvv/;
  var SIGNUP = /sign ?up|register|create (an |your )?account|join/i;
  var FIELD = { INPUT: 1, TEXTAREA: 1, SELECT: 1 };

  function attr(el, n) { return el.getAttribute(n) || ""; }
  function text(n) { return n && n.textContent ? n.textContent.replace(/\s+/g, " ").trim() : ""; }
  function norm(s) {
    return String(s == null ? "" : s).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase()
      .replace(/[^a-z0-9]+/g, " ").trim();
  }

  // Invisible per 9.3: offsetParent null, visibility hidden, pointer-events none, zero size.
  function visible(el) {
    if (!el || !el.isConnected || el.offsetParent === null) return false;
    var cs = (el.ownerDocument.defaultView || global).getComputedStyle(el);
    if (cs.visibility === "hidden" || cs.pointerEvents === "none") return false;
    var r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  }

  // Every candidate field under root, descending into open shadow roots.
  function collect(root, out) {
    out = out || [];
    var i, list = root.querySelectorAll(SEL);
    for (i = 0; i < list.length; i++) if (!list[i].hasAttribute("data-veil-ignore")) out.push(list[i]);
    var all = root.querySelectorAll("*");
    for (i = 0; i < all.length; i++) if (all[i].shadowRoot) collect(all[i].shadowRoot, out);
    return out;
  }

  function labelText(el) {
    var t = [], i, root = el.getRootNode ? el.getRootNode() : el.ownerDocument;
    if (el.labels) for (i = 0; i < el.labels.length; i++) t.push(text(el.labels[i]));
    if (el.id && root.querySelectorAll) {
      var ls = root.querySelectorAll('label[for="' + el.id.replace(/["\\]/g, "\\$&") + '"]');
      for (i = 0; i < ls.length; i++) t.push(text(ls[i]));
    }
    var cl = el.closest("label");
    if (cl) t.push(text(cl));
    var p = el.previousSibling, n = 0;
    while (p && n++ < 3) { var s = text(p); if (s) { t.push(s.slice(-40)); break; } p = p.previousSibling; }
    return t.join(" ");
  }

  function bag(el) {
    var cls = typeof el.className === "string" ? el.className : "";
    return norm([attr(el, "type"), attr(el, "name"), attr(el, "id"), cls, attr(el, "placeholder"),
      attr(el, "title"), attr(el, "autocomplete"), attr(el, "aria-label"), labelText(el)].join(" "));
  }

  // The form, else the root (document or shadow root) the field lives in.
  function container(el) {
    return el.form || el.closest("form") || (el.getRootNode ? el.getRootNode() : el.ownerDocument);
  }
  function autocompleteOf(el) {
    var p = attr(el, "autocomplete").toLowerCase().trim().split(/\s+/);
    return p[p.length - 1];
  }
  function passwordCount(el) {
    var c = container(el), n = 0;
    var list = c.querySelectorAll ? c.querySelectorAll('input[type="password"]') : [];
    for (var i = 0; i < list.length; i++) if (visible(list[i])) n++;
    return n;
  }

  // email, phone, username, password, new-password, totp or null. First rule wins; the
  // exclusions run before the rule 3 bag tests so a zip code box is not a one-time code,
  // and the totp test (which needs maxlength or inputmode) runs before the email bag test
  // so "the code we emailed you" stays a code box.
  function classify(el) {
    if (!el || !FIELD[el.tagName]) return null;
    var type = attr(el, "type").toLowerCase() || "text", ac = autocompleteOf(el);
    if (AC[ac]) return AC[ac];
    var b = bag(el);
    if (type === "email") return "email";
    if (type === "tel") return "phone";
    if (type === "password") return passwordCount(el) >= 2 || /confirm|repeat|retype|new/.test(b) ? "new-password" : "password";
    if (EXCLUDE.test(b)) return null;
    if (el.tagName !== "INPUT") return null;
    var ml = parseInt(attr(el, "maxlength"), 10);
    if (/otp|onetime|code|2fa|mfa|verification|token|authenticator/.test(b) &&
      ((ml >= 4 && ml <= 8) || attr(el, "inputmode").toLowerCase() === "numeric")) return "totp";
    if (/e?mail/.test(b)) return "email";
    if (/phone|mobile|tel/.test(b)) return "phone";
    if (type === "text" && /user|login|nick|handle|account|member/.test(b)) return "username";
    return null;
  }

  // Visible classified fields under a container: [{el, kind}].
  function fieldsOf(c) {
    var els = collect(c), out = [];
    for (var i = 0; i < els.length; i++) {
      if (!visible(els[i])) continue;
      var k = classify(els[i]);
      if (k) out.push({ el: els[i], kind: k });
    }
    return out;
  }
  function scan(root) { return fieldsOf(root || global.document); }

  // signup, otp or login. Ties resolve to login: an explicit autocomplete=current-password
  // field keeps a form with sign-up wording as login.
  function formKind(fields, focusedKind, form) {
    if (focusedKind === "totp") return "otp";
    var np = 0, cp = 0, explicitCurrent = 0, idn = 0;
    for (var i = 0; i < fields.length; i++) {
      var k = fields[i].kind;
      if (k === "new-password") np++;
      else if (k === "password") { cp++; if (autocompleteOf(fields[i].el) === "current-password") explicitCurrent++; }
      else if (k === "email" || k === "phone" || k === "username") idn++;
    }
    if (np) return "signup";
    if (idn >= 2 && !cp) return "signup";
    if (!explicitCurrent && form && form.tagName === "FORM" && SIGNUP.test(text(form))) return "signup";
    return "login";
  }

  global.VeilDetect = { SELECTOR: SEL, visible: visible, collect: collect, bag: bag, classify: classify,
    container: container, fieldsOf: fieldsOf, scan: scan, formKind: formKind, autocompleteOf: autocompleteOf };
})(typeof window !== "undefined" ? window : this);
