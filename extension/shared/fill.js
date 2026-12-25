/* veil shared/fill.js: writes values so React style controlled inputs notice (SPEC 9.4).
   No extension APIs. Exposes window.VeilFill. */
(function (global) {
  "use strict";
  function setter(el) {
    var proto = el.tagName === "TEXTAREA" ? global.HTMLTextAreaElement.prototype :
      el.tagName === "SELECT" ? global.HTMLSelectElement.prototype : global.HTMLInputElement.prototype;
    var d = Object.getOwnPropertyDescriptor(proto, "value");
    return d && d.set ? d.set : null;
  }
  function fire(el, Ctor, type, init) {
    try { el.dispatchEvent(new Ctor(type, init)); } catch (e) { el.dispatchEvent(new Event(type, { bubbles: true })); }
  }
  function highlight(el) {
    var o = el.style.outline, oo = el.style.outlineOffset;
    el.style.outline = "2px solid #059669"; el.style.outlineOffset = "1px";
    setTimeout(function () { el.style.outline = o; el.style.outlineOffset = oo; }, 200);
  }
  // focus, keydown, keyup, prototype value setter, input, change, blur.
  function fill(el, value) {
    if (!el || value == null) return false;
    value = String(value);
    try { el.focus({ preventScroll: true }); } catch (e) {}
    fire(el, KeyboardEvent, "keydown", { bubbles: true, cancelable: true, key: "Unidentified" });
    fire(el, KeyboardEvent, "keyup", { bubbles: true, cancelable: true, key: "Unidentified" });
    var set = setter(el);
    if (set) set.call(el, value); else el.value = value;
    fire(el, InputEvent, "input", { bubbles: true, inputType: "insertText", data: value });
    fire(el, Event, "change", { bubbles: true });
    try { el.blur(); } catch (e) {}
    highlight(el);
    return true;
  }
  // Sequential fill with 20 ms between fields. pairs: [{el, value}]. Resolves when done.
  function fillAll(pairs) {
    return new Promise(function (done) {
      var i = 0;
      (function step() {
        if (i >= pairs.length) return done(pairs.length);
        var p = pairs[i++];
        fill(p.el, p.value);
        setTimeout(step, 20);
      })();
    });
  }
  global.VeilFill = { fill: fill, fillAll: fillAll, highlight: highlight };
})(typeof window !== "undefined" ? window : this);
