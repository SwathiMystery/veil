/* veil shim.js: browser/chrome alias (Firefox packaging is R2). */
if (typeof browser === "undefined" && typeof chrome !== "undefined") { var browser = chrome; }
if (typeof chrome === "undefined" && typeof browser !== "undefined") { var chrome = browser; }
