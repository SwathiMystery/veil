// Package ui holds the web UI (docs/SPEC.md section 11) and exports it as an
// embedded file system so the veil binary ships it. A go:embed pattern
// cannot reach a parent directory, which is why the embed lives here and
// not in internal/web. check.mjs is a development check and is left out;
// the size, CSP and hygiene gates also run under go test in internal/web.
package ui

import "embed"

// Files is the UI tree: index.html, app.js, app.css, views/, the bundled
// display font under fonts/ and favicon.svg.
//
//go:embed index.html app.js app.css views fonts favicon.svg
var Files embed.FS
