# testdata/extension

Fixture pages for the browser extension (docs/SPEC.md section 15). Each page states
the expected classification in its last paragraph. `go test ./extension/` loads
`shared/detect.js` and `shared/fill.js` into every page through headless Chrome when
`CHROME_BIN` points at a Chrome or Chromium binary, and skips otherwise.

| Page | Covers |
|---|---|
| `login.html` | plain email and password login, autosave bar on submit |
| `signup.html` | signup with username, email by placeholder, password and confirm password |
| `otp.html` | one-time code by `autocomplete` and by bag plus `maxlength` |
| `react.html` | React style controlled inputs with a value tracker; fills must reach component state |
| `cross-origin-iframe.html` and `iframe-login.html` | login form inside a frame from another host |
| `search-decoy.html` | search, promo and zip boxes that must be ignored next to a real login |
| `shadow.html` | login form inside an open shadow root |

Manual use: `python3 -m http.server 8000` in this directory, then open
`http://localhost:8000/<page>` with the extension loaded and paired. The cross-origin
page embeds `http://127.0.0.1:8000/iframe-login.html` on purpose.
