# veil browser extension

Manifest V3, vanilla JavaScript, no build step, under 120 KB in total (about 84 KB of
code and icons plus the 23 KB bundled display font, 107 KB together). Source in `extension/`. Chrome and Chromium based browsers in R1; Firefox packaging is R2
(`shim.js` and `background.scripts`).

## What it does

- Detects login, signup and one-time-code fields on every page and frame and shows
  a small dark "veil" pill with the mark inside the focused field (gradient on hover).
- Signup: "New identity for <site>" creates an identity on your server (masked email,
  username, password) and fills every field, including confirm-password boxes, in one
  pass.
- Login: "Fill <label>" for each identity that matches the site, "Fill code" when the
  identity has TOTP, and "New identity" at the bottom for misdetected signup forms.
- One-time code pages: "Fill code" (TOTP) and "Code from inbox" (4 to 8 digit codes
  received by the identity's alias in the last 15 minutes).
- Autosave bar after a submit whose username or password differ from what veil filled:
  "Save to <label>?" or "Save as new identity for <site>?". The offer survives the page
  navigation that follows a login (kept for two minutes in session storage, same site
  only).
- Popup (360 px wide, docs/DESIGN.md look): header with the mark, lock state pill and a
  settings button; "This site" with the host and match count; one card per matched
  identity with email, user, masked password, the live TOTP code with its countdown
  ring, a Copy button on each row and the gradient Fill login; "New identity for
  <site>"; "Codes that just arrived" (latest inbox messages for aliases on a backend
  with an inbox, a code found in the subject gets its own Copy button); "Turn off on
  this site", "Lock vault"; a footer with the paired server and Open veil.
- Keyboard: Ctrl+Shift+L (Command+Shift+L on Mac) fills, Ctrl+Shift+U (Command+Shift+U)
  creates a new identity for the focused form. Right click in any text field offers the
  same two actions. Change the keys at `chrome://extensions/shortcuts`.

## Install (unpacked)

1. Open `chrome://extensions`, enable Developer mode, press "Load unpacked" and pick the
   `extension/` directory.
2. Open the extension options (puzzle icon, veil, Options, or right click the icon).
3. In the veil dashboard open Settings, Extension, press "Pair a browser" and copy the
   nine digit code (valid five minutes).
4. Enter the server URL and the code, press "Save and pair". Chrome asks once for
   permission to talk to that origin; nothing else is requested. `http://` is accepted
   only for `127.0.0.1` and `localhost`.

The extension stores `{server, token, public_url, server_name}` in
`chrome.storage.local` under `veil`. Only `sw.js`, `popup.js` and `options.js` can read
it; content scripts never ask. The token is scope `ext` and bound to the extension's
origin at pairing, so it cannot be replayed from elsewhere.

## How trust works (SPEC section 2, A5 and A10)

- The service worker accepts a message only when `sender.id` is this extension's id.
- The host of a request is `new URL(sender.url).hostname`; the top-level host of the
  tab is recorded when the frameId 0 content script says hello. Host values inside a
  payload are ignored (the test suite checks this).
- Fill and create are refused with `cross_origin_frame` when the server reports
  `match.allowed=false` (the frame's eTLD+1 differs from the top page's), when the top
  frame is unknown, or when the requested identity does not match the frame's site.
  Only the popup may override, because the popup is trusted UI; an `override` flag sent
  by a content script is ignored.
- The inline button and the autosave bar live in one custom element with a random tag
  name and a closed shadow root. No `innerHTML`, no `window.postMessage`.
- Content scripts have no network access and no storage access. Every server call is a
  `fetch` from `sw.js` with `Authorization: Bearer <token>`.
- Permissions requested: `storage`, `activeTab`, `contextMenus`, plus the optional host
  permission for your server. Not requested: `tabs`, `webRequest`,
  `declarativeNetRequest`, `scripting`, `privacy`, `unlimitedStorage`, `alarms`.

## Server endpoints used

`POST /v1/pair` (pairing), `GET /v1/identities?host=&top_host=`, `POST /v1/identities`,
`PATCH /v1/identities/{id}`, `GET /v1/identities/{id}/fill`,
`GET /v1/identities/{id}/totp`, `GET /v1/identities/{id}/otp-codes`,
`GET /v1/identities/{id}/messages?limit=3`, `GET /v1/vault/status`,
`POST /v1/vault/unlock`, `POST /v1/vault/lock`. A `423` turns the popup into an Unlock
form; a `401` shows "Pair again".

## Troubleshooting

- "Not paired" in the inline menu: open the options page and pair.
- "Vault is locked": open the popup and unlock, or run `veil unlock` on the server.
- No button on a field: the field may be classified as something else (search, zip,
  coupon and card boxes are ignored on purpose) or the site is turned off (popup or
  options page). Fields in closed shadow roots cannot be seen.
- Button but nothing fills: look at the service worker console under
  `chrome://extensions` (Inspect views, service worker).

## Tests

`go test ./extension/` always checks the manifest, the size budget, plain punctuation
and that only `sw.js` touches storage, `fetch` and `Authorization`. With
`CHROME_BIN=/path/to/chrome` it also drives headless Chrome through the fixture pages
under `testdata/extension/` and runs `sw.js` against a mocked `chrome` API and server to
check the trust rules above.

```sh
CHROME_BIN="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" go test ./extension/
CHROME_BIN=/usr/bin/chromium go test ./extension/
```

## Manual checklist

Serve the fixtures with `python3 -m http.server 8000` inside `testdata/extension/`,
load the unpacked extension, and go through the list on a paired server.

Pairing
- [ ] Options page refuses `http://veil.example.com` with a message; accepts
      `http://127.0.0.1:8787` and any `https://` URL.
- [ ] Saving asks for the origin permission once; declining shows a message and does not
      store anything.
- [ ] A wrong code shows the server's message; after five wrong codes the code is burned
      and a new one is needed.
- [ ] After pairing the options page shows the server name, URL and vault state; the
      dashboard token list shows the new `ext` token with the browser name.
- [ ] Unpair removes the token from storage; the popup says "not paired".

423 unlock
- [ ] Lock the vault from the dashboard or `veil lock`. The inline menu says "Vault is
      locked. Unlock from the veil popup." and the popup shows the Unlock form.
- [ ] A wrong password shows "Wrong password"; the right one returns to the identity
      list without reopening the popup.
- [ ] After too many attempts the popup shows the Retry-After message.

Cross-origin refusal
- [ ] Open `http://localhost:8000/cross-origin-iframe.html`. Focus the username box
      inside the frame: the menu shows "Blocked: this frame belongs to another site."
- [ ] Open `http://localhost:8000/iframe-login.html` directly: filling works.
- [ ] From the popup on the cross-origin page, Fill for a localhost identity fills the
      focused frame (trusted override).

Detection and fill
- [ ] `login.html`: button on both fields, "Fill <label>" fills email and password with
      the 200 ms outline; the form's submit handler sees the values.
- [ ] `signup.html`: "New identity for localhost" is the first entry and fills
      username, email, password and confirm password; the new identity appears in the
      dashboard with sites `localhost`.
- [ ] `otp.html`: focus a code box, "Fill code" writes the TOTP, "Code from inbox" lists
      codes from mail received in the last 15 minutes or says none.
- [ ] `react.html`: after Fill both "state:" lines show the filled values. The "Naive
      fill" button shows what a plain assignment does (reverted).
- [ ] `search-decoy.html`: no button on the four header boxes; button on Member ID and
      Password.
- [ ] `shadow.html`: button appears for fields inside the shadow root and fill works.
- [ ] Ctrl+Shift+L on a page with exactly one match fills without opening the menu; with
      several it opens the menu. Ctrl+Shift+U creates and fills a new identity.
- [ ] Right click in a field: "Fill with veil" and "New veil identity for this site".

Autosave bar
- [ ] On `login.html`, type a username and password by hand and submit: the bar says
      "Save as new identity for localhost?" (no match) or "Save to <label>?" (one
      match). Save creates or updates the identity; Not now hides it and does not ask
      again for that submit.
- [ ] Fill an identity, change the password by hand, submit: "Save to <label>?" appears
      and Save pushes the old password onto the identity's history.
- [ ] Fill and submit unchanged: no bar.
- [ ] On a real site whose login navigates away, the bar appears on the landing page of
      the same site.

Popup
- [ ] Shows the current site, each match with Fill login and a Copy button per row (the
      code row only with TOTP, the pass row only with a password; the code counts down
      and refreshes itself), and the latest three inbox messages per alias on worker or
      native domains under "Codes that just arrived".
- [ ] "Turn off on this site" removes the inline button immediately on the open tab and
      lists the site on the options page; "Turn on" there restores it.
- [ ] The global switch on the options page turns the button off everywhere.
- [ ] Dashboard link opens `public_url`.
