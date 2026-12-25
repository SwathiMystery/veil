<p align="center">
  <img src="docs/assets/banner.svg" alt="veil: one identity per site, none of them yours" width="100%">
</p>

<div align="center">

# veil

### *Every signup gets its own email, username, password and 2FA. None of it is yours to leak.*

Open-source identity masking you host yourself. One 14 MB binary. Your domain. Your machine.

[![CI](https://github.com/SwathiMystery/veil/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/SwathiMystery/veil/actions/workflows/ci.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/SwathiMystery/veil?include_prereleases&sort=semver)](https://github.com/SwathiMystery/veil/releases)
[![Go](https://img.shields.io/badge/go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![Binary](https://img.shields.io/badge/binary-14%20MB%20static-2ea44f)](#footprint)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-alpha-orange)](#status)

[Try it in 60 seconds](#try-it-in-60-seconds) | [Why](#why-veil-exists) | [Tour](#a-tour) | [How it works](#how-it-works) | [Quick start](#quick-start-10-minutes) | [Security](#security-model) | [Who does this well?](#who-already-does-this-well) | [Roadmap](#roadmap)

</div>

---

## Try it in 60 seconds

```bash
git clone https://github.com/SwathiMystery/veil && cd veil
scripts/demo.sh
```

That builds the binary, starts a seeded instance at <http://127.0.0.1:8787> (master password `demo-master-password-1`) with eight identities, a full inbox and two senders waiting for approval. No domain, no account, no network needed. Press `Ctrl+C` or run the printed `kill` line when you are done.

<p align="center">
  <img src="docs/assets/new-identity.gif" alt="Creating an identity in veil: label, site, one click, alias plus username plus password" width="100%">
</p>

<p align="center"><sub>One click. A fresh alias on your domain, a username, a password. The real address never leaves the vault.</sub></p>

<p align="center">
  <a href="docs/veil-overview.pdf"><img src="docs/assets/deck-cover.png" alt="veil overview deck, eleven slides" width="640"></a><br>
  <sub>Prefer slides? <a href="docs/veil-overview.pdf">An eleven-slide overview deck</a> covers the problem, the product, the security model, who else does this and how to use it.</sub>
</p>

---

## Why veil exists

Every time you sign up for something you hand over the same email address and the same phone number. Then the list gets sold, breached or spammed, and there is no way to find out which signup leaked it and no way to turn only that one off.

The fix is well known: a different identity for every site. Hosted privacy subscriptions sell exactly that for about $15 a month, with your identities living on their servers. SimpleLogin and addy.io do the email half as a service. Password managers do the password half.

veil is the whole software half of that idea in one binary you run yourself:

| You get | What it means day to day |
|---|---|
| **An identity per site** | Label, sites, masked email, username, password with history, TOTP, notes, typed custom fields, favorites, a default, 30 day trash. |
| **Masked email on your own domain** | `void.herbs45@yourdomain.com` forwards to your real inbox. Turn it off, hold new senders for approval, or lock it, per alias. |
| **A private inbox** | Every forwarded mail is also kept, encrypted, so you can read it, extract the OTP code, or stop forwarding and still see what arrives. |
| **Reply as the alias** | Reply from Gmail to the reverse alias and the answer goes out signed from `void.herbs45@`, never from you. Or reply in the app. |
| **Sender approval and blocking** | A Requests queue for first-time senders on approval aliases. Approve once, block forever, and the aliases that mattered stay quiet. |
| **A browser extension** | Signup page: one click creates the identity and fills every field. Login page: fills username, password and the TOTP code. |
| **A CLI** | Everything above from a terminal, scripted or by hand, through the same API. |
| **A real vault** | Argon2id and XChaCha20-Poly1305 at rest, a 43 character recovery key, idle lock, and mail that keeps arriving while locked. |

No subscription. No account. No telemetry. MIT.

---

## Who already does this well?

Plenty of products, and most of them are worth the money if you want someone else to run things. Prices were read from each vendor's own pricing page on 25 Dec 2026, in US dollars; the few places where a page hides its prices are marked.

| Product | What you pay | What you get | Where your data lives |
|---|---|---|---|
| **Cloaked** | $14.99 a month, or $9.99 a month paid yearly ($119.99) | Unlimited email and phone aliases, a hosted inbox per identity, passwords and TOTP, extension and apps, data broker removal, VPN, $1M identity theft insurance | Cloaked's servers (US) |
| **SimpleLogin** (Proton) | Free for 10 aliases; Premium $4 a month or $36 a year | Unlimited aliases on shared or your own domains, reply from the alias, PGP, extension. Open source | Proton (Switzerland) |
| **addy.io** | Free; Lite $12 a year; Pro $4 a month or $36 a year | Same idea, cheaper; 50 to 200 replies a day, tracker stripping. Open source and self-hostable | One developer's servers (Netherlands) |
| **Firefox Relay** | 5 masks free; Premium about $0.99 a month yearly; email plus one phone mask $3.99 a month yearly (page is geo-gated, figures from Mozilla's own posts) | Email masks on mozmail.com, one US or Canadian phone number with monthly limits, built into Firefox | Mozilla (US) |
| **Apple Hide My Email** | Inside iCloud+ from $0.99 a month | Unlimited @icloud.com aliases offered in every signup field on Apple devices | Apple |
| **DuckDuckGo Email Protection** | Free | Unlimited @duck.com addresses with tracker stripping, no inbox, no custom domain | DuckDuckGo (US) |
| **Fastmail** | Masked Email in every plan; Individual about $5 a month paid yearly (page shows local currency) | Masked addresses inside a full hosted mailbox | Fastmail (US data centres) |
| **Proton Pass** | 10 aliases free; Plus $2.99 a month on promo or $35.88 a year | Aliases, passwords and TOTP in one vault; the alias backend is SimpleLogin | Proton (Switzerland) |
| **Bitwarden** | Free; Premium $19.80 a year | Passwords and TOTP; its generator mints aliases at SimpleLogin, addy.io, Relay, Fastmail, DuckDuckGo or Forward Email. Forwards nothing itself | Bitwarden cloud or your server |
| **IronVest** (ex Blur) | Plus $39.99 a year, Ultimate $99.99 a year (App Store; the website no longer lists prices) | Masked email, a masked phone number, masked cards | IronVest (US) |
| **MySudo** | SudoGo $1.99 a month to SudoMax $14.99 a month | A few whole personas, each with a phone number, an email and a virtual card. Personas, not one identity per site | Anonyome Labs (US) |
| **Forward Email** | Free forwarding on your own domain; $3 a month for a mailbox and sending | The closest commercial cousin of a self-hosted forwarder. Open source | Forward Email (US) or yours |
| Numbers and cards only | Privacy.com free for 12 cards a month; Hushed from $6.99 a month; Burner $7.99 a month | Virtual cards, or a second phone line | Each vendor |

### What veil does that most of them do not

- **It costs nothing, and stays that way.** MIT licensed. Your only bills are a domain you probably already own and, if you want the inbox reachable from anywhere, a $4 VPS. Even then it is less than one alias subscription, and it covers passwords and TOTP too.
- **One identity per site, not just an alias.** Alias, username, password, two-factor secret, notes and custom fields live in one record. Of the products above only Cloaked and Proton Pass bundle this; the alias services leave your passwords to another app.
- **Your domain, your machine.** If a vendor raises prices, gets acquired or shuts a product down, aliases on a shared domain die with it. Aliases on your own domain keep working, and the vault file is yours to back up.
- **A private inbox with forwarding you can switch off per alias.** Among the alias services only Cloaked, Fastmail and the paid Forward Email tier keep your mail; the rest forward and forget.
- **Reply from the mailbox you already use.** Reverse aliases let you answer from Gmail and arrive as the alias. SimpleLogin, addy.io and Relay have this; Cloaked does not.
- **Sender approval per alias**, so a new sender on a sensitive alias waits for your decision instead of reaching you.
- **A full HTTP API and a CLI in the same binary**, so a script can mint an identity, read the one-time code and move on.
- **Small.** 14 MB on disk, about 18 MB of memory, one SQLite file. No account anywhere.

### What they do that veil does not, in fairness

- **Real phone numbers** with calls and texts (Cloaked, Relay, MySudo, IronVest). veil's next release adds them through your own Twilio or Telnyx account; nothing in software gives you a number for free.
- **Data broker removal and identity theft insurance** (Cloaked). Those are services with people behind them, not code.
- **Shared domains with years of sender reputation and zero setup** (SimpleLogin, addy.io, DuckDuckGo, Apple). With veil you bring a domain and ten minutes.
- **Someone else carries the pager.** If your laptop is off in Cloudflare rules mode, mail still forwards, because Cloudflare does the forwarding. In worker or native mode, your server has to be up.

---

## A tour

### Identities

Every identity in one table: who it is for, the alias and its health, where mail goes, when something last arrived. Search by label, site or username. A default identity pinned on top for the quick copy.

<p align="center"><img src="docs/assets/identities.png" alt="Identities list" width="100%"></p>

### One identity, everything about it

Alias status, forwarding, policy, destination and counters. Username and password with history. A live TOTP code with its countdown. Notes and custom fields. Tabs for this alias's messages and contacts.

<p align="center"><img src="docs/assets/identity-detail.png" alt="Identity detail with alias controls, username, password and TOTP" width="100%"></p>

### The inbox

Every message that reached any alias, with its sender, the identity it belongs to, the DKIM result and its state. Read the text, open the HTML in a sandbox, download the raw message, forward it now, or reply from the alias.

<p align="center"><img src="docs/assets/inbox.png" alt="Inbox with a message open and a reply box sending from the alias" width="100%"></p>

### Requests and settings

<table>
<tr>
<td width="50%"><img src="docs/assets/requests.png" alt="Requests queue with approve and block per sender"></td>
<td width="50%"><img src="docs/assets/settings-domains.png" alt="Domains settings with backend, DNS status and catch-all"></td>
</tr>
<tr>
<td><sub>First-time senders on approval aliases wait here. Approve releases the held mail; Block discards it.</sub></td>
<td><sub>Domains, destinations, delivery, defaults, extension pairing, import, audit and a built-in doctor.</sub></td>
</tr>
</table>

### Light mode and phones

Dark is the default. Light follows your system setting. The same screens work at phone width, so a bookmark on your home screen is the mobile app.

<table>
<tr>
<td width="62%"><img src="docs/assets/identities-light.png" alt="Identities screen in light mode"></td>
<td width="19%"><img src="docs/assets/phone-identities.png" alt="Identities on a phone"></td>
<td width="19%"><img src="docs/assets/phone-inbox.png" alt="A message open on a phone"></td>
</tr>
</table>

### The command line

```console
$ veil identity new spotify.com --label Spotify
id:            usftremxfiuaxahgahwoef7zje
label:         Spotify
sites:         spotify.com
email:         salad.opera99@demo.veil.test
alias status:  active
alias policy:  unrestricted
forwarding:    yes
username:      gladmouth43
password:      ^A#e.NFn3iHX}b.1[,t+

$ veil inbox ls --unread
ID                             RECEIVED          IDENTITY  FROM           SUBJECT                                STATUS
kejezi42wkooikyvybrhtbshgy  N  2026-12-25 10:18  LinkedIn  Outreach Team  Scale your pipeline 10x                held
45b2bjuy5yrgfgu7k6htcfah5e  N  2026-12-25 10:18  LinkedIn  Priya N.       Quick question about your background   held
2qcdil26tzjpuzjyr2je3bjpva  N  2026-12-25 10:18  Airbnb    Airbnb         Your reservation is confirmed          stored
gwnwtwdmwdxmrcx7szwtbfe7ku  N  2026-12-25 10:18  Amazon    Amazon.com     Your order has shipped                 stored

$ veil requests
CONTACT ID                  FROM                            ALIAS                         HELD  LATEST SUBJECT
6zhu7yzxolalu7g4vlyaelx6ku  recruiter@talent-reach.example  cloth.talon93@demo.veil.test  1     Quick question about your background
4la4tyljfg6fxqw5y2acdd7vvi  growth@coldmail.example         cloth.talon93@demo.veil.test  1     Scale your pipeline 10x

$ veil requests approve 6zhu7yzxolalu7g4vlyaelx6ku

$ veil identity totp gyqivx3rqyg3nadhssazfph4jm
223082  (3 s left)
```

Every route in the API has a CLI command. See [docs/CLI.md](docs/CLI.md).

---

## How it works

```
   browser / extension / CLI
            |  https, cookie or scoped bearer token
            v
   +--------------------------- veil (one process, one SQLite file) ---------------------------+
   |  vault (Argon2id, XChaCha20)   identities   generators   TOTP   policy   outbox   jobs    |
   +--------------------------------------------------------------------------------------------+
      ^                       ^                         ^                         |
      | Cloudflare Email      | SMTP port 25            | Cloudflare Email        | outbound relay
      | Routing rules         | (veil's own listener)   | Worker (40 lines, HMAC) | (your provider)
      |                       |                         |                         v
   mail for your aliases arrives through whichever backend the domain uses        your real inbox
```

Pick a backend per domain. You can mix them.

| Mode | Needs | Gives | Setup time |
|---|---|---|---|
| **Cloudflare rules** | A domain on Cloudflare, an API token | Aliases forwarded by Cloudflare. Works on a laptop behind NAT, no public URL, no port 25. | 10 minutes |
| **Cloudflare worker** | The above plus a public HTTPS URL (VPS or Cloudflare Tunnel) | Everything: inbox, sender policy, reverse aliases, unlimited aliases. | 20 minutes |
| **Native SMTP** | A public IP with port 25, MX, SPF, DKIM, DMARC records | Everything, with no third party in the path. | an afternoon |

### Reply from your own mailbox

Forwarded mail arrives in your inbox *From* a reverse alias such as `ra+k7m2p9qx@yourdomain.com`. Hit reply like any other mail. veil receives it, checks that it really came from you (envelope sender and From must be a verified destination and the message must carry an aligned DKIM signature that covers the reverse alias), rebuilds it from scratch with the alias as the sender, signs it and sends it. The site sees `void.herbs45@yourdomain.com` and nothing else. It is what makes the alias feel like a real address.

### The vault, honestly

veil encrypts everything about you at rest under a master password and holds the key in memory while unlocked. It is **not** zero knowledge: the server has to hand plaintext to the extension and read inbound mail to apply policy. That is the same boundary every hosted alias inbox has. What a stolen copy of the database yields is written down, adversary by adversary, in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## How to use it

### If you just want fewer leaks

**On a laptop, in ten minutes.** This is the path most people should start with. You need a domain on Cloudflare (any domain, even one you already own) and either Go 1.26 or a [release binary](https://github.com/SwathiMystery/veil/releases).

```bash
git clone https://github.com/SwathiMystery/veil && cd veil
make build
./dist/veil init --data ~/.veil --recovery-kit ~/veil-recovery-kit.txt
./dist/veil serve --data ~/.veil &
./dist/veil secret set cf_api_token          # token with Zone Read, Email Routing Rules Edit, Email Routing Addresses Edit
./dist/veil dest add email you@gmail.com     # click Cloudflare's verification mail
./dist/veil domain add example.com --backend cloudflare_rules
./dist/veil identity new shop.example --label "Some shop"
```

The server starts locked; the first command that needs the vault asks for the master password once. The last line prints an alias such as `quiet.harbor42@example.com`, a username and a password. Mail to the alias lands in your Gmail. The web UI is at <http://127.0.0.1:8787>. Full walkthrough: [docs/SETUP_10_MIN.md](docs/SETUP_10_MIN.md).

**Add the browser extension.** Open `chrome://extensions`, turn on Developer mode, choose Load unpacked and pick the `extension/` folder. In veil go to Settings, then Extension and tokens, then Pair a browser, and type the nine-digit code into the extension's options page. From then on signup pages get a "New identity for this site" button and login pages fill themselves. Details: [docs/EXTENSION.md](docs/EXTENSION.md).

**Want the inbox, sender approval and replies too?** Put veil on a small VPS (or behind a Cloudflare Tunnel on the laptop) and switch the domain to worker mode. Cloudflare still receives the mail; a 40-line Email Worker hands it to veil. Twenty minutes: [docs/SETUP_CLOUDFLARE.md](docs/SETUP_CLOUDFLARE.md). Docker, Compose, systemd and Caddy files are in [deploy/](deploy/).

**Want nobody else in the path?** Point your domain's MX at veil's own SMTP listener. You need a public IP with port 25 and the usual DNS records, which veil prints for you and checks. [docs/SETUP_SMTP.md](docs/SETUP_SMTP.md).

**Already have a password manager?** Export a Bitwarden CSV (or any CSV with a header row) and import it from Settings. Every row becomes an identity; you can add aliases to them later.

**Bring your phone.** The web UI is responsive, so a bookmark on your phone's home screen is the mobile app. Phone number masking itself is on the roadmap.

### If you are a developer

**Everything is an API.** Every screen in the UI is a JSON call under `/v1`, documented route by route in [docs/API.md](docs/API.md). Create a token once and script the rest:

```bash
veil token new --name ci --scope cli             # prints a bearer token once
export TOKEN=veil_...

# a fresh identity for a host, with an alias, a username and a password
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"host":"shop.example","want":["email","username","password"]}' \
  http://127.0.0.1:8787/v1/identities

# what the extension would fill on that site
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8787/v1/identities?host=shop.example"

# the current two-factor code for an identity, and the unread inbox
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/v1/identities/<id>/totp
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8787/v1/messages?unread=1"
```

**Or use the CLI as the SDK.** Every `ls` and `show` command takes `--json` and prints the raw API response, so shell pipelines work: `veil --json identity ls | jq '.items[].alias.address'`. Exit codes are stable (0 ok, 1 error, 2 usage, 3 locked without a terminal, 4 server unreachable). [docs/CLI.md](docs/CLI.md).

**Feed it mail from anywhere.** The Cloudflare ingress is a plain HTTPS endpoint: POST the raw message to `/ingress/cloudflare` with an HMAC over the timestamp, envelope and body hash, and veil runs its normal pipeline. Anything that can make an HTTP request (a Postfix pipe, a Lambda, another mail provider's webhook) can be a mail source.

**Extend it in Go.** A mail backend is one interface (`internal/backend`); the Cloudflare and native implementations are the examples. An import format is a column map in `internal/importer`. Routes register themselves per file in `internal/httpapi`, so a new area never touches the server. The full design is in [docs/SPEC.md](docs/SPEC.md); the shared contracts are in [docs/CONTRACTS.md](docs/CONTRACTS.md).

**Test in seconds.** `make test` runs the unit suites with the race detector, `make smoke` boots a real binary and walks the API, SMTP, CLI and UI, and `scripts/demo.sh` gives you a seeded instance to click around in.

---

## Security model

- **Master password, never stored.** Argon2id (64 MiB, t=3 by default; floor 19 MiB, t=2; bounded above) then HKDF wraps a random vault key. A 43 character recovery key wraps the same key; recovery rotates everything and revokes every session and token.
- **Three classes of encrypted columns.** V: everything about you, readable only while unlocked. M: mail subjects and bodies, sealed to an X25519 key so they can be written while locked and read only when unlocked. S: operational secrets (Cloudflare token, relay password, DKIM keys) under a key file outside the database, so forwarding keeps working while locked.
- **Plaintext by necessity, and documented.** Alias, destination and contact addresses, Message-IDs, counters, timestamps, audit log. A copy of `veil.db` alone reveals routing metadata, not vault contents or mail.
- **Every ciphertext is bound to its table, row and column.** `PRAGMA secure_delete`, key zeroing on lock, `RLIMIT_CORE=0`.
- **Web UI.** SameSite=Strict cookie plus Sec-Fetch-Site, Origin and a custom header on every mutation. Strict CSP, no inline script. Mail HTML only inside a sandboxed iframe on a separate route with a short-lived token.
- **Extension.** Tokens are scoped and origin bound. The content script never holds one. Fills are refused across origins. Pairing codes burn after five attempts.
- **Mail.** 550 at RCPT for unknown and deleted aliases (no backscatter). Reverse alias replies relay only after the five-rule check above. Ingress webhooks are HMAC signed with a 300 second window and 24 hour dedupe. Rate limits on everything that can be brute forced, behind a process-wide Argon2 semaphore.
- **Limits.** A compromised machine while unlocked sees everything. A device key for headless unlock makes the data directory sufficient to read the vault. Inbound mail is read in clear to apply policy.

Full adversary table: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Report vulnerabilities per [SECURITY.md](SECURITY.md).

---

## Footprint

Measured 25 Dec 2026 by `scripts/smoke.sh` (macOS 15, arm64, Go 1.26.12, `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w"`):

| Measure | Value | Gate |
|---|---|---|
| Stripped static binary, UI embedded | 14.0 MB | under 20 MB |
| Idle RSS after unlock, one domain, identities and mail loaded | 18 MB (17.0 to 18.8 across runs) | under 50 MB |
| Go source, excluding tests and wordlists | 37,868 lines (plus 23,643 lines of tests) | |
| JavaScript, web UI and extension, no framework, no build step | 3,655 lines | |
| `ui/` (index.html, app.js, app.css, 8 views, favicon, bundled display font) | 220 KB | under 224 KB, checked by `ui/check.mjs` and `go test ./internal/web/` |
| `extension/` (MV3, icons and bundled display font included) | 107 KB | under 120 KB, checked by `go test ./extension/` |
| Direct dependencies | 8 | each justified in [docs/SPEC.md](docs/SPEC.md) section 12 |

Both headline numbers are CI gates: `scripts/smoke.sh` fails above 20 MB of binary or 50 MB of idle RSS, so this table cannot drift without the build going red.

---

## Architecture

```
cmd/veil/            one binary: serve, init, and every CLI command
internal/
  crypto, vault      Argon2id + HKDF + XChaCha20-Poly1305, key classes V / M / S, lock state
  identity, gen,     identities, custom fields, history; passwords, passphrases (EFF lists),
  totp               usernames, alias local parts; RFC 6238
  alias              statuses, policy matrix, reverse alias and VERP tokens
  mail/              pipeline, policy, forward and reply builders, DKIM verify and sign,
    ingress/         SMTP listener (go-smtp) and the Cloudflare worker endpoint
    egress/          relay sender, outbox with backoff, bounce correlation
  backend/           Cloudflare Email Routing (rules and worker modes), native DNS and DKIM
  auth, ratelimit    sessions, scoped tokens, pairing, CSRF, limiters
  httpapi            net/http ServeMux, one file per area, exact shapes from the spec
  store              SQLite (modernc, pure Go), migrations, query files
  cli                HTTP client for the API plus offline init, backup, restore, doctor
ui/                  vanilla HTML, CSS, JS; embedded into the binary
extension/           MV3, vanilla JS, under 120 KB
deploy/              Dockerfile (distroless), compose, systemd, Caddy, Cloudflare worker
docs/                SPEC.md (the full design), THREAT_MODEL.md, setup guides, API, CLI
```

Direct dependencies: `modernc.org/sqlite`, `golang.org/x/{crypto,net,term}`, and emersion's `go-smtp`, `go-sasl`, `go-message`, `go-msgauth`. No web framework, no ORM, no JS bundler, no SDKs.

```bash
make build        # dist/veil, static, stripped
make test         # go test -race ./...
make smoke        # end to end: init, serve, API, SMTP, CLI, web UI, size and RSS gates
make punct-check  # plain punctuation gate across UI, extension, docs and Go strings
```

---

## Status

**Alpha, first public release.** Everything in the tour above works today and is covered by unit, end-to-end and smoke tests, including the full forward and reverse-alias reply round trip against in-process SMTP, DKIM and Cloudflare stubs.

What has not been done yet: a walkthrough against a live Cloudflare zone and a live relay provider (the code paths are tested against faithful fakes only). Treat the first real-world setup as the moment you will find the rough edges, and please open an issue when you do.

## Roadmap

- **R2**: masked phone numbers through your own Twilio or Telnyx account (SMS and MMS relay, press-1 call screening, voicemail), SMTP submission on 587 so any mail client can send as an alias, direct port 25 egress, share links, more import formats (1Password, Chrome, LastPass), SPF-aligned reply authorization, Firefox packaging, Have I Been Pwned checks per alias, a data broker opt-out checklist generator.
- **R3**: SimpleLogin and addy.io passthrough backends and API emulation (so Bitwarden and the SimpleLogin extension work against veil), WebAuthn PRF unlock, multi-user instances.
- **Never**: VPN, identity theft insurance, eSIM, virtual card issuance, dark web monitoring, AI assistants, native mobile apps. Services, not software.

The full design, including everything deferred, is in [docs/SPEC.md](docs/SPEC.md). What this release includes and excludes is in [docs/SCOPE_R1.md](docs/SCOPE_R1.md).

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first: the spec is the contract, every change ships with tests, and user-facing copy uses plain punctuation.

A note on the name: this repository shares its working name with [cougz/veil](https://github.com/cougz/veil), an unrelated Cloudflare Workers alias project. Nothing here depends on the name except one token prefix and one header prefix.

## License

MIT, see [LICENSE](LICENSE). Third party notices, including the EFF wordlists (CC BY 3.0), are in [NOTICE](NOTICE).
