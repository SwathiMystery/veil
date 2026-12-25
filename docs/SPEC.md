# veil spec

Working name: veil. Repo `~/repos/veil`, module `github.com/SwathiMystery/veil`, MIT. Status of the repo today: `go.mod` (go 1.26.0, every dependency marked indirect, google/uuid pinned), `go.sum`, `LICENSE`, `.gitignore`, no code, no commits. First commit of the build sets `go 1.25` in go.mod, removes google/uuid, and makes the direct dependencies direct (section 12).

Name collision: cougz/veil is an active MIT Cloudflare Workers email alias project with the same purpose. veil stays the working name per the lead. README states the relationship in one sentence. A distinct public name is chosen before the first tag; nothing in this spec depends on the name except the `veil_` token prefix, the `X-Veil-*` headers and the `/v1` paths, which are all one constant each.

Release plan used throughout this document:
- R1 (the MVP, sections 1 to 15 describe it unless marked otherwise): vault, identities, generators, TOTP, custom fields, three email backends (Cloudflare rules, Cloudflare worker, native SMTP), full inbound pipeline, reverse aliases, SMTP submission, egress with outbox, web UI, MV3 extension, CLI, import/export, deploy files, docs.
- R2: phone aliases (Twilio, then Telnyx), share links, categories, SPF opt-in for reply authorization, Postfix LMTP mode, QR enrollment for TOTP, Firefox packaging, HIBP checks, PGP to destination, broker opt-out checklist generator.
- R3: SimpleLogin and addy.io passthrough backends, SimpleLogin API emulation, phone routing-number pool, WebAuthn PRF unlock, multi-user instances.

## 1. Positioning (what hosted identity-masking services do, what veil does and deliberately does not)

What the hosted identity-masking subscriptions sell (from the research): a per-site Identity that bundles a masked email, a masked VoIP phone number, a username, a password, a TOTP secret, notes and typed custom fields; an app-hosted inbox for every identity with per-identity toggles for forwarding email, texts and calls to a verified personal address or phone; a per-identity contact policy (unrestricted, request approval, blocked) that applies to new senders only; in-app compose and reply that always appear to come from the alias; mute, ignore, block, 30-day soft delete; a browser extension that generates an identity on signup pages and autofills on login pages; CSV import; share links; and, as subscription services, data broker removal, dark web monitoring, identity theft insurance, VPN, eSIM numbers, a charge card and an AI assistant. Priced from about $15 a month. Zero-knowledge client-side vault (Argon2id, Curve25519, XSalsa20-Poly1305, 43-character recovery key).

What veil is: one static Go binary a person runs on their laptop or VPS that gives them the software half of that list.

- Identity as the top-level object: label, site list, username, password with last-5 history, TOTP, notes, custom fields (text, note, address, date, url, sensitive flag), favorite, one pinned default identity, 30-day soft delete with Trash and restore. Every field independently generatable.
- Email alias per identity on the user's own domain, through one of three backends behind one interface: Cloudflare Email Routing rules (no inbound path, no public URL, no port 25; the 10-minute laptop setup), Cloudflare Email Routing catch-all plus a 40-line Email Worker shim that posts raw mail to veil (full inbox, policy, reverse alias; needs a public HTTPS URL or a Cloudflare Tunnel), or a native go-smtp listener (no third party at all; needs MX, port 25, DNS records). Backends can be mixed per domain.
- Full inbound pipeline shared by the worker and native backends: per-alias policy (unrestricted, approval, locked), per-contact approve and block, a Requests queue of held mail, forwarding toggle per alias with mail kept in a sealed local inbox when forwarding is off, verified destinations, counters.
- Reverse aliases: forwarded mail arrives From `ra+<token>@domain` so a reply from the user's own Gmail goes back out DKIM-signed from the alias. The hosted services do not offer this; every open-source alias tool does. In-app reply and compose as the alias also exist. SMTP submission on 587 lets any mail client send as an alias.
- Vault encrypted at rest under a master password (Argon2id, XChaCha20-Poly1305, random vault key, 43-character recovery key, optional device key for headless servers). Honest boundary: this is server-side encryption at rest on a machine the user owns, not browser end-to-end encryption. The process holds the vault key while unlocked because it must hand plaintext to the extension and must read mail to apply policy. Section 2 states exactly what a stolen database yields.
- MV3 vanilla-JS browser extension (under 120 KB, no build step) paired to the server with a one-time code: one click "New identity for this site", login autofill, TOTP fill, OTP codes from the alias inbox, autosave prompt, popup with copy buttons.
- CLI subcommands in the same binary, talking to the running server over HTTP with a token file written by `veil init`.
- Phone aliases (R2) through the user's own Twilio or Telnyx account: SMS and MMS relay with a prefix, voice bridging with a press-1 screen, voicemail, lock, approve, block. Optional, costs money, VoIP numbers are rejected by many banks; the docs say so.

What veil deliberately does not do, because these are services or regulated products rather than software: data broker removal automation (R2 ships a checklist generator with prefilled letters and a status ledger, nothing more), VPN, identity theft insurance, eSIM, virtual cards (no issuance; at most a BYO Privacy.com adapter later, off by default), dark web or SSN monitoring beyond bring-your-own-key HIBP, AI assistants, automatic credential rotation, call screening with an LLM, native mobile apps (the web UI is responsive), Email Guard style Gmail scanning. It also does not pretend to be zero-knowledge.

Targets, measured in CI: stripped static binary under 20 MB; idle RSS under 50 MB with the vault unlocked and one domain configured; Docker image from `gcr.io/distroless/static:nonroot`; zero third-party credentials needed to start the binary and reach the setup screen; 10 minutes from download to a working alias in Cloudflare rules mode.

## 2. Threat model

Assets, ranked:
1. Vault secrets: passwords, TOTP secrets, usernames, notes, custom fields, labels, site lists, password history.
2. The alias inbox. Every alias is a password-reset channel for a downstream account, so reading inbound mail or redirecting forwarding equals account takeover elsewhere.
3. The right to send as an alias (impersonation of the user toward the sites they signed up on, plus domain reputation).
4. The routing table: alias to destination mapping reveals the real address and which aliases belong together.
5. Operational credentials: Cloudflare API token, relay SMTP password, DKIM private keys, worker HMAC secrets, Twilio or Telnyx secrets, extension and CLI tokens.
6. Availability of forwarding (a lost OTP mail matters).

Key classes referenced below (defined in section 4): V = under the vault key, readable only while unlocked; M = sealed to the mailbox public key, writable any time, readable only while unlocked; S = under the service key file, readable while locked; P = plaintext.

| Adversary | Gets | Does not get | Controls |
|---|---|---|---|
| A1 Offline copy of `veil.db` only (backup, stolen disk, dump) | alias, destination and contact addresses, Message-IDs, counters, timestamps, audit log, Cloudflare rule ids | vault fields (V), message subjects and bodies (M), operational credentials (S) | Argon2id 64 MiB t=3 with floor 19 MiB t=2, random salt, random VK, AAD binds every ciphertext to table, row and column, `PRAGMA secure_delete`, docs recommend full-disk encryption |
| A2 Offline copy of `veil.db` plus `service.key` | A1 plus operational credentials: can send through the relay, edit Cloudflare rules, read queued outbound bytes | vault (V), stored mail (M) | service.key lives outside the DB and can be supplied by env or Docker secret instead; `veil secret rotate-service-key` (offline, server stopped) re-encrypts every S row under a new key and replaces the file |
| A3 Offline copy of `veil.db` plus `device.key` (only exists if the user enabled headless unlock) | everything | nothing | documented as equivalent to leaving the vault unlocked on that machine; disable with `veil device-key disable`; recommended only on servers where the extension must survive restarts |
| A4 Network MITM | nothing | cookies, tokens, passwords | `veil serve` refuses a non-loopback listen without TLS unless `--insecure`; HSTS; Secure cookies; extension refuses `http://` except 127.0.0.1 and localhost |
| A5 Malicious website visited with the extension installed | nothing | fill data for other hosts, the bearer token | content script has no token and no network access; service worker derives the frame host from `sender.url` and the top host from its own frameId 0 registry, never from the payload; fill refused when the frame's eTLD+1 differs from the top frame's; `sender.id` check; no `window.postMessage` handling; randomized tag name with closed shadow root |
| A6 Cross-site attacker against the web UI (CSRF, clickjacking, XSS) | nothing | state changes, secrets | SameSite=Strict cookie plus `Sec-Fetch-Site` check plus `Origin` equality plus mandatory `X-Veil-Request: 1` header on every cookie-authenticated mutation; no CORS headers; CSP `default-src 'self'` with no inline script; `frame-ancestors 'none'`; mail HTML rendered only inside `<iframe sandbox>` pointing at a separate route with its own restrictive CSP and a short-lived view token |
| A7 Someone who learns a reverse alias (CC leak, quoted thread) | can mail the reverse alias | relaying as the alias | reply relayed only when MAIL FROM and the single header From equal a verified destination AND veil's own DKIM verification passes with `d=` aligned to that domain AND caps allow; 96-bit token; rejections audit-logged and surfaced as a system message |
| A8 Someone who learns an alias address (spammer) | can send to it | reaching the user when policy says hold or block | per-alias policy, per-contact block, per-alias inbound rate limit, disabled and deleted states, 550 at RCPT for unknown and deleted (no backscatter) |
| A9 Malicious MIME | parser bugs | code execution, header injection | go-message with 25 MiB cap, 10 recipients, 200 header lines max, CR/LF stripped from every user-supplied header value on compose, attachments served with `Content-Disposition: attachment` and `nosniff`, no server-side HTML rewriting |
| A10 Malware on the user's machine holding the extension token | fill data while unlocked | master password, locked data | same class as any password manager; tokens are scoped (ext cannot touch destinations, domains, settings or export), origin-bound, listed with last-used and revocable; fills audit-logged |
| A11 Root on the server while running | everything while unlocked; routing, S-class credentials and plaintext of mail in transit while locked | vault contents while locked (unless device.key is enabled) | documented limit of the model; idle lock; UID 65532; read-only rootfs; distroless; unlock and recover endpoints restrictable to CIDRs |
| A12 Provider (Cloudflare, relay, Twilio) | mail or SMS in transit | forged webhooks | HMAC-SHA256 over timestamp, envelope and body hash with a 300 s window and 24 h dedupe on `/ingress/cloudflare`; Twilio HMAC-SHA1 signature; Telnyx Ed25519 signature |
| A13 Online brute force of master password, recovery key, pairing code, verification code | attempts | success | process-wide Argon2 semaphore of 1 with a queue of 4 then 503; per-IP and global sliding windows; exponential delay after 5 failures; recovery 5 per hour global; codes burned after 5 attempts; uniform error bodies; constant-time compares |
| A14 First-run takeover of a fresh public instance | nothing | the vault | `/v1/setup` accepts requests only from loopback or with the one-time setup token printed by `veil serve` |

Non-goals: a compromised client OS or browser; the operator (it is the user's machine); end-to-end encryption of mail at ingress (the server must read mail to apply policy, the same boundary every hosted alias inbox has); hiding alias and destination metadata from someone holding the DB; spam filtering beyond authentication results and policy.

## 3. Architecture (components + data flow, text diagrams)

One process, `veil serve`, one data directory (default `./data`, Docker `/data`): `veil.db` (SQLite, WAL, 0600), `service.key` (32 bytes, 0600, created by `veil init`), optional `device.key` (32 bytes, 0600), `cli.token` (0600, a `cli`-scope token written by `veil init`), `acme/` cache. Optional flat config file `veil.toml` beside the binary or at `--config`.

```
                         +------------------------------ veil (one process) ------------------------------+
  browser  --https cookie-->  httpapi  ---> auth ---> vault (VK in RAM while unlocked)                   |
  extension --https bearer-->  httpapi  ---> identity / alias / totp / gen                                |
  CLI  -------https bearer-->  httpapi                                                                     |
                                   |                                                                       |
                                   v                                                                       |
                                 store (SQLite WAL)  <--- jobs (ticker: outbox, cf_sync, verify_poll,     |
                                   ^                        purge, held expiry, dedupe sweep, dns check)  |
                                   |                                                                       |
  Cloudflare Email Worker --POST raw + HMAC--> ingress/cloudflare \                                        |
  remote MTA ----------------SMTP :25--------> ingress/smtp        >--> mail.Pipeline --> outbox --> egress |
  mail client --------------SMTP :587--------> ingress/submission /        (policy, store M,       (relay |
  Twilio/Telnyx (R2) --signed webhooks------> hooks/phone                   forward, reply)         direct)|
                                                                                                           |
  Cloudflare REST API  <--- backend/cloudflare (rules, catch_all, addresses)  <--- jobs.cf_sync            |
                         +---------------------------------------------------------------------------------+
```

Process model: one `net/http` server on `listen` (default `127.0.0.1:8787`). TLS from `tls_cert`/`tls_key` or `acme_host` (x/crypto/acme/autocert). Optional go-smtp listener on `smtp_listen` (for example `:2525`, mapped from 25 by Docker or granted `CAP_NET_BIND_SERVICE`) and optional submission listener on `submission_listen` (`:587`). One ticker goroutine (every 30 s) drains the `job` and `outbox` tables. One outbox sender goroutine. The vault state is process-global.

Deployment modes per domain (a user can mix):

| Mode | Needs | Gives | Lacks |
|---|---|---|---|
| `cloudflare_rules` | domain on Cloudflare with Email Routing enabled, API token, verified destination | aliases forwarded by Cloudflare, no public URL, no port 25, works behind NAT | inbox, policy, reverse alias, 200 rules per zone, 200 destinations per account, inbound rejected by Cloudflare when the sender fails its own DMARC |
| `cloudflare_worker` | the above plus a public HTTPS URL for veil (VPS or Cloudflare Tunnel) and the shipped worker deployed with wrangler | everything: inbox, policy, reverse alias, unlimited aliases | relies on Cloudflare as MX |
| `native_smtp` | public IP with inbound 25, MX, SPF, DKIM, DMARC, ideally PTR | everything with no third party | ops burden, port 25 availability |

Egress (shared by all modes for compose, reply and forwarding in worker and native modes): `relay` (authenticated SMTP to any provider that may send for the domain) or `direct` (MX lookup, port 25, DKIM signed). Rules mode needs no egress unless the user wants to compose from an alias.

Key flows:

Inbound (worker or native): recipient resolved (550 for unknown or deleted at RCPT on SMTP) -> raw read up to 25 MiB -> veil runs DKIM verification itself -> loop guard -> pipeline: contact upsert, policy, store subject/snippet/raw as M-class, commit -> 250 to the sender -> if forward allowed, build the forwarded message (From rewritten to the contact's reverse alias, Reply-To rewritten, DKIM signed, VERP MAIL FROM) into the outbox as S-class -> sender goroutine delivers.

Reply from Gmail: user replies to `ra+<token>@domain` -> arrives at veil (worker or native) -> authorization: exactly one From mailbox, MAIL FROM and From equal a verified destination, veil's DKIM verification passes with `d=` aligned to that destination's domain, contact not blocked, alias active, caps -> message rebuilt from scratch with From = alias, To = contact, scrubbed headers and body, DKIM signed -> outbox -> sent. Failure: 550 at DATA on the native path when MAIL FROM is a destination (so the real owner sees a bounce), otherwise 250 and discard; audit log entry; system message in the inbox.

New identity from the extension: signup form detected -> button -> service worker `POST /v1/identities {host, want:["email","username","password"]}` -> server computes eTLD+1, creates identity, alias (provisioned on the backend or queued in `job` on failure), username, password, encrypts, returns plaintext once -> content script fills all fields in one pass -> on submit the autosave bar offers `PATCH` with what was actually submitted.

Unlock: `POST /v1/auth/login {password}` -> Argon2 under the semaphore -> HKDF -> open `vk_wrapped` -> open `mailbox_priv_enc` -> build the site index from decrypted `sites_enc` -> sweep M-class identity rows written while locked to V -> session cookie -> idle timer.

Startup: open DB, run migrations, load `service.key`, if `device.key` exists and `vk_wrapped_device` is set then unlock immediately, else start locked (forwarding, policy and Cloudflare sync keep working; identity reads return 423 until someone unlocks from the UI, the extension popup or `veil unlock`).

## 4. Crypto and session model (exact primitives, key hierarchy, unlock flow, extension token)

Primitives: `golang.org/x/crypto/argon2` (Argon2id), stdlib `crypto/hkdf` (HKDF-SHA256, Go 1.24+), `golang.org/x/crypto/chacha20poly1305.NewX` (XChaCha20-Poly1305, 24-byte nonce), stdlib `crypto/ecdh.X25519()`, `crypto/sha256`, `crypto/hmac`, `crypto/rand`, `crypto/subtle`, `crypto/rsa` (DKIM keys). Nothing else.

### 4.1 Keys

- Master password: user memory. Never stored, never logged, never sent anywhere but `/v1/auth/login`, `/v1/vault/unlock`, `/v1/vault/password`, `/v1/export`, `/v1/vault/recovery-key/rotate`, `/v1/vault/device-key`.
- `KEK = HKDF-SHA256(ikm = Argon2id(password, kdf_salt[16], mem_kib, time, par, 32), salt = kdf_salt, info = "veil/kek/v1", 32)`. Defaults `mem_kib = 65536, time = 3, par = 1`. Bounds enforced on write and on the setup benchmark: `19456 <= mem_kib <= 1048576`, `2 <= time <= 10`, `1 <= par <= 4`. Parameters are stored in the `vault` row and may be raised or lowered at the next password change.
- `VK` (vault key): 32 random bytes generated once at `veil init`. `vault.vk_wrapped = AEAD(KEK, nonce, VK, aad = "veil:vault:1:vk:v1")`. A successful open is the password check; there is no separate verifier.
- `RK` (recovery key): 32 random bytes shown once as 43-character unpadded base64url, displayed in groups of 8-8-8-8-8-3 and accepted with any spacing or hyphens. `vault.vk_wrapped_recovery = AEAD(HKDF(RK, salt = nil, info = "veil/recovery/v1"), nonce, VK, aad = "veil:vault:1:recovery:v1")`. Single use: recovery rotates RK.
- `DK` (device key, optional): 32 random bytes in `data/device.key` (0600). `vault.vk_wrapped_device = AEAD(DK, nonce, VK, aad = "veil:vault:1:device:v1")`. Enabled and disabled through `POST /v1/vault/device-key` (master password required) or `veil device-key enable|disable`.
- `MK` (mailbox key): X25519 keypair generated at init. `vault.mailbox_pub` plaintext; `vault.mailbox_priv_enc` V-class.
- `SK` (service key): 32 random bytes in `data/service.key` (0600) or env `VEIL_SERVICE_KEY` (base64, takes precedence; for Docker secrets). Created by `veil init`. Encrypts operational secrets that must be usable while locked: Cloudflare API token, relay password, worker HMAC secrets, DKIM private keys, alias display names used by the reply builder, queued outbound bytes, Twilio auth token (R2). Also the HMAC key for low-entropy codes.
- `RecordKey = HKDF-SHA256(VK, salt = nil, info = "veil/records/v1", 32)`. V-class rows use RecordKey; VK itself is used only for `mailbox_priv_enc` wrapping and is otherwise never an AEAD key.

Why three classes and not fewer: V protects everything about the person; M lets mail arrive while the vault is locked yet keeps it unreadable from a DB copy; S lets routing and sending work while locked without putting those credentials in the DB in the clear. Queued outbound bytes are S-class because they must be sent while locked; their exposure equals mail in transit, which the server must read anyway, and they are nulled on completion.

### 4.2 Blob format

One BLOB per encrypted column:

```
byte 0        class: 0x01 = V (XChaCha20-Poly1305 under RecordKey)
                     0x02 = M (sealed to MK: ephemeral X25519 pub (32) || nonce (24) || ct+tag)
                     0x03 = S (XChaCha20-Poly1305 under SK)
bytes 1..24   nonce (V and S)
rest          ciphertext || 16-byte tag
AAD           "veil:" + table + ":" + row_id + ":" + column + ":v1"
```

Sealing (M): `shared = X25519(eph_priv, mailbox_pub)`, `key = HKDF-SHA256(shared, salt = eph_pub || mailbox_pub, info = "veil/seal/v1", 32)`, random 24-byte nonce, AEAD with the same AAD. Row ids are generated before insert (section 5) so AAD is available at write time. Ciphertexts cannot be moved between rows or columns; a tag failure is logged at warn with table and row id and returned as `ErrTamper`.

Writers use V when unlocked and M when locked for columns marked `[V/M]`; readers accept both. At unlock, a sweep re-encrypts M-class rows in `identity` and `contact` to V. `message` and `message_blob` rows stay M forever (one X25519 per read is cheap).

### 4.3 Lock state machine

```go
type State struct {
    locked         bool
    recordKey      []byte            // zeroed on Lock
    mailboxPriv    []byte            // zeroed on Lock
    siteIndex      map[string][]string // eTLD+1 -> identity ids, rebuilt at unlock, updated on identity write
    unlockedAt     time.Time
    lastSecretUse  time.Time
}
```

- `Unlock(password)`: acquire the Argon2 semaphore (capacity 1, waiting queue 4, otherwise return `503 Retry-After: 5`); derive KEK; open `vk_wrapped`; derive RecordKey; open `mailbox_priv_enc`; build `siteIndex`; run the M to V sweep in a background goroutine; start the idle timer; `debug.FreeOSMemory()`.
- `UnlockWithDevice()`: same without Argon2, using `device.key`.
- `Lock()`: zero `recordKey` and `mailboxPriv` with a loop over the slice, drop `siteIndex`, cancel the timer. Called on idle (`idle_lock_seconds` since `lastSecretUse`), on SIGTERM, SIGINT, SIGHUP, on `POST /v1/vault/lock`, and on `veil lock`.
- Defaults: `idle_lock_seconds = 0` (never) when `device.key` is enabled, else `43200` (12 hours). Range 60 to 604800 or 0. The extension popup offers Unlock whenever it receives 423, so a locked server is a one-field inconvenience, not a dead loop.
- Memory hygiene: Go cannot guarantee no copies survive GC. veil zeroes what it holds, sets `RLIMIT_CORE = 0` on Linux through `x/sys/unix`, and says so in THREAT_MODEL.md. Swap encryption is the operator's job.
- While locked: every route marked U returns `423 Locked {"error":{"code":"vault_locked"}}`. Alias, contact, destination, domain management, Requests approve/block, Cloudflare sync, all ingress, outbox delivery, DKIM signing and reply relaying keep working (they use P and S data only).

### 4.4 Password change, recovery, export

- Password change: derive the old KEK, open `vk_wrapped`, derive the new KEK with a new salt (and optionally new Argon2 params), re-wrap VK. No record is touched. `vault.password_changed_at` updated.
- Recovery: open `vk_wrapped_recovery` with the supplied RK, set the new password as above, generate a new RK, re-wrap, return the new RK once. Rate limit 5 per hour process-wide, CIDR-gated by `unlock_from` if set.
- Export: `POST /v1/export {password, format}` re-derives KEK and opens `vk_wrapped` before dumping; a hijacked session or token cannot dump the vault.

### 4.5 Sessions and CSRF (web UI)

- `POST /v1/auth/login {password}` runs Unlock when locked (or verifies the password by opening `vk_wrapped` when already unlocked), then creates a session: 32 random bytes, base64url, cookie `veil_s`, `HttpOnly`, `Secure` unless the listen address is loopback over http, `SameSite=Strict`, `Path=/`, 7-day absolute, 24-hour idle. DB stores `sha256(token)`.
- Every cookie-authenticated request with a method other than GET, HEAD, OPTIONS must carry `X-Veil-Request: 1`, must have `Sec-Fetch-Site` absent or in `{same-origin, none}`, and when `Origin` is present it must equal the origin of `public_url` (or of the request `Host` when `public_url` is unset). Failure is `403 csrf`.
- No `Access-Control-*` headers anywhere. The extension does not need them (host permission), the UI is same-origin.
- Security headers on every response: `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Strict-Transport-Security: max-age=31536000` when TLS. The `/view/*` routes carry their own CSP (section 7.9).
- Setup gate: `POST /v1/setup` is accepted only while `vault` has no row, and only when the remote address is loopback or the body carries `setup_token` equal to the 32-character token `veil serve` prints at startup (or `VEIL_SETUP_TOKEN` env). The token is in memory only and dies when setup completes.
- `unlock_from` (config, optional list of CIDRs): when set, `/v1/auth/login`, `/v1/vault/unlock`, `/v1/vault/recover` and `/v1/setup` return 403 from other addresses.

### 4.6 Bearer tokens, pairing, scopes (extension and CLI)

- Token format: `veil_<prefix8>_<secret43>` where prefix8 is 8 base64url chars and secret43 is 32 random bytes base64url. DB stores `prefix`, `sha256(full token)`. Lookup by prefix, then `subtle.ConstantTimeCompare` on the hash. Shown once.
- Scopes: `ext` and `cli` (R1), `smtp` (submission password). Route tables in section 6 mark which scopes may call each route. `ext` may read and write identities, generate, fill, TOTP, OTP codes, recent messages for an identity, vault status, unlock and lock, settings read. `ext` may not touch destinations, domains, tokens, secrets, settings write, export, outbox, or message deletion. `cli` may call every route a section 10 command uses, including domains, contacts, requests, messages, tokens, import and export; `POST /v1/vault/password`, `POST /v1/vault/device-key` and `POST /v1/export` re-check the master password server side, so a stolen cli token cannot do them alone. Only `DELETE /v1/identities/{id}?purge=1` is session only.
- Origin binding: at `POST /v1/pair` the server records the request's `Origin` header into `api_token.origin` (for Chrome `chrome-extension://<id>`, Firefox `moz-extension://<uuid>`). On every bearer request, if `api_token.origin` is set, the `Origin` header must equal it; `cli` tokens have `origin NULL` and requests carrying any `Origin` header are refused. Bearer requests skip the CSRF checks (the credential is not ambient).
- Pairing: `POST /v1/pairing` (session or cli token) creates a 9-digit code `xxx-xxx-xxx`, valid 5 minutes, stored as `HMAC-SHA256(SK, digits)`. `POST /v1/pair {code, name}` (public) returns `201 {token, server_name, public_url}` with scope `ext`; the code is burned on success or after 5 wrong attempts; 10 pairing attempts per hour per IP.
- `last_used_at` updated at most once per minute. 20 failed bearer authentications per minute per IP returns 429.
- Low-entropy codes (pairing codes, 6-digit destination codes, SMS PIN in R2) are stored as `HMAC-SHA256(SK, code)` and checked under their attempt limits only.

### 4.7 Rate limits (package `ratelimit`)

In-memory sliding windows keyed by string plus a persistent `rate_counter` table for limits that must survive restarts. Exceeding returns 429 with `Retry-After` (HTTP), 450 4.7.1 (SMTP RCPT) or 421 (SMTP connection).

| Key | Limit |
|---|---|
| login/unlock per IP | 10 per 15 min, then delay 2^n s capped at 300 s |
| login/unlock global | 30 per 15 min |
| recover global | 5 per hour |
| setup | 10 attempts total then the token is regenerated |
| pair per IP | 10 per hour; 5 attempts per code |
| bearer failures per IP | 20 per minute |
| destination code sends per address | 3 per hour; 5 attempts per code |
| SMTP connections per IP | 10 concurrent, 60 per minute |
| inbound per alias | 200 per hour (persistent) |
| outbound per alias | 50 per day (persistent) |
| outbound global | 500 per day (persistent) |
| bounces per domain | 200 per hour |
| reply refusal notices per contact | 3 per hour (refusals of a verified destination are always surfaced) |
| catch-all auto-create per domain | 20 per hour (persistent) |
| hooks | never per IP; per alias and per domain after signature verification |

### 4.8 TLS rule

`veil serve` exits with an error when `listen` is not a loopback address and neither `tls_cert`/`tls_key` nor `acme_host` is set, unless `--insecure` is passed (intended for a reverse proxy on the same host). With `--insecure`, cookies are still marked Secure when `public_url` is https and `trust_proxy` is true (X-Forwarded-Proto honored only then).

## 5. Data model (SQLite DDL, mark encrypted columns)

`modernc.org/sqlite`. Open with `_pragma=journal_mode(WAL)`, `_pragma=foreign_keys(ON)`, `_pragma=secure_delete(ON)`, `_pragma=busy_timeout(5000)`, `_pragma=synchronous(NORMAL)`. One `*sql.DB` with `SetMaxOpenConns(1)` for writes is not used; instead a single connection pool with `BEGIN IMMEDIATE` for write transactions and short transactions. Migrations are embedded SQL files `internal/store/migrations/0001_init.sql`, `0002_phone.sql` (R2), applied by `PRAGMA user_version`. File mode 0600.

Ids: 16 random bytes rendered as 26 lowercase base32 characters (RFC 4648 alphabet lowercased, no padding) by `ids.New()`. Timestamps: INTEGER unix seconds. Column suffix `_enc` = V or M as noted, `_senc` = S. Everything without a suffix is P (plaintext) and the reason is given.

```sql
-- 0001_init.sql

CREATE TABLE meta (
  key   TEXT PRIMARY KEY,          -- 'instance_id', 'created_at', 'public_host'
  value TEXT NOT NULL
);

CREATE TABLE vault (
  id                   INTEGER PRIMARY KEY CHECK (id = 1),
  kdf                  TEXT NOT NULL DEFAULT 'argon2id',
  kdf_mem_kib          INTEGER NOT NULL,
  kdf_time             INTEGER NOT NULL,
  kdf_par              INTEGER NOT NULL,
  kdf_salt             BLOB NOT NULL,                 -- 16 bytes
  vk_wrapped           BLOB NOT NULL,                 -- VK under KEK
  vk_wrapped_recovery  BLOB NOT NULL,                 -- VK under HKDF(RK)
  vk_wrapped_device    BLOB,                          -- VK under device.key, NULL when disabled
  mailbox_pub          BLOB NOT NULL,                 -- 32 bytes, P
  mailbox_priv_enc     BLOB NOT NULL,                 -- [V]
  created_at           INTEGER NOT NULL,
  password_changed_at  INTEGER NOT NULL,
  recovery_rotated_at  INTEGER NOT NULL
);

CREATE TABLE setting (                                -- non-secret preferences, P
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
-- keys: idle_lock_seconds, default_domain_id, default_destination_id, default_policy,
-- default_forward, default_alias_format, default_keep_copy, password_length, password_symbols,
-- display_name_mode ('sender_at'|'plain'), banner_enabled, reverse_alias_include_sender,
-- egress_mode ('relay'|'direct'|'none'), relay_host, relay_port, relay_username,
-- relay_tls ('starttls'|'implicit'), relay_signs ('0'|'1'), cf_account_id, cf_authserv_id

CREATE TABLE secret (                                 -- operational secrets, [S]
  key        TEXT PRIMARY KEY,                        -- 'cf_api_token', 'relay_password', 'twilio_auth_token'
  value_senc BLOB NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE session (
  id           TEXT PRIMARY KEY,
  token_hash   BLOB NOT NULL UNIQUE,                  -- sha256
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  ip           TEXT,
  user_agent   TEXT
);

CREATE TABLE api_token (
  id           TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  prefix       TEXT NOT NULL UNIQUE,                  -- 8 chars
  token_hash   BLOB NOT NULL UNIQUE,                  -- sha256 of full token
  scope        TEXT NOT NULL CHECK (scope IN ('ext','cli','smtp')),
  origin       TEXT,                                  -- chrome-extension://..., NULL for cli/smtp
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER,
  expires_at   INTEGER,
  revoked_at   INTEGER
);

CREATE TABLE pairing_code (
  id         TEXT PRIMARY KEY,
  code_hmac  BLOB NOT NULL,                           -- HMAC-SHA256(SK, digits)
  name_hint  TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts   INTEGER NOT NULL DEFAULT 0,
  used_at    INTEGER
);

CREATE TABLE identity (
  id                   TEXT PRIMARY KEY,
  label_enc            BLOB NOT NULL,                 -- [V/M]
  sites_enc            BLOB NOT NULL,                 -- [V/M] JSON array of hostnames as entered
  username_enc         BLOB,                          -- [V]
  password_enc         BLOB,                          -- [V]
  password_history_enc BLOB,                          -- [V] JSON [{"p":"...","replaced_at":123}] newest first, max 5
  totp_enc             BLOB,                          -- [V] otpauth:// URI
  notes_enc            BLOB,                          -- [V]
  favorite             INTEGER NOT NULL DEFAULT 0,
  is_default           INTEGER NOT NULL DEFAULT 0,
  created_at           INTEGER NOT NULL,
  updated_at           INTEGER NOT NULL,
  deleted_at           INTEGER,
  purge_after          INTEGER
);
CREATE UNIQUE INDEX identity_default ON identity(is_default) WHERE is_default = 1;
CREATE INDEX identity_deleted ON identity(deleted_at);

CREATE TABLE custom_field (
  id          TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  position    INTEGER NOT NULL DEFAULT 0,
  kind        TEXT NOT NULL CHECK (kind IN ('text','note','address','date','url')),
  label_enc   BLOB NOT NULL,                          -- [V]
  value_enc   BLOB NOT NULL,                          -- [V] dates stored as YYYY-MM-DD text
  sensitive   INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);

CREATE TABLE domain (
  id                 TEXT PRIMARY KEY,
  name               TEXT NOT NULL UNIQUE,            -- lowercase, P (routing)
  reply_domain       TEXT NOT NULL,                   -- default = name, P
  backend            TEXT NOT NULL CHECK (backend IN ('cloudflare_rules','cloudflare_worker','native_smtp')),
  catch_all          TEXT NOT NULL DEFAULT 'reject' CHECK (catch_all IN ('reject','auto_create')),
  catch_all_regex    TEXT,                            -- optional RE2 allow-list on local part
  cf_zone_id         TEXT,
  worker_secret_senc BLOB,                            -- [S] 32 bytes, HMAC key for /ingress/cloudflare
  dkim_selector      TEXT,                            -- 'veil1', 'veil2', ...
  dkim_priv_senc     BLOB,                            -- [S] PKCS#1 DER RSA-2048
  dkim_pub_txt       TEXT,                            -- the TXT record value, P
  dns_ok             INTEGER NOT NULL DEFAULT 0,
  dns_checked_at     INTEGER,
  cf_rules_count     INTEGER NOT NULL DEFAULT 0,
  created_at         INTEGER NOT NULL,
  reconciled_at      INTEGER
);

CREATE TABLE destination (
  id                  TEXT PRIMARY KEY,
  kind                TEXT NOT NULL CHECK (kind IN ('email','phone')),
  address             TEXT NOT NULL UNIQUE,           -- lowercase email or E.164, P (forwarding target)
  verified_at         INTEGER,                        -- veil's own proof (code) or Cloudflare's
  verify_code_hmac    BLOB,                           -- HMAC-SHA256(SK, 6 digits)
  verify_expires_at   INTEGER,
  verify_attempts     INTEGER NOT NULL DEFAULT 0,
  cf_address_id       TEXT,
  cf_verified_at      INTEGER,                        -- required before a Cloudflare rule may target it
  cf_poll_until       INTEGER,                        -- stop polling after 24 h
  is_default          INTEGER NOT NULL DEFAULT 0,
  hard_bounces        INTEGER NOT NULL DEFAULT 0,
  unhealthy_at        INTEGER,
  created_at          INTEGER NOT NULL
);

CREATE TABLE alias (
  id               TEXT PRIMARY KEY,
  identity_id      TEXT NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  domain_id        TEXT NOT NULL REFERENCES domain(id),
  local_part       TEXT NOT NULL,                     -- P
  address          TEXT NOT NULL UNIQUE,              -- local_part@domain lowercase, P (routing key)
  format           TEXT NOT NULL CHECK (format IN ('words','site','chars','uuid','custom')),
  status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','deleted')),
  policy           TEXT NOT NULL DEFAULT 'unrestricted' CHECK (policy IN ('unrestricted','approval','locked')),
  forward          INTEGER NOT NULL DEFAULT 1,        -- 0 = keep in inbox only (forwarding off)
  keep_copy        INTEGER NOT NULL DEFAULT 1,        -- 0 = store only until forwarded
  allow_extensions INTEGER NOT NULL DEFAULT 1,        -- accept local+anything@
  destination_id   TEXT NOT NULL REFERENCES destination(id),  -- resolved at creation, never implicit
  from_name_senc   BLOB,                              -- [S] display name for outbound From
  cf_rule_id       TEXT,
  backend_synced_at INTEGER,
  backend_error    TEXT,
  n_forwarded      INTEGER NOT NULL DEFAULT 0,
  n_blocked        INTEGER NOT NULL DEFAULT 0,
  n_held           INTEGER NOT NULL DEFAULT 0,
  n_replied        INTEGER NOT NULL DEFAULT 0,
  n_sent           INTEGER NOT NULL DEFAULT 0,
  last_inbound_at  INTEGER,
  last_outbound_at INTEGER,
  created_at       INTEGER NOT NULL,
  updated_at       INTEGER NOT NULL,
  deleted_at       INTEGER,
  purge_after      INTEGER
);
CREATE UNIQUE INDEX alias_domain_local ON alias(domain_id, local_part);
CREATE INDEX alias_identity ON alias(identity_id);

CREATE TABLE burned_address (                         -- local parts that may never be reissued, P
  address   TEXT PRIMARY KEY,
  burned_at INTEGER NOT NULL
);

CREATE TABLE contact (
  id               TEXT PRIMARY KEY,
  alias_id         TEXT NOT NULL REFERENCES alias(id) ON DELETE CASCADE,
  address          TEXT NOT NULL,                     -- lowercase external address, P (reply routing)
  name_enc         BLOB,                              -- [M/V]
  reverse_token    TEXT NOT NULL UNIQUE,              -- 20 chars lowercase base32 of 12 random bytes, P
  status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','blocked')),
  n_in             INTEGER NOT NULL DEFAULT 0,
  n_out            INTEGER NOT NULL DEFAULT 0,
  first_seen_at    INTEGER NOT NULL,
  last_inbound_at  INTEGER,
  last_outbound_at INTEGER,
  UNIQUE (alias_id, address)
);

CREATE TABLE message (
  id              TEXT PRIMARY KEY,
  alias_id        TEXT REFERENCES alias(id) ON DELETE CASCADE,
  contact_id      TEXT REFERENCES contact(id) ON DELETE SET NULL,
  phone_number_id TEXT,                               -- R2, FK added in 0002
  channel         TEXT NOT NULL CHECK (channel IN ('email','sms','mms','call','voicemail','system')),
  direction       TEXT NOT NULL CHECK (direction IN ('in','out')),
  status          TEXT NOT NULL CHECK (status IN ('held','stored','forwarded','discarded','queued','sent','failed','bounced')),
  subject_enc     BLOB,                               -- [M]
  snippet_enc     BLOB,                               -- [M] first 200 chars of text
  message_id_hdr  TEXT,                               -- P, threading
  in_reply_to     TEXT,                               -- P
  size            INTEGER NOT NULL DEFAULT 0,
  has_attachments INTEGER NOT NULL DEFAULT 0,
  read            INTEGER NOT NULL DEFAULT 0,
  auth_results    TEXT,                               -- P, e.g. 'dkim=pass d=example.com; dmarc=pass'
  source          TEXT NOT NULL,                      -- 'smtp','cloudflare','submission','app','twilio','telnyx','system'
  provider_id     TEXT,                               -- MessageSid etc.
  received_at     INTEGER NOT NULL,
  forwarded_at    INTEGER,
  held_until      INTEGER,                            -- held messages expire 14 days after receipt
  error           TEXT
);
CREATE INDEX message_alias_time ON message(alias_id, received_at DESC);
CREATE INDEX message_status ON message(status);
CREATE INDEX message_time ON message(received_at DESC);

CREATE TABLE message_blob (
  message_id TEXT PRIMARY KEY REFERENCES message(id) ON DELETE CASCADE,
  raw_enc    BLOB NOT NULL                            -- [M] full RFC 5322 bytes or media
);

CREATE TABLE outbox (
  id              TEXT PRIMARY KEY,                   -- also the VERP token: b+<id>@domain
  message_id      TEXT REFERENCES message(id) ON DELETE SET NULL,
  alias_id        TEXT REFERENCES alias(id) ON DELETE SET NULL,
  destination_id  TEXT REFERENCES destination(id) ON DELETE SET NULL,   -- set for forwards
  kind            TEXT NOT NULL CHECK (kind IN ('forward','reply','send','verify','system')),
  envelope_from   TEXT NOT NULL,
  envelope_to     TEXT NOT NULL,                      -- JSON array
  raw_senc        BLOB,                               -- [S] built message; set NULL when done
  attempts        INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  last_error      TEXT,
  status          TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','sending','sent','failed','bounced')),
  created_at      INTEGER NOT NULL,
  done_at         INTEGER
);
CREATE INDEX outbox_due ON outbox(status, next_attempt_at);

CREATE TABLE job (                                    -- durable retry queue for provider calls
  id         TEXT PRIMARY KEY,
  kind       TEXT NOT NULL,                           -- 'cf_sync_alias','cf_verify_poll','cf_reconcile','purge','dns_check','held_expire'
  payload    TEXT NOT NULL,                           -- JSON, never secrets
  run_at     INTEGER NOT NULL,
  attempts   INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  done_at    INTEGER
);
CREATE INDEX job_due ON job(done_at, run_at);

CREATE TABLE ingress_dedupe (
  hash    BLOB PRIMARY KEY,                           -- sha256(raw)
  seen_at INTEGER NOT NULL
);

CREATE TABLE rate_counter (
  key          TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count        INTEGER NOT NULL,
  PRIMARY KEY (key, window_start)
);

CREATE TABLE import_upload (                          -- staged CSV between preview and commit
  id         TEXT PRIMARY KEY,
  data_enc   BLOB NOT NULL,                           -- [V]
  created_at INTEGER NOT NULL
);

CREATE TABLE audit_log (
  id     INTEGER PRIMARY KEY AUTOINCREMENT,
  at     INTEGER NOT NULL,
  actor  TEXT NOT NULL,                               -- 'session:<id8>','token:<prefix>','system','smtp:<ip>','cf','cli'
  event  TEXT NOT NULL,                               -- 'login_ok','login_fail','unlock','lock','fill','reply_rejected','identity_create',...
  detail TEXT                                         -- never secrets; addresses as first 6 chars of sha256 plus domain
);
```

```sql
-- 0002_phone.sql (R2)

CREATE TABLE phone_number (
  id                TEXT PRIMARY KEY,
  identity_id       TEXT REFERENCES identity(id) ON DELETE SET NULL,
  provider          TEXT NOT NULL CHECK (provider IN ('twilio','telnyx')),
  e164              TEXT NOT NULL UNIQUE,             -- P
  provider_sid      TEXT NOT NULL,
  caps              TEXT NOT NULL,                    -- JSON {"voice":1,"sms":1,"mms":1}
  status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','deleted')),
  locked            INTEGER NOT NULL DEFAULT 0,
  forward_calls     INTEGER NOT NULL DEFAULT 1,
  forward_sms       INTEGER NOT NULL DEFAULT 1,
  destination_id    TEXT REFERENCES destination(id),  -- verified phone destination
  spoken_label_senc BLOB,                             -- [S] text read by the whisper prompt
  last_contact_id   TEXT,
  last_activity_at  INTEGER,
  created_at        INTEGER NOT NULL,
  deleted_at        INTEGER,
  released_at       INTEGER
);

CREATE TABLE phone_contact (
  id               TEXT PRIMARY KEY,
  phone_number_id  TEXT NOT NULL REFERENCES phone_number(id) ON DELETE CASCADE,
  e164             TEXT NOT NULL,                     -- P
  name_enc         BLOB,                              -- [M/V]
  status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','blocked')),
  routing_e164     TEXT,                              -- R3 pool
  n_in             INTEGER NOT NULL DEFAULT 0,
  n_out            INTEGER NOT NULL DEFAULT 0,
  first_seen_at    INTEGER NOT NULL,
  last_seen_at     INTEGER,
  UNIQUE (phone_number_id, e164)
);
-- secret keys added: 'twilio_account_sid' (P in setting), 'twilio_auth_token' [S], 'telnyx_api_key' [S],
-- 'telnyx_public_key' (P in setting), 'sms_pin_hmac' [S]
```

Encryption summary: every identity and custom field value [V] (label and sites [V/M] because catch-all may create them while locked); subjects, snippets, raw bodies, media [M]; contact names [M/V]; operational secrets, worker secrets, DKIM private keys, alias display names, queued outbound bytes [S]; everything that routes mail (alias, destination, contact addresses, reverse tokens, Message-IDs, counters, timestamps, statuses) is plaintext by necessity and listed as such in THREAT_MODEL.md.

Jobs (every 30 s): `outbox` delivery; `job` rows due; `cf_verify_poll` every 60 s per pending destination until `cf_poll_until`; `held_expire` discards messages with `status='held' AND held_until < now`; `purge` deletes identities and aliases with `purge_after < now` (inserting `burned_address` first); session, pairing code, verification code and `ingress_dedupe` expiry; `dns_check` daily per domain; `PRAGMA optimize` nightly.

## 6. HTTP API (every route: method, path, auth, request, response)

Conventions: JSON bodies and responses under `/v1`; `net/http` method patterns (Go 1.22+). Errors: `{"error":{"code":"<snake_case>","message":"<plain sentence>"}}`. Codes: 400 `bad_request`, 401 `unauthenticated`, 403 `forbidden` or `csrf` or `scope` or `origin`, 404 `not_found`, 409 `conflict`, 422 `invalid` with `fields` map, 423 `vault_locked`, 429 `rate_limited` with `Retry-After`, 503 `busy`. Lists accept `?limit=` (default 50, max 200) and `?cursor=` (opaque) and return `{"items":[...],"next_cursor":"..."}`.

Auth legend: P = public (own protection stated), S = session cookie (CSRF checks on mutations), E = bearer scope `ext`, C = bearer scope `cli`, U = requires the vault unlocked (423 otherwise). `S|C` means session or cli token.

### Setup, auth, vault

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/health | P | | `{"ok":true,"version":"1.0.0"}` and nothing else |
| GET /v1/setup | P | | `{"initialized":bool,"needs_token":bool}` |
| POST /v1/setup | P, loopback or setup_token | `{"password","kdf":{"mem_kib","time"}?,"setup_token"?}` | `201 {"recovery_key":"43 chars"}`; 409 if initialized |
| POST /v1/auth/login | P, rate limited, unlock_from | `{"password"}` | `200 {"expires_at"}` + Set-Cookie; unlocks vault |
| POST /v1/auth/logout | S | | 204 |
| GET /v1/auth/session | S,E,C | | `{"authenticated":true,"kind":"session"\|"token","scope","locked","idle_lock_seconds","public_url","version","instance_id"}` |
| GET /v1/vault/status | S,E,C | | `{"initialized","locked","unlocked_since","lock_at","device_key":bool}` |
| POST /v1/vault/unlock | S,E,C, rate limited | `{"password"}` | 204 |
| POST /v1/vault/lock | S,E,C | | 204 |
| POST /v1/vault/password | S,C,U | `{"current_password","new_password","kdf"?}` | 204 |
| POST /v1/vault/recovery-key/rotate | S,U | `{"password"}` | `{"recovery_key"}` |
| POST /v1/vault/recover | P, 5/hour, unlock_from | `{"recovery_key","new_password"}` | `{"recovery_key"}` (new) |
| POST /v1/vault/device-key | S,C,U | `{"password","enable":bool}` | 204; writes or deletes `device.key` |

### Pairing and tokens

| Method and path | Auth | Request | Response |
|---|---|---|---|
| POST /v1/pairing | S,C | `{"name"?}` | `201 {"code":"123-456-789","expires_at"}` |
| POST /v1/pair | P, 10/hour/IP | `{"code","name"}` | `201 {"token","server_name","public_url"}`; 400 after 5 bad attempts |
| GET /v1/tokens | S,C | | `[{"id","name","prefix","scope","origin","created_at","last_used_at","expires_at"}]` |
| POST /v1/tokens | S,C | `{"name","scope":"cli"\|"smtp","expires_in_seconds"?}` | `201 {"token"}` |
| DELETE /v1/tokens/{id} | S,C | | 204 (sets revoked_at) |
| GET /v1/sessions | S | | list; DELETE /v1/sessions/{id} 204 |

### Identities

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/identities | S,E,C,U | `?q=&host=&top_host=&favorite=&deleted=0\|1&limit&cursor` | items `{"id","label","sites":[],"favorite","is_default","has_password","has_totp","username","alias":{"id","address","status","policy","forward","domain_backend"}\|null,"phone":null\|{...},"created_at","updated_at","deleted_at","match":{"allowed":bool,"reason":""}}`. `host` is normalized to eTLD+1 server side and matched against the site index; `match.allowed=false` with `reason:"cross_origin_frame"` when eTLD+1(host) != eTLD+1(top_host) |
| POST /v1/identities | S,E,C,U | `{"label"?,"host"?,"sites"?:[],"want":["email","username","password"],"domain_id"?,"alias_format"?,"destination_id"?,"password_options"?}` | `201` full identity (below) including plaintext generated values; 409 `destination_unverified` or `no_domain` |
| GET /v1/identities/{id} | S,E,C,U | | `{"id","label","sites","username","password","totp":{"uri","issuer","digits","period","algorithm"}\|null,"notes","favorite","is_default","alias":{...},"fields":[{"id","kind","label","value","sensitive","position"}],"password_history":[{"password","replaced_at"}],"created_at","updated_at","deleted_at"}` |
| PATCH /v1/identities/{id} | S,E,C,U | any of `label, sites, username, password, notes, favorite, is_default` | full identity; password change pushes the old value onto history (max 5) and updates the site index when sites change |
| DELETE /v1/identities/{id} | S,C | `?purge=1` (S only) | 204; soft delete sets `deleted_at`, `purge_after = now + 30d`, alias status deleted, backend updated |
| POST /v1/identities/{id}/restore | S,C | | full identity; alias restored if within window |
| POST /v1/identities/{id}/generate | S,E,C,U | `{"field":"email"\|"username"\|"password","options"?}` | `{"value"}`; regenerating email burns the old alias (status deleted, immediate `burned_address`) and creates a new one |
| GET /v1/identities/{id}/fill | S,E,U | | `{"username","email","password","totp":{"code","seconds_left"}\|null}`; audit event `fill` |
| GET /v1/identities/{id}/totp | S,E,C,U | | `{"code","seconds_left","period","digits"}` |
| PUT /v1/identities/{id}/totp | S,E,C,U | `{"otpauth_uri"}` or `{"secret","issuer"?,"digits"?,"period"?,"algorithm"?}` | `{"code","seconds_left"}` |
| DELETE /v1/identities/{id}/totp | S,E,C,U | | 204 |
| GET /v1/identities/{id}/otp-codes | S,E,U | | `[{"code","received_at","from","message_id"}]`: 4 to 8 digit codes extracted from subject and text of inbound mail to this identity's alias in the last 15 minutes |
| GET /v1/identities/{id}/history | S,U | | `[{"password","replaced_at"}]` |
| GET /v1/identities/{id}/fields | S,U | | list of fields |
| POST /v1/identities/{id}/fields | S,U | `{"kind","label","value","sensitive"}` | 201 field; `date` must match `^\d{4}-\d{2}-\d{2}$` |
| PATCH /v1/fields/{fid} | S,U | `{"label"?,"value"?,"sensitive"?,"position"?}` | field |
| DELETE /v1/fields/{fid} | S,U | | 204 |
| GET /v1/identities/{id}/messages | S,E,U | `?limit` | message summaries for this identity's alias (and phone in R2) |

### Generators

| Method and path | Auth | Request | Response |
|---|---|---|---|
| POST /v1/generate/password | S,E,C | `{"length":20,"upper":true,"lower":true,"digits":true,"symbols":true,"min_digits":1,"min_symbols":1,"avoid_ambiguous":false}` or `{"passphrase":{"words":5,"separator":"-","capitalize":true,"number":true}}` | `{"value"}` |
| POST /v1/generate/username | S,E,C | | `{"value"}` |
| POST /v1/generate/alias | S,E,C | `{"domain_id","format","site"?}` | `{"local_part","address"}` preview only, nothing stored |

### Aliases, contacts, requests

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/aliases | S,C | `?identity_id=&status=&domain_id=` | items `{"id","identity_id","address","format","status","policy","forward","keep_copy","allow_extensions","destination_id","from_name","counters":{...},"last_inbound_at","last_outbound_at","backend":{"synced_at","error","cf_rule_id"},"deleted_at"}` |
| POST /v1/aliases | S,E,C,U | `{"identity_id","domain_id"?,"format"?,"local_part"?,"policy"?,"forward"?,"destination_id"?}` | 201 alias; 409 if the identity already has an alias, `destination_unverified`, `local_part_taken`, `reserved_local_part` |
| GET /v1/aliases/{id} | S,C | | alias |
| PATCH /v1/aliases/{id} | S,C | any of `status ("active"\|"disabled"), policy, forward, keep_copy, allow_extensions, destination_id, from_name` | alias; pushes to backend, queues `cf_sync_alias` on failure; `forward` is rejected with 422 on `cloudflare_rules` domains |
| DELETE /v1/aliases/{id} | S,C | | 204 soft delete; 550 at RCPT from now on |
| POST /v1/aliases/{id}/restore | S,C | | alias |
| POST /v1/aliases/{id}/sync | S,C | | alias after re-pushing to the backend |
| GET /v1/aliases/{id}/contacts | S,C | `?status=` | `[{"id","address","name","reverse_alias","status","n_in","n_out","first_seen_at","last_inbound_at","last_outbound_at"}]` (name null while locked) |
| POST /v1/aliases/{id}/contacts | S,C | `{"address","name"?}` | `201 {"id","reverse_alias"}` for initiating contact from any mail client |
| PATCH /v1/contacts/{id} | S,C | `{"status":"approved"\|"blocked"\|"pending","name"?}` | contact; approving releases held messages into the outbox |
| DELETE /v1/contacts/{id} | S,C | | 204 |
| GET /v1/requests | S,C | | `[{"contact":{...},"held_count","alias_id","alias_address","identity_label"(empty while locked),"latest_subject"(null while locked),"latest_at"}]` |
| POST /v1/requests/{contact_id}/approve | S,C | | 204 |
| POST /v1/requests/{contact_id}/block | S,C | | 204; held messages discarded |

### Domains, Cloudflare, destinations

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/cloudflare/zones | S,C | | `[{"zone_id","name","account_id","email_routing_enabled"}]`; 409 `cf_token_missing`, 409 `cf_token_invalid` when Cloudflare rejects the token (401, 403 or a malformed header), 502 `cf_error` for any other Cloudflare API failure (every Cloudflare backed route maps these the same way) |
| GET /v1/domains | S,C | | `[{"id","name","reply_domain","backend","catch_all","catch_all_regex","caps":{"inbox","reverse_alias","policy","catch_all","max_aliases"},"dns_ok","dns_checked_at","cf_rules_count","cf_rules_limit":200,"dkim_selector","created_at"}]` |
| POST /v1/domains | S,C | `{"name","backend","cf_zone_id"?,"reply_domain"?,"catch_all"?}` | `201 {"domain":{...},"worker_secret"?:"base64 shown once","dkim_record"?:{"name","value"}}`; for Cloudflare backends veil calls `POST /zones/{zone}/email/routing/enable` if needed |
| GET /v1/domains/{id} | S,C | | domain |
| PATCH /v1/domains/{id} | S | `{"catch_all"?,"catch_all_regex"?,"reply_domain"?,"backend"?}` | domain; switching rules to worker deletes per-alias rules and sets catch_all to worker; worker to rules recreates rules and fails with 409 above 200 |
| DELETE /v1/domains/{id} | S,C | | 204; 409 `aliases_exist` if any non-purged alias |
| GET /v1/domains/{id}/dns | S,C | | `[{"check":"mx"\|"spf"\|"dkim"\|"dmarc"\|"cf_routing"\|"cf_catch_all"\|"worker_reachable"\|"ptr","ok":bool,"expected","found","help"}]` |
| POST /v1/domains/{id}/check | S,C | | same list after live lookups |
| POST /v1/domains/{id}/reconcile | S,C | | `{"managed","unmanaged":[{"rule_id","matcher","actions"}],"missing":[alias ids],"repaired"}` |
| POST /v1/domains/{id}/import-unmanaged | S,U | `{"rule_ids":[]}` | created identities for unmanaged literal rules |
| POST /v1/domains/{id}/dkim/rotate | S | | `{"selector","record":{"name","value"}}` |
| GET /v1/domains/{id}/worker | S,C | | `{"script":"...js...","wrangler_toml":"...","secret_set":bool}` |
| POST /v1/domains/{id}/worker-secret | S | | `{"worker_secret"}` new secret shown once |
| GET /v1/destinations | S,C | | `[{"id","kind","address","verified_at","cf_verified_at","cf_address_id","is_default","hard_bounces","unhealthy_at"}]` (`cf_address_id` is non empty once the address exists at Cloudflare, which then mails its own verification link) |
| POST /v1/destinations | S,C | `{"kind":"email"\|"phone","address"}` | 201 destination; sends a 6-digit code through egress (email) or SMS (R2) when egress exists; creates the Cloudflare address when a token is configured; 3 sends per hour per address |
| POST /v1/destinations/{id}/verify | S,C | `{"code"}` | destination; 5 attempts then a new code is required |
| POST /v1/destinations/{id}/resend | S,C | | 204 |
| PATCH /v1/destinations/{id} | S,C | `{"is_default":true}` | destination |
| DELETE /v1/destinations/{id} | S,C | | 204; 409 `in_use` if any non-purged alias forwards to it |

### Messages and sending

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/messages | S,C,U | `?identity_id=&alias_id=&channel=&status=&unread=1&q=&limit&cursor` | items `{"id","alias_id","identity_label","alias_address","contact":{"address","name","reverse_alias"},"channel","direction","status","subject","snippet","has_attachments","read","auth_results","received_at"}`; `q` matches decrypted subject and contact address, server side |
| GET /v1/messages/{id} | S,C,U | | `{"...summary...","headers":{"from","to","cc","reply_to","date","message_id","in_reply_to"},"text","has_html":bool,"attachments":[{"n","name","content_type","size","cid"}],"reverse_alias","outbox":{"status","last_error"}\|null}` |
| GET /v1/messages/{id}/view-token | S,U | | `{"token","expires_at"}` (10 minutes) |
| GET /view/{id} | P with `?t=` | | HTML part as a full document with `Content-Security-Policy: default-src 'none'; img-src data: cid: 'self'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'`; `?remote=1` adds `https:` to img-src; `cid:` references rewritten to `/view/{id}/cid/{cid}?t=` |
| GET /view/{id}/cid/{cid} | P with `?t=` | | inline part, `nosniff` |
| GET /view/{id}/att/{n} | P with `?t=` | | attachment, `Content-Disposition: attachment`, `nosniff`, CSP `sandbox` |
| GET /v1/messages/{id}/raw | S,C,U | | `message/rfc822` download |
| PATCH /v1/messages/{id} | S,C,U | `{"read":bool}` | 204 |
| DELETE /v1/messages/{id} | S,C,U | | 204 |
| POST /v1/messages/{id}/release | S,C | `{"approve_contact":bool}` | 204; forwards a held or stored-only message now |
| POST /v1/messages/{id}/reply | S,C,U | `{"text","html"?,"attachments"?:[{"name","content_type","base64"}]}` | `201 {"message_id","outbox_id"}` sent from the alias to the message's contact with In-Reply-To and References |
| POST /v1/messages/send | S,C,U | `{"alias_id","to":[addresses],"cc"?:[],"subject","text","html"?,"attachments"?:[...]}` | `201 {"message_id","outbox_id"}`; creates contacts; at most 10 recipients; 25 MiB total; every header value CR/LF stripped |
| GET /v1/outbox | S,C | `?status=` | `[{"id","kind","alias_address","envelope_to","status","attempts","next_attempt_at","last_error","created_at"}]` |
| POST /v1/outbox/{id}/retry | S,C | | 204 |
| DELETE /v1/outbox/{id} | S,C | | 204 |

### Settings, secrets, import, export, audit, doctor

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/settings | S,E(read),C | | map of all `setting` keys with defaults filled |
| PATCH /v1/settings | S,C | partial map | map; `default_*` changes never alter existing aliases |
| GET /v1/secrets | S,C | | `[{"key","set":bool,"updated_at"}]` |
| PUT /v1/secrets/{key} | S,C | `{"value"}` | 204; keys: `cf_api_token`, `relay_password`, `twilio_auth_token`, `telnyx_api_key`, `sms_pin` |
| DELETE /v1/secrets/{key} | S,C | | 204 |
| POST /v1/egress/test | S,C | `{"to"}` (must be a destination) | `{"ok","detail"}` |
| POST /v1/import | S,C,U | multipart `file` | `{"upload_id","detected_format":"bitwarden"\|"onepassword"\|"chrome"\|"lastpass"\|"generic","columns":[],"preview":[first 5 rows],"suggested_mapping":{"label","sites","username","email","password","notes","totp","favorite"}}` |
| POST /v1/import/commit | S,C,U | `{"upload_id","mapping":{...},"extra_columns":"notes"\|"ignore"}` | `{"created","skipped","errors":[]}` |
| POST /v1/export | S,C,U | `{"password","format":"json"\|"csv","include_messages":false}` | file download |
| GET /v1/audit | S,C | `?limit&before` | `[{"id","at","actor","event","detail"}]` |
| GET /v1/doctor | S,C | | `[{"check","ok","detail"}]`: db writable, service key present, TLS, reverse proxy coupling (`trust_proxy`), public_url reachable (self GET /v1/health), Cloudflare token scopes, zone routing enabled, egress login, DNS per domain, port 25 outbound (direct mode), outbox backlog, clock skew, resident memory (`rss`, the figure `veil doctor --rss` prints) |

### Ingress and hooks (public, signature verified, never cookie authenticated)

| Method and path | Auth | Request | Response |
|---|---|---|---|
| POST /ingress/cloudflare | HMAC | body `message/rfc822`; headers `x-veil-ts`, `x-veil-from`, `x-veil-to`, `x-veil-sig` = hex HMAC-SHA256(worker_secret, `ts + "\n" + from + "\n" + to + "\n" + sha256hex(body)`) | 200 accepted or discarded by policy; 550 unknown or deleted recipient; 429 per-alias limit; 500 internal |
| POST /hooks/twilio/sms, /hooks/twilio/voice, /hooks/twilio/voice/whisper, /hooks/twilio/voice/accept, /hooks/twilio/voice/status, /hooks/twilio/voice/voicemail, /hooks/twilio/status | X-Twilio-Signature | form | TwiML (R2) |
| POST /hooks/telnyx | telnyx-signature-ed25519 | JSON | 200 (R2) |

### Static

`GET /` serves `index.html`; `GET /app/*` static assets with `Cache-Control: public, max-age=31536000, immutable` and a `?v=<build>` query; `GET /setup`, `/unlock` are the same SPA. `GET /s/{...}` share pages are R2.

Compatibility (R3): SimpleLogin surface under `/api/*` with header `Authentication: <veil token>` so Bitwarden, Vaultwarden and the SimpleLogin extension work against veil.

## 7. Email alias backends (Cloudflare Email Routing, native SMTP + relay, SimpleLogin/addy passthrough; reverse alias encoding; which is MVP)

MVP (R1): `cloudflare_rules`, `cloudflare_worker`, `native_smtp`, egress `relay` and `direct`, submission on 587. R3: `simplelogin`, `addy`.

### 7.1 Backend interface

```go
package backend

type Caps struct{ Inbox, ReverseAlias, Policy, CatchAll bool; MaxAliases int }
type Check struct{ Name, Expected, Found, Help string; OK bool }
type Report struct{ Managed int; Unmanaged []UnmanagedRule; Missing []string; Repaired int }

type Backend interface {
    Caps() Caps
    CreateAlias(ctx context.Context, a *model.Alias, d *model.Destination) (ref string, err error)
    UpdateAlias(ctx context.Context, a *model.Alias, d *model.Destination) error   // status, forward, destination changes
    DeleteAlias(ctx context.Context, a *model.Alias, purge bool) error             // soft (keep dead) or purge
    AddDestination(ctx context.Context, d *model.Destination) (ref string, err error)
    DestinationVerified(ctx context.Context, d *model.Destination) (bool, error)
    DNSChecks(ctx context.Context, dom *model.Domain) ([]Check, error)
    Reconcile(ctx context.Context, dom *model.Domain) (Report, error)
}
```

Provider failures are not surfaced as request failures for the user: the alias row is written first with `backend_error` set and a `job{kind:"cf_sync_alias"}` row is queued with backoff 1m, 5m, 15m, 1h, 6h, then the alias shows a red "not synced" state in the UI.

### 7.2 Cloudflare Email Routing, rules mode (`cloudflare_rules`)

REST base `https://api.cloudflare.com/client/v4`, header `Authorization: Bearer <cf_api_token>` (S-class in `secret`), envelope `{"success","errors","messages","result","result_info"}`. On 429 honor `Retry-After` and requeue. Token scopes the setup screen tells the user to grant: Zone > Zone > Read; Zone > Email Routing Rules > Edit; Account > Email Routing Addresses > Edit.

Endpoints used:
- `GET /zones?per_page=50&page=n` (zone discovery)
- `GET /zones/{zone}/email/routing` (`result.enabled`), `POST /zones/{zone}/email/routing/enable`, `GET /zones/{zone}/email/routing/dns` (records Cloudflare requires; shown in the checklist)
- `GET /zones/{zone}/email/routing/rules?per_page=50&page=n`, `POST .../rules`, `GET/PUT/DELETE .../rules/{id}`
- `GET/PUT /zones/{zone}/email/routing/rules/catch_all`
- `GET /accounts/{account}/email/routing/addresses?per_page=50`, `POST .../addresses {"email"}`, `GET .../addresses/{id}` (`result.verified` is a timestamp when verified), `DELETE .../addresses/{id}`

Mapping:
- Destination add: `POST addresses`; Cloudflare mails its own verification; veil stores `cf_address_id`, sets `cf_poll_until = now + 24h`, and `cf_verify_poll` polls every 60 s. When `verified` appears, set `cf_verified_at` and `verified_at` (Cloudflare's mail is proof of ownership). After 24 h without verification the destination shows "verification expired, resend" and `POST /resend` re-creates the address.
- Alias create requires `destination.cf_verified_at` (Cloudflare returns 400 otherwise); the UI disables the button and the API returns 409 `destination_unverified`. Rule body: `{"name":"veil:<alias_id>","enabled":true,"priority":0,"matchers":[{"type":"literal","field":"to","value":"<address>"}],"actions":[{"type":"forward","value":["<destination>"]}]}`. Store `cf_rule_id`.
- `status=active`: forward rule. `status=disabled`: `PUT` with `actions:[{"type":"drop"}]`. `forward` toggle: not offered in rules mode (UI hides it, API 422), because there is no inbox to hold mail.
- Soft delete: read the zone catch-all. If catch-all is disabled or its action is `drop`, `DELETE` the rule immediately (Cloudflare then rejects or drops mail to that address, so the address is dead and no rule slot is consumed). If the catch-all forwards or runs a worker, `PUT` the rule to `drop` with name `veil:<alias_id>:deleted` so mail to the dead alias does not leak into the catch-all; `DELETE` at purge. Restore re-creates or re-points the rule.
- Purge: `DELETE` rule, insert `burned_address`.
- Reconcile: list all rules; `veil:` names map back to aliases; report rules with no alias (unmanaged) and aliases with no rule (missing, re-created); update `cf_rules_count`. `import-unmanaged` turns literal unmanaged rules into identities with label = the local part.
- Limits in the UI: `cf_rules_count / 200`, destinations `/ 200`, literal matching only, Cloudflare must hold the zone apex MX, inbound mail is rejected by Cloudflare when the sender fails its own DMARC. At 180 rules the UI shows "Switch this domain to worker mode to remove the rule limit and get an inbox".
- Caps: `{Inbox:false, ReverseAlias:false, Policy:false, CatchAll:false, MaxAliases:200}`.

### 7.3 Cloudflare Email Routing, worker mode (`cloudflare_worker`)

veil sets the zone catch-all to `{"matchers":[{"type":"all"}],"actions":[{"type":"worker","value":["veil-shim"]}],"enabled":true}` and deletes its per-alias rules. The user deploys `deploy/cloudflare/worker.js` with wrangler using the `wrangler.toml` veil prints (`GET /v1/domains/{id}/worker`), with secrets `VEIL_URL` (public_url) and `VEIL_SECRET` (the domain's worker secret, shown once) and optional `VEIL_FALLBACK` (a Cloudflare-verified address, opt-in).

```js
// deploy/cloudflare/worker.js
export default {
  async email(msg, env) {
    const raw = new Uint8Array(await new Response(msg.raw).arrayBuffer());
    const ts = String(Math.floor(Date.now() / 1000));
    const bodyHash = hex(await crypto.subtle.digest("SHA-256", raw));
    const sig = await hmacHex(env.VEIL_SECRET, ts + "\n" + msg.from + "\n" + msg.to + "\n" + bodyHash);
    let r;
    try {
      r = await fetch(env.VEIL_URL + "/ingress/cloudflare", {
        method: "POST", body: raw,
        headers: { "content-type": "message/rfc822", "x-veil-ts": ts, "x-veil-from": msg.from,
                   "x-veil-to": msg.to, "x-veil-sig": sig } });
    } catch (e) { r = null; }
    if (r && r.ok) return;
    if (r && r.status === 550) { msg.setReject("No such address"); return; }
    if (env.VEIL_FALLBACK) { await msg.forward(env.VEIL_FALLBACK); return; }
    throw new Error("veil unreachable");   // Cloudflare refuses the message; the sending server is told
  }
};
```

veil side (`/ingress/cloudflare`): look up the domain of `x-veil-to`; recompute the HMAC with that domain's `worker_secret_senc` (constant time); require `|now - ts| <= 300`; dedupe on `sha256(raw)` for 24 h; run the same pipeline as native SMTP with `Source:"cloudflare"`. veil performs its own DKIM verification on the raw bytes; Cloudflare's `Authentication-Results` header is stored for display only and is never used for authorization. Response 200 for accepted, held or discarded by policy; 550 for unknown or deleted recipient; 429 when the per-alias limit is hit; 500 on storage failure.

Fallback is a privacy trade-off (the fallback address receives mail that policy would have held or blocked); the setup copy says exactly that and it defaults to unset.

Caps: everything true, `MaxAliases: 0` (unlimited). Egress is required (relay or direct) for forwarding, replies and compose.

### 7.4 Native SMTP (`native_smtp`)

`internal/mail/ingress/smtp` on go-smtp v0.26: `Server{Addr: smtp_listen, Domain: smtp_hostname, MaxMessageBytes: 25 << 20, MaxRecipients: 10, ReadTimeout: 60s, WriteTimeout: 60s, TLSConfig: <same cert as HTTPS when set>, AllowInsecureAuth: false, EnableSMTPUTF8: true}`. No AUTH mechanisms are registered on this listener (an `AuthSession` is never returned), so it can never relay for strangers. Per-IP: 10 concurrent connections, 60 per minute, else 421.

`Rcpt(to)` decides synchronously, in this order:
1. Lowercase; IDNA-to-ASCII the domain part; domain not in `domain` with `backend='native_smtp'` -> `550 5.7.1 Relay not permitted`.
2. Local part `b+<26 chars>` -> bounce address: an outbox row with that id must exist, else `550 5.1.1 No such address`; else accept.
3. Local part `ra+<20 chars>[+anything]` -> contact lookup by token (everything after the second `+` ignored); missing, alias not active or identity deleted -> `550 5.1.1 No such address`; else accept as a reply. Reverse alias recipients count against the per alias inbound limit of section 4.7 like ordinary recipients (`450 4.7.1` when exceeded).
4. Split `local+ext`. Look up `alias.address = local@domain` (full local part first, then the part before `+` when the alias has `allow_extensions=1`). Not found: if `domain.catch_all='auto_create'` and (regex absent or matches) and the per-domain limit allows -> create identity (label M-class "auto: <local part>", sites `[]`) plus alias with defaults, mark `auto_created` in the audit log, accept; else `550 5.1.1 No such address`.
5. `alias.status='deleted'` -> `550 5.1.1`. Inbound per-alias limit exceeded -> `450 4.7.1 Rate limit, try later`. `disabled` -> accept (discarded after DATA, `n_blocked++`). Else accept.

`Data(r)`: read to the cap (`552 5.3.4` beyond); more than 200 header lines -> `550 5.6.0`; build `Inbound{Source:"smtp", RemoteIP, EnvelopeFrom, EnvelopeTo (one per accepted RCPT), Raw}`; the pipeline runs per recipient; return `250 2.0.0 Queued as <id>` only after every recipient's row is committed; `550` from the reply path propagates (section 7.8); any storage error -> `451 4.3.0 Try again later`.

Optional LMTP mode behind Postfix (`--lmtp 127.0.0.1:2525`) is R2.

DNS records (`veil domain dns <name>` and the DNS checklist):

```
<name>.                       MX   10 <smtp_hostname>.
<smtp_hostname>.              A/AAAA <server ip>        PTR back to <smtp_hostname> recommended (direct egress)
<name>.                       TXT  "v=spf1 mx -all"                               (egress direct)
<name>.                       TXT  "v=spf1 include:<relay spf> -all"              (egress relay)
veil1._domainkey.<name>.      TXT  "v=DKIM1; k=rsa; p=<base64 RSA-2048 public key>"
_dmarc.<name>.                TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc@<name>; adkim=r; aspf=r"
```

For Cloudflare domains the SPF line is the union Cloudflare requires plus the egress: `"v=spf1 include:_spf.mx.cloudflare.net include:<relay spf> ~all"` (relay) or `"v=spf1 include:_spf.mx.cloudflare.net ip4:<server ip> ~all"` (direct). The checklist marks SPF required before compose and replies are enabled on that domain. The relay's SPF include is a per-provider lookup table in `internal/dns/relays.go` (Postmark, SES per region, Mailgun, Fastmail, Gmail, Resend, Brevo, SendGrid) with a free-text override.

DKIM: `veil dkim keygen` (or domain creation) generates RSA-2048 (`crypto/rsa`), stores the private key S-class, selector `veil1`; `rotate` creates `veil2` and keeps the old key for 7 days for in-flight verification of our own bounces. Ed25519 DKIM is not used (Gmail does not verify it).

### 7.5 Egress

```go
package egress
type Envelope struct{ From string; To []string }
type Sender interface{ Send(ctx context.Context, env Envelope, raw []byte) (permanent bool, err error) }
```

- `relay`: go-smtp client; `smtp.DialStartTLS(host:port, tlsConfig)` for `relay_tls=starttls` (587) or `smtp.DialTLS` for `implicit` (465); `sasl.NewPlainClient("", relay_username, relay_password)` with LOGIN fallback; `relay_password` S-class. DKIM signing by veil is skipped when `relay_signs=1` (the relay signs for a domain verified there).
- `direct`: `net.LookupMX` on the recipient domain, hosts by preference, port 25, EHLO `smtp_hostname`, STARTTLS when offered (`require_tls` setting), fall over to the next MX on connection failure, always DKIM signed. Documented as "only when your VPS allows outbound 25 and has PTR".
- Outbox worker: single goroutine, picks `status='queued' AND next_attempt_at <= now`, marks `sending`, builds the DKIM signature at send time if needed, calls `Send`. Permanent (5xx) -> `failed` and a `system` message in the inbox ("Could not deliver to x: <reason>"). Temporary -> schedule 1m, 5m, 15m, 1h, 4h, 12h, 24h, then `failed`. On success `sent`, `raw_senc = NULL`, counters updated (`n_forwarded`, `n_replied`, `n_sent`). While egress is not configured (`egress_mode` none, or relay without a host) the worker claims nothing: due rows stay `queued` with `last_error = "egress: not configured"` and no attempt is counted, so the backoff budget is intact when delivery is set up.
- Veil refuses any outbound whose From domain is not a domain in the table (`553 5.7.1` on submission, 422 on the API).

### 7.6 Pipeline (shared by worker and native ingress)

```go
package mail
type Inbound struct {
    Source       string    // "smtp" | "cloudflare" | "submission"
    RemoteIP     string
    EnvelopeFrom string
    EnvelopeTo   string
    Raw          []byte
    ReceivedAt   time.Time
}
type Decision int // Accept, Reject550, TempFail451
type Pipeline interface {
    ResolveRecipient(ctx context.Context, address string) (Target, Decision, string)  // used by RCPT
    Handle(ctx context.Context, in Inbound) (Decision, string, error)                 // after DATA
}
```

`Handle` steps:
1. Classify the recipient (bounce, reverse alias, alias, initiation) exactly as RCPT did.
2. Authenticate: `dkim.Verify` (go-msgauth) over `Raw` with a 10 s budget and a 10-minute in-process DNS cache; result list of `{domain, result}`; `dmarc.Lookup` on the From organizational domain for annotation. Strip any pre-existing `Authentication-Results` header whose authserv-id equals our `smtp_hostname` or `public_host`, then add ours: `Authentication-Results: <public_host>; dkim=pass header.d=example.com; dmarc=pass`. Provider headers are left in place but never consulted.
3. Loop guard: drop with `Accept` (log) when the message carries `X-Veil-Loop: <instance_id>`, when there are more than 30 `Received` headers, or when `Auto-Submitted` is present and not `no` and the recipient is a reverse alias.
4. Alias path: upsert `contact(alias_id, lower(From address))` (fall back to EnvelopeFrom; a message with zero or multiple From mailboxes uses EnvelopeFrom), generate `reverse_token` on insert, store the display name M-class. Evaluate:
   - alias `disabled` -> discard, `n_blocked++`.
   - identity `deleted_at` set -> discard.
   - contact `blocked` -> discard, `n_blocked++`.
   - alias `policy=approval` and contact `pending` -> `held`, `held_until = now + 14d`, `n_held++`.
   - alias `policy=locked` and contact not `approved` -> discard silently, `n_blocked++`.
   - otherwise deliver.
5. Store: `message{status: held|stored, subject_enc M, snippet_enc M, auth_results}` plus `message_blob.raw_enc` M. If `alias.keep_copy=0` and the message will be forwarded, the blob is deleted after the forward is `sent`. Commit. Return `Accept` here (side effects below run after the response).
6. Forward if deliver and `alias.forward=1` and `destination.verified_at` set and destination not `unhealthy`: build (7.7), insert `outbox{kind:"forward", destination_id}`, message `status=forwarded` when sent.
7. Approving a pending contact later moves its held messages through step 6.

### 7.7 Forwarded message construction

Headers are rewritten with go-message (`mail.CreateReader` for headers, raw body copied byte for byte so MIME is never re-encoded).

- `From`: display name = sanitized original display name (CR, LF, `"`, `<`, `>` removed; any `(... at ...)` or `(...@...)` parenthetical removed so a sender cannot forge the suffix; truncated to 64 runes) plus the suffix per `display_name_mode`: `sender_at` (default) gives `"Jane Doe (jane at store.com)" <ra+k7q2...@reply_domain>`, `plain` gives `"Jane Doe" <ra+...>`. Always rewritten so the destination's DMARC check passes against veil's DKIM signature.
- `Reply-To`: if the original has one with a different address, a contact is created or found for that address and the header is rewritten to its reverse alias; otherwise removed.
- `To`: kept as the alias so the user sees which alias was hit. Envelope RCPT is the destination.
- Removed: `DKIM-Signature`, `ARC-Seal`, `ARC-Message-Signature`, `ARC-Authentication-Results`, `Return-Path`, `Sender`, `X-Original-*`, `Disposition-Notification-To`, `Received-SPF`.
- Kept: `Received` trail, `Message-ID`, `Date`, `Subject`, `In-Reply-To`, `References`, `List-*`, all `MIME-*` and `Content-*`.
- Added: our `Authentication-Results`, `X-Veil-Alias: <alias address>`, `X-Veil-Contact: <reverse alias>`, `X-Veil-Loop: <instance_id>`, `Received: from <source> by <public_host> (veil) for <alias>; <date>`.
- Envelope MAIL FROM: `b+<outbox_id>@<domain>` (VERP). DKIM-signed with the domain's key over `From:To:Subject:Date:Message-ID:MIME-Version:Content-Type:Content-Transfer-Encoding:In-Reply-To:References:Reply-To`, relaxed/relaxed.
- Banner (`banner_enabled`, default off): a single `text/plain` line prepended to the first text part, `-- veil: forwarded for <alias>. Reply to this mail to answer from the alias. --`, with the same line wrapped in a `<div data-veil-banner>` for HTML parts; both are stripped on reply.

### 7.8 Reverse alias encoding and reply authorization

Reverse alias: `ra+<token>@<reply_domain>`; token = 20 lowercase base32 characters from 12 random bytes (96 bits), one per `(alias, contact)` row, created on first inbound or on explicit contact creation. With `reverse_alias_include_sender=1` the form is `ra+<token>+<sender_local>_at_<sender_domain>@<reply_domain>` (characters outside `[a-z0-9._-]` replaced by `-`); lookup ignores everything after the second `+`. `reply_domain` defaults to the alias domain. The alias-in-From plus Reply-To trick is not used (breaks CC and multi-recipient threads).

Reserved local parts the generator never emits and aliases may not claim: `ra`, `b`, `postmaster`, `abuse`, `hostmaster`, `webmaster`, `admin`, `root`, `noreply`, `no-reply`, `mailer-daemon`, `dmarc`, `veil`.

A message to a reverse alias is relayed only when all of the following hold:
1. The token resolves to a contact whose alias is `active` and whose identity is not deleted, and the contact is not `blocked`.
2. The message has exactly one `From` header containing exactly one mailbox.
3. Normalized envelope MAIL FROM equals a `destination.address` with `verified_at` set, and the From mailbox equals the same destination (lowercase, IDNA-ASCII domain, no other normalization; Gmail dot variants are separate destinations).
4. veil's own DKIM verification produced `pass` for a signature whose `d=` is organizationally aligned (publicsuffix eTLD+1) with the From domain, and that aligned passing signature covers the `To` or `Cc` header that names the reverse alias (or the initiation address), so a signed message the destination sent elsewhere cannot be replayed to a reverse alias. Provider `Authentication-Results` headers are never consulted. (SPF-aligned acceptance is an R2 opt-in with a warning.)
5. The per-alias daily and global outbound counters allow it.

On failure: native path returns `550 5.7.1 Reply not authorized` at DATA when MAIL FROM matched a verified destination (the real owner learns of the failure), otherwise `250` and discard (no oracle, no backscatter). Worker path returns 200 and discards. Both write `audit_log{event:"reply_rejected", detail: reason}` and insert a `system` message in the inbox "A reply to <reverse alias> from <hashed sender> was not relayed: <reason>".

On success the outbound is rebuilt from scratch:
- `From: "<from_name_senc or local part>" <alias address>`, `To: <contact.address>`, `Cc` entries that are reverse aliases of the same alias are unmasked to their contact addresses, others dropped. Fresh `Message-ID` `<id@domain>`, `Date` now, `Subject`, `In-Reply-To`, `References` preserved.
- Removed: all `Received`, `DKIM-Signature`, `ARC-*`, `Authentication-Results`, `Return-Path`, `Sender`, `Reply-To`, `X-Mailer`, `User-Agent`, `X-Originating-IP`, `X-Google-*`, `X-MS-*`, `X-Veil-*`, `Disposition-Notification-To`.
- Body: banner block removed; in `text/plain` and `text/html` parts every occurrence of any reverse alias of this alias is replaced by the contact address and every occurrence of any verified destination address is replaced by the alias address; `application/pgp-keys` and `application/pgp-signature` parts dropped; other attachments kept (25 MiB total).
- MAIL FROM `b+<outbox_id>@domain`, DKIM signed, `outbox{kind:"reply"}`, stored as an `out` message, `contact.n_out++`, `alias.n_replied++`.

Initiating contact from the user's own mailbox (addy style): a message to `<alias local>+<someone>=<their domain>@<domain>` whose MAIL FROM and From equal a verified destination and that passes rule 4 creates or finds the contact `someone@their.domain` and relays exactly like a reply. Any other message to `local+ext@domain` is ordinary inbound to the alias. In-app compose (`POST /v1/messages/send`) and reply use the same builder without rules 2 to 4 (the session is the authorization).

Bounces: a message to `b+<outbox_id>@domain` marks that outbox row `bounced`, its message `bounced`, and, for forwards, increments `destination.hard_bounces` when the DSN status is 5.x.x; three hard bounces set `unhealthy_at`, which pauses forwarding to that destination and shows a warning until the user clicks "Mark healthy". Bounces are stored as `system` messages and never relayed further.

### 7.9 SMTP submission (587)

Second go-smtp server on `submission_listen` with `TLSConfig` required (STARTTLS, `AllowInsecureAuth=false`) and `AuthSession` enabled: AUTH PLAIN or LOGIN, username ignored, password must be an `smtp`-scope token. `Mail(from)`: `from` must be an active alias on a domain in the table owned by this instance, else `553 5.7.1 Not an alias`. `Rcpt(to)`: ordinary addresses or reverse aliases of that alias (unmasked). `Data`: header `From` must match the envelope alias; the compose builder rebuilds the message exactly as section 7.8 (scrubbed, fresh Message-ID, DKIM) and queues `outbox{kind:"send"}`; the result is stored as an `out` message. This path makes Gmail "Send mail as" and Thunderbird work without depending on the destination provider's DKIM.

### 7.10 Message HTML view

`GET /v1/messages/{id}/view-token` returns `t = base64url(expiry_be64 || HMAC-SHA256(SK, "view:" + id + ":" + expiry))`, 10 minutes. The web UI renders `<iframe sandbox="" src="/view/{id}?t=...">` (no `allow-scripts`, no `allow-same-origin`, so the frame has an opaque origin and cookies are irrelevant). The route returns the HTML part unchanged except `cid:` URLs rewritten to `/view/{id}/cid/<cid>?t=`, with its own CSP that blocks every remote load until the user clicks "Load remote images" (`?remote=1`). No server-side HTML sanitizer is needed because scripts cannot run and nothing loads without the CSP allowing it. Attachments are served from `/view/{id}/att/{n}?t=` with `Content-Disposition: attachment` and `nosniff`.

### 7.11 SimpleLogin and addy.io passthrough (R3)

Same `Backend` interface. SimpleLogin: header `Authentication: <key>`, `POST /api/v3/alias/custom/new?hostname=`, `POST /api/alias/random/new?hostname=&mode=word`, `PATCH/DELETE /api/aliases/{id}`, `POST /api/aliases/{id}/toggle`, `POST /api/aliases/{id}/contacts` -> `reverse_alias` stored verbatim in `contact.reverse_token`. addy.io: `Authorization: Bearer`, `POST /api/v1/aliases`, `PATCH /api/v1/aliases/{id}`, `POST/DELETE /api/v1/active-aliases`, `{"data":...}` envelope. Caps `{Inbox:false, ReverseAlias:true (theirs), Policy:false, CatchAll:false}`. Inbox and policy stay on their side; veil holds the identity and the alias address.

## 8. Phone alias backend (Twilio webhooks: voice forward, SMS forward, reply path, signature verification)

R2. Built on the same identity, destination, contact and message tables. Everything here is designed now so the schema in section 5 and the hooks in section 6 do not move.

### 8.1 Provider interface

```go
package phone
type Number struct{ E164, SID string; Voice, SMS, MMS bool }
type Provider interface {
    Name() string
    VerifyWebhook(r *http.Request, body []byte) error
    Search(ctx context.Context, areaCode string, sms, voice bool) ([]Number, error)
    Buy(ctx context.Context, e164 string, hooks HookURLs) (Number, error)
    Release(ctx context.Context, sid string) error
    SendSMS(ctx context.Context, from, to, body string, mediaURLs []string) (providerID string, err error)
    FetchMedia(ctx context.Context, url string) (contentType string, data []byte, err error)
}
```

Twilio REST (`https://api.twilio.com/2010-04-01/Accounts/{sid}`, basic auth `account_sid:auth_token`, auth tokenS-class in `secret`): `GET /AvailablePhoneNumbers/US/Local.json?AreaCode=&SmsEnabled=true&VoiceEnabled=true`; `POST /IncomingPhoneNumbers.json` with `PhoneNumber`, `SmsUrl=<public_url>/hooks/twilio/sms`, `SmsMethod=POST`, `VoiceUrl=<public_url>/hooks/twilio/voice`, `VoiceMethod=POST`, `StatusCallback=<public_url>/hooks/twilio/status`; `DELETE /IncomingPhoneNumbers/{sid}.json`; `POST /Messages.json` with `From`, `To`, `Body`, `MediaUrl` (repeatable), `StatusCallback`; recordings fetched from `RecordingUrl + ".wav"` with basic auth. No SDK; `net/http` plus `url.Values`.

### 8.2 Signature verification

Twilio: build the string `S = <full request URL as Twilio called it> + concat over POST params sorted by key (byte order) of key + value`; `expected = base64(HMAC-SHA1(auth_token, S))`; compare constant-time to `X-Twilio-Signature`. The URL is `public_url + r.URL.Path + ("?" + r.URL.RawQuery if any)`; proxies that change scheme, host or port break this, so `public_url` must be the exact external URL and `trust_proxy` is irrelevant here. Reject with 403 on mismatch, 2xx is only sent after verification. Telnyx: header `telnyx-signature-ed25519` (base64) over `telnyx-timestamp + "|" + rawBody`, verified with stdlib `crypto/ed25519` against the account public key (setting `telnyx_public_key`); reject when `|now - timestamp| > 300`.

Handlers answer within 2 seconds and run side effects in a goroutine. Twilio retries non-2xx; `MessageSid`/`CallSid` is stored in `message.provider_id` and duplicates are ignored.

### 8.3 Inbound SMS and MMS (`POST /hooks/twilio/sms`)

Form fields `From`, `To`, `Body`, `NumMedia`, `MediaUrl0..N`, `MediaContentType0..N`, `MessageSid`.

1. Verify signature. Look up `phone_number` by `To`; unknown or `deleted` -> `<Response/>` and drop.
2. If `From` equals the owner's verified phone destination for this number -> owner command path (8.5). Otherwise:
3. Upsert `phone_contact(phone_number_id, From)` (pending on first sight). Body equal to `STOP`, `STOPALL`, `UNSUBSCRIBE`, `CANCEL`, `END`, `QUIT` (case-insensitive, trimmed) -> mark the contact `blocked`, store, no relay. `HELP` -> reply with the static help text from settings, store, no relay.
4. Policy: contact `blocked` -> drop. `phone_number.locked=1` and contact not `approved` -> drop silently. `status='disabled'` -> drop.
5. Store `message{channel: sms|mms, direction: in, status: stored, provider_id}` with the text M-class in `message_blob`; for MMS, `FetchMedia` each URL (basic auth) and store each as its own M-class blob row (`message_blob` rows keyed `message_id || "/" || n` live in a sibling table `message_media(message_id, n, content_type, data_enc)` added in 0002).
6. If `forward_sms=1` and the destination is verified -> `SendSMS(from = alias e164, to = owner e164, body = "[" + From + "] " + Body, media = original MediaUrls)`. When Twilio media auth is enabled on the account, media is served instead from `/view/{message_id}/media/{n}?t=<view token>` so Twilio can fetch it.
7. Return `<Response/>` immediately after step 2; steps 3 to 6 run asynchronously (storing first, relaying second).

### 8.4 Inbound voice

`POST /hooks/twilio/voice` (fields `From`, `To`, `CallSid`): verify; look up the number; upsert the contact; `locked` and not approved, or `blocked`, or `disabled` -> `<Response><Reject reason="busy"/></Response>`. `forward_calls=0` -> straight to voicemail (below). Otherwise:

```xml
<Response>
  <Dial callerId="{alias e164}" timeout="20" answerOnBridge="true"
        action="/hooks/twilio/voice/status?c={contact_id}">
    <Number url="/hooks/twilio/voice/whisper?c={contact_id}">{owner e164}</Number>
  </Dial>
</Response>
```

`POST /hooks/twilio/voice/whisper?c=` (runs on the owner's leg, so the owner's own voicemail can never swallow the call):

```xml
<Response>
  <Gather numDigits="1" timeout="5" action="/hooks/twilio/voice/accept">
    <Say>Call for {spoken_label_senc or "your veil number ending " + last4} from {caller digits spoken one by one}. Press 1 to accept.</Say>
  </Gather>
  <Hangup/>
</Response>
```

`POST /hooks/twilio/voice/accept`: `Digits == "1"` -> empty `<Response/>` (bridges); anything else -> `<Response><Hangup/></Response>`.

`POST /hooks/twilio/voice/status?c=`: `DialCallStatus` in `{busy, no-answer, failed, canceled}` ->

```xml
<Response>
  <Say>The person you are calling is not available. Please leave a message after the tone.</Say>
  <Record maxLength="120" playBeep="true" action="/hooks/twilio/voice/voicemail?c={contact_id}"/>
</Response>
```

`completed` -> `<Response/>`; a `message{channel: call, direction: in, status: stored}` row records duration from `DialCallDuration`.

`POST /hooks/twilio/voice/voicemail?c=`: fields `RecordingUrl`, `RecordingDuration`; respond `<Response><Say>Thank you.</Say><Hangup/></Response>`, then asynchronously download the WAV, store M-class as `channel: voicemail`. The spoken label is S-class so the whisper works while locked; identity labels are never read by hooks.

Click to call (`POST /v1/phones/{id}/call {to}`): `POST /Calls.json` with `From = alias`, `To = owner`, `Url = /hooks/twilio/voice/bridge?to=<contact>` returning `<Response><Dial callerId="{alias}">{to}</Dial></Response>`; two outbound legs, no routing pool. The per-contact routing-number pool (native threads, dial from the native dialer) is R3.

### 8.5 Owner reply path

SMS sender ids are spoofable, so the From number alone never authorizes outbound. Default is in-app: `POST /v1/phones/{id}/sms {to, body}` from the UI or CLI. The SMS command path is opt-in and requires a PIN: the owner sets a 4 to 8 digit `sms_pin` (stored `HMAC-SHA256(SK, pin)`); a message from the verified owner number whose body matches `^(\d{4,8})\s+(@\+?\d{7,15}|/r)\s+(.+)$`s is checked for the PIN (constant time, 5 failures per hour then the command path is disabled until re-enabled in the UI); `@<number> text` sends `text` from the alias to that number, `/r text` sends to `phone_number.last_contact_id`. The PIN is stripped before sending. Any failure stores the message as a normal inbound and relays nothing. Rate limit 100 outbound per number per day.

### 8.6 Setup facts documented in docs/SETUP_PHONE.md

Numbers are VoIP and are rejected by Facebook, WhatsApp, PayPal, Discord and most banks; US outbound SMS from long codes requires A2P 10DLC registration (sole proprietor brand plus campaign, fees and days) before relayed texts deliver; every forwarded call costs two legs; voice-only numbers are cheaper and are a legitimate tier (`caps` drives the UI); idle numbers may be released by the `idle_release_days` setting (soft delete, DID released immediately, row restorable 30 days); destinations of kind phone are verified by a 6-digit SMS code before any relay.

## 9. Browser extension (MV3 structure, field detection, messaging, auth)

Files in `extension/`: `manifest.json`, `sw.js` (service worker, owns the token, does every fetch), `content.js` (detection, inline button, fill, autosave bar), `popup.html`, `popup.js`, `popup.css`, `options.html`, `options.js`, `shared/detect.js`, `shared/fill.js`, `shim.js` (3-line `browser`/`chrome` alias), `icons/`, `fonts/` (the bundled display font). No build step, no framework, total under 120 KB.

```json
{
  "manifest_version": 3,
  "name": "veil",
  "version": "1.0.0",
  "permissions": ["storage", "activeTab", "contextMenus"],
  "optional_host_permissions": ["http://127.0.0.1/*", "http://localhost/*", "https://*/*"],
  "background": { "service_worker": "sw.js" },
  "content_scripts": [{ "matches": ["<all_urls>"], "js": ["shared/detect.js", "shared/fill.js", "content.js"],
                        "run_at": "document_idle", "all_frames": true }],
  "action": { "default_popup": "popup.html" },
  "options_page": "options.html",
  "commands": {
    "fill": { "suggested_key": { "default": "Ctrl+Shift+L", "mac": "Command+Shift+L" }, "description": "Fill login" },
    "new-identity": { "suggested_key": { "default": "Ctrl+Shift+U", "mac": "Command+Shift+U" }, "description": "New identity for this site" }
  }
}
```

Not requested: `tabs`, `webRequest`, `declarativeNetRequest`, `scripting`, `privacy`, `unlimitedStorage`, `alarms`.

### 9.1 Pairing and auth

Options page: fields Server URL and Pairing code. On Save: refuse `http://` unless the host is `127.0.0.1` or `localhost`; `chrome.permissions.request({origins: [origin + "/*"]})`; `POST <server>/v1/pair {code, name: "<browser> on <platform>"}`; store `{server, token, public_url, server_name}` in `chrome.storage.local` under `veil`. Only `sw.js`, `popup.js` and `options.js` read it; content scripts cannot (storage is not exposed to them by design and they never ask). Every network call is `fetch` from `sw.js` with `Authorization: Bearer <token>`; Chrome adds `Origin: chrome-extension://<id>` which the server bound at pairing. A `423` response makes the popup show an Unlock form that posts to `/v1/vault/unlock`; a `401` shows "Pair again".

### 9.2 Messaging contract

`sw.js` accepts a message only when `sender.id === chrome.runtime.id`. The frame host is `new URL(sender.url).hostname`; the top host comes from a per-tab registry filled by the frameId 0 content script sending `{type:"hello"}` on load (`sender.frameId === 0`), cleared on `chrome.tabs.onRemoved`. Host values inside payloads are ignored.

| From content.js | Handler | Server call |
|---|---|---|
| `{type:"hello"}` | record top host for `sender.tab.id` when `frameId === 0` | none |
| `{type:"ctx"}` | returns `{enabled, matches:[{id,label,has_totp}], locked, allowed}` | `GET /v1/identities?host=<frame>&top_host=<top>` |
| `{type:"new", want:[...]}` | returns `{email, username, password}` or `{error}` | `POST /v1/identities {host:<frame>, want}` (refused when `allowed=false`) |
| `{type:"fill", id}` | returns `{username, email, password, totp}` | `GET /v1/identities/{id}/fill` (refused when `allowed=false`) |
| `{type:"totp", id}` | returns `{code}` | `GET /v1/identities/{id}/totp` |
| `{type:"otp-codes", id}` | returns `[{code, from, received_at}]` | `GET /v1/identities/{id}/otp-codes` |
| `{type:"save", id?, username, password}` | PATCH or POST | `PATCH /v1/identities/{id}` or `POST /v1/identities` |
| `{type:"disable-site"}` | adds eTLD+1 (computed server side via `ctx` response field `site`) to `veil.disabled` | none |

`allowed` is false when the server reports `match.allowed=false` (frame eTLD+1 differs from top eTLD+1); the popup may send `{type:"fill", id, override:true}` because the popup is trusted UI, content scripts cannot set `override`.

### 9.3 Field detection (`shared/detect.js`)

Collect `input:not([type=hidden]):not([type=submit]):not([type=reset]):not([type=button]):not([type=image]):not([type=file]):not([type=search]):not([type=url]):not([type=date]):not([type=time]):not([type=datetime-local]):not([type=range]):not([type=color]):not([type=checkbox]):not([type=radio]), textarea, select`, skipping `[data-veil-ignore]` and invisible elements (`offsetParent === null`, `visibility: hidden`, `pointer-events: none`, width or height 0).

Keyword bag per field: `type`, `name`, `id`, `className`, `placeholder`, `title`, `autocomplete`, `aria-label`, text of `element.labels`, `label[for=id]`, `closest('label')`, previous sibling text up to 40 chars; normalized lowercase, non-alphanumerics stripped, camelCase split.

Classification, first rule wins:
1. `autocomplete` in `username`, `email`, `tel`, `current-password`, `new-password`, `one-time-code` -> that kind.
2. `type=email` -> email; `type=tel` -> phone; `type=password` -> password (new-password when the form has two or more password fields or the bag matches `/confirm|repeat|retype|new/`).
3. bag `/e?mail/` -> email; `/phone|mobile|tel/` -> phone; `/otp|onetime|code|2fa|mfa|verification|token|authenticator/` with `maxlength` 4 to 8 or `inputmode=numeric` -> totp; `/user|login|nick|handle|account|member/` with text type -> username.
4. Exclusions: `/search|captcha|coupon|promo|zip|postal|card|cvv/` -> ignored.

Form kind: `signup` when any new-password field, or two or more identity-ish fields (email, phone, username) without a current-password, or the form's text content matches `/sign ?up|register|create (an |your )?account|join/`; `otp` when the focused field is totp; else `login`; ties resolve to login.

### 9.4 Inline UI and fill

On `focusin` of a classified field, create one custom element with a random tag name (`v-` plus 8 random lowercase letters), `attachShadow({mode:"closed"})`, containing a single `<button>` (veil mark) positioned `fixed` from `getBoundingClientRect()`, repositioned on `scroll` and `resize` (passive), removed on `blur` unless the menu is hovered. Menu per form kind: signup -> "New identity for <site>"; login -> one "Fill <label>" per match plus "Fill code" when `has_totp`; otp -> "Fill code" and "Code from inbox" (lists `otp-codes`). A `MutationObserver` on `documentElement` (childList, subtree, debounced 250 ms) rescans SPAs. Global off switch and per-site list in `chrome.storage.local` key `veil.disabled`.

Fill (`shared/fill.js`): per field `focus`, `keydown`, `keyup`, set the value through `Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set`, dispatch `input` and `change` (bubbles), `blur`, 20 ms between fields, 200 ms outline highlight. Signup fill writes email, username, password and every confirm-password field in one pass. Fill into a frame is refused unless `allowed` or `override`.

Autosave bar: on form `submit`, click on `[type=submit]`, or Enter in a password field, compare the current username and password values with the matched identity; when different or unmatched, show a one-node closed-shadow banner "Save to <label>?" / "Save as new identity for <site>?" with Save and Not now; Save sends `{type:"save"}`.

Popup (`activeTab` grants the current tab URL on click): current site, lock state with Unlock form, matched identities each with Fill, Copy username, Copy email, Copy password, Copy code; "New identity for this site"; latest inbox messages for the matched alias (`GET /v1/identities/{id}/messages?limit=3`) when the backend has an inbox; "Turn off on this site"; link to the dashboard. Keyboard commands and the context menu (`contexts: ["editable"]`) send `fill` or `new` to the frame that owns the focused element (`info.frameId`). Firefox: `shim.js` plus `background.scripts` is R2.

## 10. CLI (subcommands)

Same binary, stdlib `flag`, dispatch in `cmd/veil/main.go`. Offline commands open the data dir directly: `init`, `migrate`, `backup`, `restore`, `dkim`, `secret rotate-service-key`, `version`, `doctor --offline`. Every other command is an HTTP client against `--server` (default `http://127.0.0.1:8787` or the `listen` value from the config file) using `--token` or `<data>/cli.token` (written 0600 by `veil init` with scope `cli`). The data dir is `--data`, else `VEIL_DATA`, else `data` from the config file, else `./data`; when none is set, `./data` does not exist and `$HOME/.veil` holds a database, `$HOME/.veil` is used, so the setup guide's `veil init --data ~/.veil` works from any directory. Every command section 10 lists is callable with a `cli` token: the route tables of section 6 carry `C` on each route the CLI uses (the only exception is `DELETE /v1/identities/{id}?purge=1`, which needs a session). On `423` the CLI prompts for the master password (`x/term.ReadPassword`), calls `/v1/vault/unlock`, and retries once.

```
veil init [--data ./data] [--kdf-mem-kib 65536] [--recovery-kit out.txt] [--device-key]
veil serve [--config veil.toml] [--listen 127.0.0.1:8787] [--public-url URL] [--data DIR] [--tls-cert F --tls-key F | --acme-host H] [--insecure] [--smtp-listen :2525] [--smtp-hostname mx.example.com] [--submission-listen :587] [--log-level info] [--unlock-from CIDR,...]
veil unlock | veil lock | veil status
veil passwd                      (change master password)
veil recover                     (recovery key -> new password; prints new key)
veil device-key enable|disable
veil identity new <site> [--label L] [--email] [--username] [--password] [--domain D] [--format words]
veil identity ls [--q text] [--deleted] | show <id> | rm <id> [--purge] | restore <id> | totp <id> | gen <id> email|username|password
veil alias ls [--identity ID] | disable <addr> | enable <addr> | forward <addr> on|off | policy <addr> unrestricted|approval|locked | rm <addr> | restore <addr> | sync <addr>
veil contact ls <alias> | approve <id> | block <id> | new <alias> <email>   (prints the reverse alias)
veil requests | veil requests approve|block <contact id>
veil inbox ls [--alias A] [--held] [--unread] | read <id> | raw <id> | release <id> | reply <id> < body.txt
veil send --from <alias> --to <addr>[,addr] [--subject S] < body.txt
veil outbox ls | retry <id> | rm <id>
veil dest add email|phone <address> | verify <id> <code> | resend <id> | default <id> | ls | rm <id>
veil domain add <name> --backend cloudflare_rules|cloudflare_worker|native_smtp [--zone ID] [--catch-all reject|auto_create] | ls | show <name> | dns <name> | check <name> | reconcile <name> | worker <name> | rm <name>
veil cloudflare zones
veil dkim keygen <domain> | rotate <domain>          (offline; needs service.key)
veil secret set <key> [--stdin] | ls | rm <key>
veil secret rotate-service-key [--yes]               (offline, server stopped; re-encrypts every S row under a new service.key)
veil settings get | set <key> <value>
veil token new --name N --scope cli|smtp [--expires 30d] | ls | revoke <id>
veil pair                                             (prints a pairing code valid 5 minutes)
veil import <file.csv> [--format auto|bitwarden|onepassword|chrome|lastpass|generic] [--map label=Title,...] [--dry-run]
veil export --format json|csv [--out F]               (prompts for the master password)
veil backup <file>  (VACUUM INTO; also copies service.key next to it only with --with-service-key)
veil restore <file> [--data DIR]
veil doctor [--offline]
veil pw [--len 20] [--no-symbols] | veil pw --words 5
veil version
```

Exit codes: 0 ok, 1 error, 2 usage, 3 vault locked and no TTY to prompt, 4 server unreachable. Output is plain text tables; `--json` on any `ls|show` command prints the API response.

## 11. Web UI (screens, with the exact information on each)

Vanilla HTML, CSS and JS in `ui/`: `index.html` (templates in `<template>` tags), `app.js` (hash router, `api()` wrapper that adds `X-Veil-Request: 1` and handles 401, 423, 429), `views/*.js` (one file per screen), `app.css`. Served from `embed.FS`. No inline scripts (CSP). Exactly three nav items: Identities, Inbox, Settings, plus a Requests badge on Inbox. Copy uses plain punctuation and no emoji.

1. Setup (first run): master password twice with strength meter (zxcvbn-style length and class check in 30 lines); Argon2 memory slider 19 MiB to 256 MiB with a measured time estimate (runs one derivation server side via `POST /v1/setup?benchmark=1`); setup token field when not on loopback. Then the recovery key screen: the 43 characters in groups, Download kit (text file with instance id, date, key), Copy, and three randomly chosen groups to type back before Continue. Final line: "Losing both your password and this key means the vault cannot be recovered."
2. Unlock / Login: password field, Unlock button, error with remaining attempts after the fifth failure, link "Recover with recovery key" (recovery key field plus new password twice).
3. Identities: search box filtering as you type on label, sites and username; chips Favorites, Has alias, Trash; table rows: favorite star, label, primary site, alias address with status dot (green active, grey disabled, red not synced), destination, last inbound, created; checkbox multi-select with Delete and Disable alias; New identity button (dialog: label, site, checkboxes email, username, password, domain picker, destination picker, alias format); the default identity pinned as a card on top with its alias and phone.
4. Identity detail: header with label (editable), favorite, Set as default, Delete, Restore (in Trash). Field rows each with Copy, Reveal, Generate, Delete: Email alias (address, status toggle active/disabled, Forwarding on/off when the domain has an inbox, Policy select, Destination select, Display name, counters forwarded/held/blocked/replied, last inbound), Username, Password (history of 5 with dates behind "History"), TOTP (current code, countdown ring, period, Copy; add via otpauth URI or secret paste), Notes. Sites list with add/remove. Other information: custom fields list with Add (kind, label, value, sensitive), each masked when sensitive with Reveal. Tabs: Messages (this alias's inbox subset), Contacts (address, name, status, reverse alias with Copy, counts, Approve, Block, New contact which prints the reverse alias to paste into any mail client).
5. Inbox: filter bar (identity, channel, status All/Held/Unread, search); list rows: identity label, contact name or address, subject, snippet, time, status icon; detail pane: headers (from, to, date, auth result badge), text view by default, "Show HTML" opens the sandboxed iframe with "Load remote images", attachments list with download, Reply (textarea, Send from <alias>), Forward now (for held or forwarding-off), Mark read, Delete, Raw. Compose button: From alias picker, To, Cc, Subject, body, attachments.
6. Requests (tab inside Inbox, badge count): pending contacts grouped by alias with held count, latest subject and time; Approve (releases and forwards) and Block (discards) per row; hint "Locked aliases drop unknown senders without a request."
7. Trash: soft-deleted identities with days remaining, Restore, Purge now.
8. Outbox (under Settings > Delivery): queued and failed sends with kind, alias, recipient, attempts, next attempt, error, Retry, Remove.
9. Settings
   - Vault: idle lock dropdown (Never, 15 min, 1 h, 12 h, 24 h), Change password, Rotate recovery key, Headless unlock (device key) toggle with warning text, Export (password required, JSON or CSV).
   - Destinations: list with verified state, default marker, health; Add (email or phone), Verify code entry, Resend, Delete.
   - Domains: list with backend, DNS status, rules used out of 200 (rules mode), catch-all setting; Add domain wizard: pick backend; for Cloudflare show Cloudflare API token field (saved to secrets) and zone picker with routing enabled state; checklist table (check, expected, found, ok) with Re-check; worker mode shows the script, wrangler.toml, secret (once) and Reachability check; native shows MX, SPF, DKIM, DMARC, PTR records with Copy.
   - Delivery: egress mode (None, Relay, Direct), relay host, port, TLS, username, password (secret), "Relay signs DKIM" toggle, Send test mail to a destination; display name mode; banner toggle; reverse alias includes sender toggle.
   - Defaults for new identities: alias format, domain, destination, policy, forwarding, keep copy, password length and classes. Note: "Changing defaults never changes existing identities."
   - Extension and tokens: Pair a browser (shows a 9-digit code and countdown); token list with name, scope, origin, created, last used, Revoke; Create CLI or SMTP token.
   - Import: file drop, detected format, column mapping table (target field per column, extra columns to notes or ignore), preview of 5 rows, Import; result count.
   - Audit: last 200 events with time, actor, event, detail.
   - About: version, instance id, doctor results with Run again.

## 12. Package layout and Go deps (each dep justified)

```
cmd/veil/main.go                      subcommand dispatch (stdlib flag), version var via ldflags
internal/version/                     Version, Commit
internal/ids/                         New() 26-char base32 ids, UUIDv4 formatting for the uuid alias format
internal/config/                      flags > env (VEIL_*) > flat veil.toml (key = "string" | int | bool, # comments, no tables) > defaults; validation (TLS rule)
internal/model/                       plain structs for every table
internal/store/                       Open (pragmas), migrations (embed.FS, user_version), Tx helpers; per-area query files owned by feature steps:
                                      identity_q.go alias_q.go contact_q.go message_q.go outbox_q.go domain_q.go destination_q.go auth_q.go settings_q.go job_q.go audit_q.go
internal/crypto/                      Argon2id+HKDF KEK, Wrap/Unwrap, blob codec (classes V/M/S, AAD), X25519 seal/open, recovery key encode/decode, Zero()
internal/vault/                       State, Unlock/UnlockWithDevice/Lock, idle timer, Enc/Dec (V or M by lock state), EncS/DecS, site index, M to V sweep
internal/auth/                        sessions, bearer tokens (prefix, hash, scope, origin), pairing codes, CSRF and security-header middleware, unlock_from gate, setup token
internal/ratelimit/                   sliding windows (memory) + rate_counter (persistent), Retry-After helpers
internal/audit/                       Log(actor, event, detail) with address hashing
internal/identity/                    identity service: create with want[], history, custom fields, soft delete/restore/purge, site normalization via publicsuffix
internal/gen/                         password (rejection sampling), passphrase, username, alias local parts; gzip-embedded EFF short list 1 and large list; reserved names
internal/totp/                        RFC 4226/6238 (SHA1/256/512, 6..10 digits, period), otpauth URI parse/format, base32 (stdlib encoding/base32)
internal/alias/                       create/validate local parts, status transitions, policy Evaluate(), reverse token generation and parsing, VERP parsing
internal/backend/                     Backend interface, Caps, registry by domain.backend
internal/backend/cloudflare/          REST client (zones, routing, rules, catch_all, addresses), rules-mode mapping, worker-mode setup, reconcile, verify poll job handlers
internal/backend/native/              DKIM keygen/rotate, DNS record set, checks
internal/dns/                         MX/TXT/PTR probes with timeouts and cache, SPF relay include table, record builders
internal/mail/                        Inbound, Decision, Pipeline impl (pipeline.go, policy.go), forward.go, reply.go, compose.go, headers.go (sanitize, strip lists), banner.go, loop.go, otpcodes.go
internal/mail/auth/                   DKIM verify wrapper (go-msgauth), alignment, Authentication-Results build/strip, DMARC annotate
internal/mail/dkim/                   sign wrapper, key material from S-class
internal/mail/egress/                 Sender, relay driver (go-smtp client + go-sasl), direct driver (MX, STARTTLS), outbox worker with backoff, bounce correlation
internal/mail/ingress/smtp/           go-smtp Backend/Session for port 25, RCPT decisions, limits
internal/mail/ingress/submission/     go-smtp AuthSession for 587, token auth, From ownership, compose builder
internal/mail/ingress/cloudflare/     /ingress/cloudflare handler: HMAC, window, dedupe
internal/httpapi/                     server.go (mux, middleware chain, JSON helpers, error model), handlers by area: setup_auth.go vault.go tokens.go identities.go generate.go aliases.go contacts.go domains.go destinations.go messages.go view.go outbox.go settings.go import_export.go audit_doctor.go hooks.go
internal/importer/                    CSV sniffing (Bitwarden, 1Password, Chrome, LastPass, generic), mapping, YYYY-MM-DD normalization
internal/jobs/                        ticker, job table runner, purge, held expiry, dedupe sweep, dns check, optimize
internal/web/                         embed.FS of ui/, cache headers, index fallback, build version query
internal/cli/                         all subcommands, HTTP client, password prompt (x/term)
internal/phone/ (R2)                  Provider interface, TwiML builder (encoding/xml), PIN command parser, STOP/HELP
internal/phone/twilio/ (R2)           REST client, signature verify, hook handlers
internal/phone/telnyx/ (R2)           Ed25519 verify, messaging client, TeXML reuse
ui/                                   index.html app.js app.css views/{setup,unlock,identities,identity,inbox,requests,trash,settings}.js
extension/                            manifest.json sw.js content.js popup.html popup.js popup.css options.html options.js shared/detect.js shared/fill.js shim.js icons/
deploy/                               Dockerfile docker-compose.yml veil.service veil.example.toml cloudflare/worker.js cloudflare/wrangler.example.toml caddy.example
docs/                                 SETUP_10_MIN.md SETUP_CLOUDFLARE.md SETUP_SMTP.md SETUP_PHONE.md EXTENSION.md CLI.md API.md THREAT_MODEL.md
testdata/                             .eml fixtures, worker and Twilio payloads, CSV exports, extension fixture pages
NOTICE                                EFF wordlists (CC BY 3.0), third-party licenses
```

Go version: `go 1.25` in go.mod (stdlib `crypto/hkdf` needs 1.24, `crypto/ecdh` 1.20, ServeMux patterns 1.22; nothing needs 1.26). CI builds with 1.25 and runs `go vet`, `govulncheck`, `go test -race`, a size gate and an RSS gate.

Direct dependencies (R1):
- `modernc.org/sqlite`: pure-Go SQLite, no cgo, static binary from distroless; the only database; about 8 MB of the binary. Transitives (modernc libc, mathutil, memory, go-strftime, go-humanize, go-isatty, bigfft) come with it.
- `golang.org/x/crypto`: `argon2` (KDF), `chacha20poly1305` (XChaCha, not in stdlib), `acme/autocert` (built-in TLS so no reverse proxy is required). HKDF and X25519 come from stdlib.
- `golang.org/x/net`: `publicsuffix` (eTLD+1 for site matching, cross-frame fill guard and DKIM relaxed alignment; the full list including the private section so github.io style suffixes are never collapsed) and `idna` (address normalization). About 300 KB.
- `golang.org/x/term`: no-echo password prompt in the CLI.
- `golang.org/x/sys`: `RLIMIT_CORE=0` on Linux; already transitive via sqlite.
- `github.com/emersion/go-smtp` plus `github.com/emersion/go-sasl`: SMTP server for 25 and 587 with RCPT-time callbacks, and the client for relay and direct egress. Hand-writing an RFC 5321 server is a security risk; this one is small and widely used.
- `github.com/emersion/go-message`: RFC 5322 and MIME header parsing and header-only rewriting with body passthrough; stdlib `net/mail` cannot rewrite and re-serialize.
- `github.com/emersion/go-msgauth`: DKIM sign and verify, DMARC lookup, Authentication-Results formatting; reply authorization and outbound signing depend on it and DKIM canonicalization is error-prone to reimplement.

Removed: `github.com/google/uuid` (ids are 16 random bytes; the uuid alias format is formatted by hand). Deliberately not used: cobra/urfave, chi/gin, ORMs and sqlc, zap/logrus (`log/slog`), TOML library (flat parser is 40 lines because secrets live in the DB), Cloudflare/Twilio/Telnyx SDKs, HTML sanitizer (CSP-isolated view route instead), TOTP library, JS frameworks or bundlers. R2 optional: `blitiri.com.ar/go/spf` behind the SPF opt-in; a vendored MIT JS QR decoder.

Build: `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/SwathiMystery/veil/internal/version.Version=$(git describe)" ./cmd/veil`. Expected 14 to 18 MB; CI fails above 20 MB. Dockerfile: `golang:1.25-alpine` builder -> `gcr.io/distroless/static:nonroot`, `USER 65532`, `VOLUME /data`, `EXPOSE 8787 2525 587`, `ENV GOMEMLIMIT=128MiB`. Compose maps `25:2525` and `587:587`. systemd unit: `DynamicUser=yes`, `StateDirectory=veil`, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `ProtectSystem=strict`, `Environment=GOMEMLIMIT=128MiB`, `LoadCredential=service.key:/etc/veil/service.key` with `VEIL_SERVICE_KEY_FILE=%d/service.key`.

## 13. Build order (ordered list of implementation steps sized for ~8-10 parallel agents, each step names the files it owns so agents do not collide)

Contracts every agent codes against are the interfaces in sections 7.1, 7.5, 7.6, 8.1 and the signatures below. Step 0 lands them first; later agents do not edit files they do not own, and request changes to shared files through the step 0 owner.

```go
// internal/crypto
type Params struct{ MemKiB, Time, Par uint32 }
func DeriveKEK(password, salt []byte, p Params) []byte
func Wrap(key, pt []byte, aad string) ([]byte, error)      // XChaCha, random nonce, class byte supplied by caller via WrapClass
func Unwrap(key, blob []byte, aad string) ([]byte, error)
func Seal(pub, pt []byte, aad string) ([]byte, error)      // class M
func Open(priv, blob []byte, aad string) ([]byte, error)
func AAD(table, id, col string) string
func Zero(b []byte)
// internal/vault
func (v *Vault) Unlock(ctx, password []byte) error ; UnlockWithDevice(ctx) error ; Lock() ; Locked() bool
func (v *Vault) Enc(table, id, col string, pt []byte) ([]byte, error)   // V when unlocked, M when locked
func (v *Vault) Dec(table, id, col string, blob []byte) ([]byte, error) // ErrLocked when needed and locked
func (v *Vault) EncS(table, id, col string, pt []byte) ([]byte, error) ; DecS(...)
func (v *Vault) SiteLookup(etld1 string) []string ; SiteSet(identityID string, sites []string)
// internal/httpapi
type Deps struct{ Store; Vault; Auth; Identity; Alias; Mail; Backends; Jobs; Settings; Audit }
func New(cfg config.Config, d Deps) http.Handler
type Area interface{ Register(mux *http.ServeMux, d Deps) }   // one per handler file
```

Step 0 (one agent, blocks everything, target one day): `go.mod` (go 1.25, direct deps), `Makefile`, `.github/workflows/ci.yml` (vet, test -race, govulncheck, size and RSS gates), `NOTICE`, `README.md` skeleton, `cmd/veil/main.go` (dispatch to stubs), `internal/version`, `internal/ids`, `internal/config`, `internal/model`, `internal/store/{store.go,migrate.go,tx.go,migrations/0001_init.sql}` (the exact DDL of section 5), `internal/crypto` with tests, `internal/httpapi/{server.go,json.go,errors.go,middleware_stub.go}`, interface-only files `internal/mail/mail.go`, `internal/mail/egress/egress.go`, `internal/backend/backend.go`, `internal/phone/phone.go`.

Wave 1 (ten agents in parallel, each with unit tests in their own packages):

1. Vault and identity: `internal/vault/*`, `internal/identity/*`, `internal/gen/*` (plus the gzipped wordlists under `internal/gen/data/`), `internal/totp/*`, `internal/store/identity_q.go`, `internal/store/settings_q.go`.
2. Auth: `internal/auth/*`, `internal/ratelimit/*`, `internal/audit/*`, `internal/store/auth_q.go`, `internal/store/audit_q.go`, `internal/httpapi/middleware.go` (replaces the stub), `internal/httpapi/setup_auth.go`, `internal/httpapi/vault.go`, `internal/httpapi/tokens.go`.
3. Mail core: `internal/mail/{pipeline.go,policy.go,forward.go,reply.go,compose.go,headers.go,banner.go,loop.go,otpcodes.go}`, `internal/mail/auth/*`, `internal/mail/dkim/*`, `internal/alias/*`, `internal/store/{alias_q.go,contact_q.go,message_q.go}`, `testdata/eml/*`.
4. Egress and outbox: `internal/mail/egress/{relay.go,direct.go,outbox.go,bounce.go}`, `internal/store/outbox_q.go`, `internal/jobs/*` (ticker, job runner, purge, held expiry, dedupe sweep), `internal/store/job_q.go`.
5. Ingress: `internal/mail/ingress/smtp/*`, `internal/mail/ingress/submission/*`, `internal/mail/ingress/cloudflare/*`, `deploy/cloudflare/worker.js`, `deploy/cloudflare/wrangler.example.toml`, `testdata/ingress/*`.
6. Backends and DNS: `internal/backend/cloudflare/*` (REST client against `httptest` fixtures, rules mode, worker mode, reconcile, verify poll), `internal/backend/native/*`, `internal/dns/*`, `internal/store/{domain_q.go,destination_q.go}`.
7. HTTP API A: `internal/httpapi/{identities.go,generate.go,settings.go,import_export.go,audit_doctor.go}`, `internal/importer/*`, `testdata/csv/*`.
8. HTTP API B: `internal/httpapi/{aliases.go,contacts.go,domains.go,destinations.go,messages.go,view.go,outbox.go,hooks.go}`.
9. Web UI: `ui/*`, `internal/web/*`.
10. Extension, CLI, deploy, docs: `extension/*`, `internal/cli/*`, `deploy/{Dockerfile,docker-compose.yml,veil.service,veil.example.toml,caddy.example}`, `docs/*`, `testdata/extension/*` (fixture pages).

Wave 2 (after wave 1 merges; three agents): integration tests in `internal/e2e/` (in-process server, go-smtp client, full forward and reply round trip, Cloudflare ingress with a fake worker, rules mode against a fake Cloudflare API); size and RSS measurement scripts under `scripts/`; the 10-minute setup walkthrough verified by hand against a real Cloudflare zone and documented in `docs/SETUP_10_MIN.md`.

Wave 3 (R2, parallel): phone (`internal/phone/*`, `internal/httpapi/phone.go`, `internal/store/phone_q.go`, `migrations/0002_phone.sql`, `ui/views/phone.js`), share links (`internal/share/*`, `internal/httpapi/share.go`, `ui/share.html`), SPF opt-in (`internal/mail/auth/spf.go`), QR enrollment (`ui/vendor/qr.js`), Firefox packaging, HIBP (`internal/hibp/*`), broker checklist (`internal/brokers/*`, `data/brokers.json`).

Definition of done per step: `go vet` clean, tests pass with `-race`, no new dependency without a line in section 12, every user-facing string free of em dashes and emoji, and handlers return the exact shapes of section 6.

## 14. Out of scope

Never, because they are services or regulated products: VPN or DNS filtering (point to WireGuard, Tailscale, Pi-hole, NextDNS); identity theft insurance; eSIM or any carrier number (the non-VoIP number that passes bank SMS checks cannot be software); virtual card issuance (no PANs stored unless the user pastes one into a sensitive custom field; a BYO Privacy.com adapter may come later, off by default); dark web, SSN or credit header monitoring beyond bring-your-own-key HIBP; data broker removal automation, headless browsers, CAPTCHA solving (R2 ships a checklist generator only and states that removals re-list); AI assistants, LLM call screening, automatic credential rotation; native mobile apps, Mac or Windows wrappers; Email Guard style scanning of the user's real mailbox; hosted multi-tenant operation or sharing one HIBP key; client-side end-to-end encryption claims.

Deferred from R1 (in R2 or R3 as listed in the release plan): phone aliases, share links, categories, SPF-aligned reply authorization, Postfix LMTP mode, Mailgun, Postmark and SES ingress drivers and HTTP egress drivers, PGP to destination, tracking-pixel stripping, QR enrollment, Firefox and Safari packaging, SimpleLogin and addy.io passthrough and API emulation, routing-number pools, WebAuthn PRF unlock, multi-user instances, PWA push notifications.

## 15. Test plan

Unit tests (every wave 1 agent ships them):
- `crypto`: round trip for V, M and S; tamper detection on every byte position of a sample blob; AAD mismatch across table, row and column fails; Argon2 floor enforced; recovery key encode/decode including spaced and hyphenated input; XChaCha20-Poly1305 known-answer vector from the libsodium test suite; HKDF RFC 5869 vectors.
- `vault`: unlock with wrong password fails without leaking timing beyond Argon2; lock zeroes keys (inspect the slices); M-class rows written while locked decrypt after unlock and are re-encrypted to V by the sweep; site index updates on PATCH; idle timer fires.
- `totp`: RFC 6238 Appendix B vectors for SHA1, SHA256, SHA512 at all listed timestamps; otpauth URI parse and format round trip; digits 6 to 10; period 15, 30, 60.
- `gen`: rejection sampling distribution test over 10^6 draws (chi-square within bounds); passwords satisfy min_digits and min_symbols; reserved local parts never emitted in 10^5 draws; `site` format strips to `[a-z0-9]`.
- `alias`: status transition table (active, disabled, deleted, purge) including burned reuse rejection; policy Evaluate matrix over policy x contact status x alias status x identity deleted (36 cases, table driven); reverse token parsing with and without the sender suffix; VERP parsing.
- `mail`: golden tests over `testdata/eml` fixtures for forward construction (headers removed, added, display name sanitized including the `(x at y)` injection case, Reply-To rewritten, body bytes identical); reply rebuild (scrubbed headers, reverse alias and destination replacement in text and HTML parts, PGP parts dropped, banner removed); loop guard; OTP code extraction (subjects and bodies in six languages of "your code is"); 200-header-line limit; CR/LF stripping on compose; the reply authorization matrix (each of the five rules failing alone yields rejection, all passing yields relay) using DKIM-signed fixtures generated at test time with a test key served from an in-process DNS resolver stub.
- `mail/auth`: DKIM verify against fixtures signed with sha256 relaxed/relaxed and simple/simple; alignment relaxed vs strict; pre-existing Authentication-Results with our authserv-id stripped.
- `egress`: relay driver against an in-process go-smtp server recording AUTH and envelopes; direct driver against a stub MX resolver; outbox backoff schedule; permanent vs temporary classification; bounce correlation and destination health after three hard bounces.
- `ingress/smtp`: in-process server on a random port; RCPT matrix (foreign domain 550 5.7.1, unknown 550 5.1.1, deleted 550, disabled accept then discard, rate limit 450, reserved prefixes before plus-stripping); DATA size cap 552; 250 only after commit (inject a failing store and expect 451); no AUTH advertised on 25.
- `ingress/submission`: AUTH required, STARTTLS required, token scope check, From ownership 553, reverse alias unmasking.
- `ingress/cloudflare`: HMAC match and mismatch, timestamp window, dedupe within 24 h, 550 path, per-alias 429.
- `backend/cloudflare`: `httptest` server emulating zones, routing status, rules CRUD, catch_all, addresses with verification; create, disable, soft delete with each catch-all state (disabled, drop, forward, worker), purge, restore, reconcile with unmanaged and missing rules, 429 requeue, 400 on unverified destination.
- `dns`: record builders for every mode including the combined Cloudflare plus relay SPF; checks against a stub resolver.
- `auth`: session cookie attributes, CSRF triple check (missing header, bad Sec-Fetch-Site, mismatched Origin), bearer prefix and hash, scope denial on every route marked S-only, origin binding, pairing attempts burn after 5, rate limiters including the persistent counters across a reopen, setup gate from non-loopback without token, `unlock_from`.
- `httpapi`: one table-driven test per route asserting method, auth, 423 behaviour and response shape against the JSON schemas written down from section 6 (kept in `internal/httpapi/testdata/schemas`).
- `importer`: fixture exports from Bitwarden, 1Password, Chrome, LastPass and a generic file; sniffing, mapping, date normalization, extra columns to notes.
- `config`: precedence flags > env > file > defaults; TLS rule error; flat file grammar edge cases.

Integration (`internal/e2e`, wave 2): boot the server with a temp data dir; setup through the API; add a native domain with a test DKIM key; send mail into the SMTP listener; assert the outbox row, deliver it to an in-process relay stub; capture the forwarded message; reply to it from a stub Gmail (signed with a test DKIM key published through the stub resolver); assert the relayed message From, To, headers and body; repeat through the Cloudflare ingress with a fake worker; rules mode end to end against the fake Cloudflare API including destination verification polling; lock the vault mid-run and assert forwarding continues while identity reads return 423; purge job burns the address and the SMTP listener now returns 550.

Extension: `testdata/extension/*.html` fixture pages (plain login, signup with confirm password, OTP page, React-style controlled inputs, cross-origin iframe login, search-box decoy, shadow-DOM form); a Go test helper launches headless Chrome when `CHROME_BIN` is set, loads `shared/detect.js` and `shared/fill.js` into each page and asserts classification and that filled values survive React's onChange; skipped in CI when Chrome is absent. Manual checklist in `docs/EXTENSION.md` for pairing, 423 unlock, cross-origin refusal and the autosave bar.

Fuzz (`go test -fuzz`, run nightly for 10 minutes each): `mail.ParseHeaders`, `mail.BuildForward`, `mail.BuildReply`, `alias.ParseLocalPart`, `ingress/cloudflare` HMAC header parsing, `importer.Sniff`, `config.ParseFlat`.

Gates in CI: stripped binary size under 20 MB (`stat` after build); idle RSS under 50 MB measured 60 s after unlock with one domain and 50 identities (`/proc/self/status` VmRSS via a `veil doctor --rss` flag); unlock peak under 160 MB; `govulncheck` clean; no em dash or emoji in `ui/`, `extension/`, `docs/`, or Go string literals (grep gate); `go mod tidy` produces no diff; `go.mod` directive equals `go 1.25`.

Acceptance (manual, before tag): the 10-minute setup on a laptop behind NAT with a real Cloudflare zone and a Gmail destination; worker mode through a Cloudflare Tunnel with a forward and a reply round trip to Gmail checked for DMARC pass in Gmail's "Show original"; native mode on a VPS with port 25 and the DNS checklist all green; extension signup and login on five real sites; CSV import from Bitwarden; restore from `veil backup`; recovery flow with the recovery kit.