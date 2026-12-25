# How to use veil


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

The server starts locked; the first command that needs the vault asks for the master password once. The last line prints an alias such as `quiet.harbor42@example.com`, a username and a password. Mail to the alias lands in your Gmail. The web UI is at <http://127.0.0.1:8787>. Full walkthrough: [docs/SETUP_10_MIN.md](SETUP_10_MIN.md).

**Add the browser extension.** Open `chrome://extensions`, turn on Developer mode, choose Load unpacked and pick the `extension/` folder. In veil go to Settings, then Extension and tokens, then Pair a browser, and type the nine-digit code into the extension's options page. From then on signup pages get a "New identity for this site" button and login pages fill themselves. Details: [docs/EXTENSION.md](EXTENSION.md).

**Want the inbox, sender approval and replies too?** Put veil on a small VPS (or behind a Cloudflare Tunnel on the laptop) and switch the domain to worker mode. Cloudflare still receives the mail; a 40-line Email Worker hands it to veil. Twenty minutes: [docs/SETUP_CLOUDFLARE.md](SETUP_CLOUDFLARE.md). Docker, Compose, systemd and Caddy files are in [deploy/](../deploy/).

**Want nobody else in the path?** Point your domain's MX at veil's own SMTP listener. You need a public IP with port 25 and the usual DNS records, which veil prints for you and checks. [docs/SETUP_SMTP.md](SETUP_SMTP.md).

**Already have a password manager?** Export a Bitwarden CSV (or any CSV with a header row) and import it from Settings. Every row becomes an identity; you can add aliases to them later.

**Bring your phone.** The web UI is responsive, so a bookmark on your phone's home screen is the mobile app. Phone number masking itself is on the roadmap.

### If you are a developer

**Everything is an API.** Every screen in the UI is a JSON call under `/v1`, documented route by route in [docs/API.md](API.md). Create a token once and script the rest:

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

**Or use the CLI as the SDK.** Every `ls` and `show` command takes `--json` and prints the raw API response, so shell pipelines work: `veil --json identity ls | jq '.items[].alias.address'`. Exit codes are stable (0 ok, 1 error, 2 usage, 3 locked without a terminal, 4 server unreachable). [docs/CLI.md](CLI.md).

**Feed it mail from anywhere.** The Cloudflare ingress is a plain HTTPS endpoint: POST the raw message to `/ingress/cloudflare` with an HMAC over the timestamp, envelope and body hash, and veil runs its normal pipeline. Anything that can make an HTTP request (a Postfix pipe, a Lambda, another mail provider's webhook) can be a mail source.

**Extend it in Go.** A mail backend is one interface (`internal/backend`); the Cloudflare and native implementations are the examples. An import format is a column map in `internal/importer`. Routes register themselves per file in `internal/httpapi`, so a new area never touches the server. The full design is in [docs/SPEC.md](SPEC.md); the shared contracts are in [docs/CONTRACTS.md](CONTRACTS.md).

**Test in seconds.** `make test` runs the unit suites with the race detector, `make smoke` boots a real binary and walks the API, SMTP, CLI and UI, and `scripts/demo.sh` gives you a seeded instance to click around in.

## Security model in short

- **Master password, never stored.** Argon2id (64 MiB, t=3 by default; floor 19 MiB, t=2; bounded above) then HKDF wraps a random vault key. A 43 character recovery key wraps the same key; recovery rotates everything and revokes every session and token.
- **Three classes of encrypted columns.** V: everything about you, readable only while unlocked. M: mail subjects and bodies, sealed to an X25519 key so they can be written while locked and read only when unlocked. S: operational secrets (Cloudflare token, relay password, DKIM keys) under a key file outside the database, so forwarding keeps working while locked.
- **Plaintext by necessity, and documented.** Alias, destination and contact addresses, Message-IDs, counters, timestamps, audit log. A copy of `veil.db` alone reveals routing metadata, not vault contents or mail.
- **Every ciphertext is bound to its table, row and column.** `PRAGMA secure_delete`, key zeroing on lock, `RLIMIT_CORE=0`.
- **Web UI.** SameSite=Strict cookie plus Sec-Fetch-Site, Origin and a custom header on every mutation. Strict CSP, no inline script. Mail HTML only inside a sandboxed iframe on a separate route with a short-lived token.
- **Extension.** Tokens are scoped and origin bound. The content script never holds one. Fills are refused across origins. Pairing codes burn after five attempts.
- **Mail.** 550 at RCPT for unknown and deleted aliases (no backscatter). Reverse alias replies relay only after the five-rule check above. Ingress webhooks are HMAC signed with a 300 second window and 24 hour dedupe. Rate limits on everything that can be brute forced, behind a process-wide Argon2 semaphore.
- **Limits.** A compromised machine while unlocked sees everything. A device key for headless unlock makes the data directory sufficient to read the vault. Inbound mail is read in clear to apply policy.

Full adversary table: [docs/THREAT_MODEL.md](THREAT_MODEL.md). Report vulnerabilities per [SECURITY.md](../SECURITY.md).

Back to the [README](../README.md).
