# Threat model

This is the plain prose version of docs/SPEC.md section 2. It says what veil
protects, against whom, and where the protection stops. veil is one Go
binary a person runs on a machine they own. The honest boundary is stated
up front: the vault is encrypted at rest under a master password, but the
process holds the vault key while unlocked because it must hand plaintext
to the browser extension and must read inbound mail to apply policy. This
is server-side encryption at rest, not browser end-to-end encryption, and
veil does not call itself zero-knowledge.

## What is being protected

In order of importance:

1. Vault secrets: passwords, TOTP secrets, usernames, notes, custom fields,
   identity labels, site lists and password history.
2. The alias inbox. Every alias is a password reset channel for the account
   it was created for, so reading inbound mail or redirecting forwarding is
   account takeover somewhere else.
3. The right to send as an alias, which is impersonation of the user toward
   the sites they signed up on and a risk to the domain's reputation.
4. The routing table: which alias forwards to which destination. It reveals
   the real address and which aliases belong to the same person.
5. Operational credentials: the Cloudflare API token, the relay SMTP
   password, DKIM private keys, worker HMAC secrets, Twilio or Telnyx
   secrets (R2), and extension and CLI tokens.
6. Availability of forwarding. A lost one-time code matters.

## Key classes

Section 4 of the spec defines four classes of stored data; the adversary
table below refers to them.

- V: encrypted under the vault key. Readable only while the vault is
  unlocked.
- M: sealed to the mailbox public key. Writable at any time (so mail can be
  stored while locked), readable only while unlocked.
- S: encrypted under the service key file, which lives outside the
  database. Readable while locked; this is what lets forwarding continue
  when the vault is locked.
- P: plaintext. Used only where routing or indexing needs it, and the spec
  names the reason for each column.

## Adversaries

### A1: an offline copy of veil.db

Someone with a backup, a stolen disk or a database dump gets the alias,
destination and contact addresses, Message-IDs, counters, timestamps, the
audit log and Cloudflare rule ids. They do not get vault fields (V),
message subjects or bodies (M) or operational credentials (S).

Controls: Argon2id with 64 MiB and three passes by default and a floor of
19 MiB and two passes; a random salt; a random vault key; additional
authenticated data that binds every ciphertext to its table, row and
column so blobs cannot be moved between records; PRAGMA secure_delete so
deleted rows are overwritten; and the documentation recommends full disk
encryption on top.

### A2: veil.db plus service.key

Everything in A1, plus the operational credentials. The attacker can send
through the relay, edit Cloudflare rules and read the bytes of queued
outbound mail. They still do not get the vault (V) or stored mail (M).

Controls: service.key lives outside the database and can be supplied from
an environment variable or a Docker secret instead of a file next to the
data; `veil secret rotate-service-key` (offline, with the server stopped)
re-encrypts every S row under a new random key and replaces service.key,
so a leaked copy of the old key can no longer read the database.

### A3: veil.db plus device.key

The device key exists only when the user has turned on headless unlock so
a server can come back from a restart with the vault open. Someone holding
both files gets everything.

Controls: the documentation states that enabling the device key is
equivalent to leaving the vault unlocked on that machine. It is
recommended only on servers where the extension must survive restarts and
can be turned off with `veil device-key disable`.

### A4: a network attacker between the browser and veil

Gets nothing. Does not get cookies, tokens or passwords.

Controls: `veil serve` refuses to listen on a non-loopback address without
TLS unless `--insecure` is passed; HSTS; Secure cookies; the extension
refuses `http://` servers other than 127.0.0.1 and localhost.

### A5: a malicious website visited with the extension installed

Gets nothing. Does not get fill data for other hosts or the bearer token.

Controls: the content script holds no token and makes no network requests.
The service worker derives the frame's host from `sender.url` and the top
level host from its own registry of frame 0 for the tab, never from the
message payload. A fill is refused when the frame's registrable domain
(eTLD+1) differs from the top frame's. Messages are accepted only from the
extension's own id. There is no `window.postMessage` handling. The inline
UI uses a randomized custom tag name with a closed shadow root.

### A6: a cross-site attacker against the web UI

Covers CSRF, clickjacking and XSS. Gets nothing: no state changes, no
secrets.

Controls: the session cookie is SameSite=Strict; every cookie
authenticated mutation must also pass a `Sec-Fetch-Site` check, an
`Origin` equality check and carry the header `X-Veil-Request: 1`; there
are no CORS headers; the Content-Security-Policy is `default-src 'self'`
with no inline script; `frame-ancestors 'none'`; and mail HTML is rendered
only inside an `<iframe sandbox>` that points at a separate route with its
own restrictive policy and a short lived view token.

### A7: someone who learns a reverse alias

A reverse alias can leak through a CC or a quoted thread. The holder can
send mail to it. They cannot relay mail as the alias.

Controls: a reply is relayed only when the envelope sender and the single
From header both equal a verified destination, veil's own DKIM
verification passes with the signing domain aligned to that destination's
domain and that signature covers a To or Cc header naming the reverse
alias (a DKIM signed message the destination sent to somebody else cannot
be replayed into a relay), and the sending caps allow it. Tokens are 96
bits. Rejections are written to the audit log and surfaced as a system
message in the inbox; refusal notices for strangers are capped at 3 per
contact per hour so a flood of forged replies cannot fill the inbox, while
refusals of mail from a verified destination are always surfaced.

### A8: someone who learns an alias address

A spammer can send to the alias. They cannot reach the user when the
policy says hold or block.

Controls: per-alias policy (unrestricted, approval, locked), per-contact
block, a per-alias inbound rate limit, the disabled and deleted states,
and a 550 at RCPT time for unknown and deleted addresses so veil never
generates backscatter.

### A9: malicious MIME

Reaches the parser. Cannot reach code execution or header injection.

Controls: parsing through go-message with a 25 MiB message cap, at most 10
recipients and at most 200 header lines; CR and LF stripped from every
user supplied header value on compose; attachments served with
`Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`;
no server-side HTML rewriting.

### A10: malware on the user's machine holding the extension token

Gets fill data while the vault is unlocked. Does not get the master
password or locked data.

Controls: this is the same class of risk as any password manager. Tokens
are scoped (an extension token cannot touch destinations, domains,
settings or export), bound to an origin, listed with their last use and
revocable. Every fill is audit logged.

### A11: root on the server while veil is running

Gets everything while the vault is unlocked. While locked, gets the
routing table, S-class credentials and the plaintext of mail in transit.
Does not get vault contents while locked, unless the device key is
enabled.

Controls: this is a documented limit of the model. Idle lock closes the
window; the process runs as UID 65532 in a distroless image with a
read-only root filesystem; the unlock and recover endpoints can be
restricted to CIDRs with `unlock_from`.

### A12: a provider (Cloudflare, the relay, Twilio)

Sees mail or SMS in transit. Cannot forge webhooks.

Controls: the Cloudflare worker signs each post with HMAC-SHA256 over the
timestamp, envelope and body hash, veil accepts a 300 second window and
deduplicates for 24 hours; Twilio posts carry an HMAC-SHA1 signature and
Telnyx posts an Ed25519 signature (R2).

### A13: online brute force

Covers the master password, the recovery key, pairing codes and
verification codes. The attacker gets attempts, not success.

Controls: a process-wide Argon2 semaphore of one with a queue of four,
then 503; per-IP and global sliding windows; exponential delay after five
failures; recovery limited to five attempts per hour globally; codes
burned after five attempts; uniform error bodies so a wrong password and
an unknown state look the same; constant time comparisons.

### A14: first-run takeover of a fresh public instance

Gets nothing. Cannot claim the vault.

Controls: `POST /v1/setup` accepts requests only from loopback or with the
one-time setup token that `veil serve` prints at startup.

## Non-goals

veil does not defend against a compromised client operating system or
browser. It does not defend against the operator, because the operator is
the user on their own machine. It does not encrypt mail end to end at
ingress, since the server must read mail to apply policy, which is the
same boundary every hosted alias inbox has. It does not hide alias and destination
metadata from someone who holds the database. It does not filter spam
beyond authentication results and the per-alias policy.
