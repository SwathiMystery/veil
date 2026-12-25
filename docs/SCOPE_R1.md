# R1 scope decisions (lead, 24 Dec 2026)

These override docs/SPEC.md where they differ. The goal is the smallest build that is
genuinely a replacement for a hosted identity-masking subscription in daily use: per-site identities, masked email with a
real inbox and reply-from-alias, passwords, TOTP, custom fields, extension autofill, CLI.

## Toolchain
- go.mod directive is `go 1.26` (modernc.org/sqlite v1.64 and x/crypto v0.62 require it).
  Every mention of `go 1.25` in SPEC.md is superseded.
- Direct deps are exactly: modernc.org/sqlite, golang.org/x/crypto, golang.org/x/net,
  golang.org/x/term, github.com/emersion/go-smtp, github.com/emersion/go-sasl,
  github.com/emersion/go-message, github.com/emersion/go-msgauth. No others without a
  written justification in SPEC.md section 12. Nobody but the contracts step edits go.mod.

## Deferred from R1 to R2 (keep the interfaces so they slot in later)
- SMTP submission listener on 587 (internal/mail/ingress/submission). Do not build.
- Direct egress driver (MX lookup, port 25 out). Egress in R1 is relay only; the Sender
  interface stays as specified so direct can be added.
- Import formats: ship generic and bitwarden. 1Password, Chrome, LastPass later.
- GET/DELETE /v1/sessions, POST /v1/domains/{id}/import-unmanaged: return 501
  `not_implemented` with the standard error body.
- DKIM key rotation endpoint and CLI (`dkim rotate`): keep `dkim keygen` only.
- Everything SPEC.md already marks R2 or R3 (phone, share links, categories, SPF opt-in,
  LMTP, PGP, QR, Firefox, HIBP, broker checklist, passthrough backends, routing pools,
  WebAuthn, multi-user).

## Kept in R1
- All three email domain modes: cloudflare_rules, cloudflare_worker, native_smtp (port 25
  listener via go-smtp).
- Full inbound pipeline, policy, contacts, requests queue, reverse aliases, in-app reply
  and compose, outbox with backoff, DKIM verify on inbound and optional DKIM sign on
  outbound.
- Vault key classes V, M, S exactly as SPEC.md section 4.
- Web UI, MV3 extension, CLI, import/export, deploy files, docs.

## Style rules for every agent
- No em dashes, no emoji, no ellipsis characters, no arrows in any user-facing string,
  doc, UI text or code comment. Plain punctuation only.
- Prefer stdlib. No frameworks, no build steps for JS.
- Do not edit files owned by another step. Do not run `go mod tidy`. Do not commit.
