# HTTP API

The route tables of docs/SPEC.md section 6, with the R1 decisions of
docs/SCOPE_R1.md applied. When this file and SPEC.md disagree, SPEC.md
plus SCOPE_R1.md win; this file is the quick reference.

## Conventions

- JSON bodies and responses under `/v1`. Routes use Go `net/http` method
  patterns.
- Errors: `{"error":{"code":"<snake_case>","message":"<plain sentence>"}}`.
  Codes: 400 `bad_request`, 401 `unauthenticated`, 403 `forbidden`, `csrf`,
  `scope` or `origin`, 404 `not_found`, 405 `method_not_allowed` (with an
  `Allow` header), 409 `conflict` or a specific code named per route, 422
  `invalid` with a `fields` map, 423 `vault_locked`, 429 `rate_limited`
  with `Retry-After`, 501 `not_implemented`, 503 `busy`.
- Lists accept `?limit=` (default 50, max 200) and `?cursor=` (opaque) and
  return `{"items":[...],"next_cursor":"..."}`.
- Timestamps are unix seconds. Nullable values are `null`.
- Cookie authenticated mutations must send `X-Veil-Request: 1`, pass the
  `Sec-Fetch-Site` check and, when `Origin` is present, match the
  configured public URL. Bearer tokens go in `Authorization: Bearer
  veil_...`.

Auth legend: P = public (the route states its own protection), S =
session cookie, E = bearer token with scope `ext`, C = bearer token with
scope `cli`, U = the vault must be unlocked (423 otherwise). `S,C` means
session or cli token.

## Setup, auth, vault

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/health | P | | `{"ok":true,"version":"1.0.0"}` and nothing else |
| GET /v1/setup | P | | `{"initialized":bool,"needs_token":bool}` |
| POST /v1/setup | P, loopback or setup token | `{"password","kdf":{"mem_kib","time"}?,"setup_token"?}` | `201 {"recovery_key":"43 chars"}`; 409 once initialized |
| POST /v1/auth/login | P, rate limited, `unlock_from` | `{"password"}` | `200 {"expires_at"}` plus Set-Cookie; unlocks the vault |
| POST /v1/auth/logout | S | | 204 |
| GET /v1/auth/session | S,E,C | | `{"authenticated":true,"kind":"session"|"token","scope","locked","idle_lock_seconds","public_url","version","instance_id"}` |
| GET /v1/vault/status | S,E,C | | `{"initialized","locked","unlocked_since","lock_at","device_key":bool}` |
| POST /v1/vault/unlock | S,E,C, rate limited | `{"password"}` | 204 |
| POST /v1/vault/lock | S,E,C | | 204 |
| POST /v1/vault/password | S,C,U | `{"current_password","new_password","kdf"?}` | 204 |
| POST /v1/vault/recovery-key/rotate | S,U | `{"password"}` | `{"recovery_key"}` |
| POST /v1/vault/recover | P, 5 per hour, `unlock_from` | `{"recovery_key","new_password"}` | `{"recovery_key"}` (a new one). Every session and every API token (extension, CLI, SMTP) is revoked, because the old password is presumed lost and a token minted under it would keep working: pair the extension again, mint a new CLI token (`veil token create` from a session, or `veil init` wrote the first one) and update any SMTP client |
| POST /v1/vault/device-key | S,C,U | `{"password","enable":bool}` | 204; writes or deletes `device.key` |

## Pairing and tokens

| Method and path | Auth | Request | Response |
|---|---|---|---|
| POST /v1/pairing | S,C | `{"name"?}` | `201 {"code":"123-456-789","expires_at"}` |
| POST /v1/pair | P, 10 per hour per IP | `{"code","name"}` | `201 {"token","server_name","public_url"}`; 400 after 5 bad attempts |
| GET /v1/tokens | S,C | | `[{"id","name","prefix","scope","origin","created_at","last_used_at","expires_at"}]` |
| POST /v1/tokens | S,C | `{"name","scope":"cli"|"smtp","expires_in_seconds"?}` | `201 {"token"}` |
| DELETE /v1/tokens/{id} | S,C | | 204 (sets `revoked_at`) |
| GET /v1/sessions | S | | R1: 501 `not_implemented` |
| DELETE /v1/sessions/{id} | S | | R1: 501 `not_implemented` |

## Identities

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/identities | S,E,C,U | `?q=&host=&top_host=&favorite=&deleted=0|1&limit&cursor` | items `{"id","label","sites":[],"favorite","is_default","has_password","has_totp","username","alias":{"id","address","status","policy","forward","domain_backend"}|null,"phone":null,"created_at","updated_at","deleted_at","match":{"allowed":bool,"reason":""}}`. `host` is normalized to eTLD+1 server side; `match.allowed=false` with `reason:"cross_origin_frame"` when eTLD+1(host) differs from eTLD+1(top_host) |
| POST /v1/identities | S,E,C,U | `{"label"?,"host"?,"sites"?:[],"want":["email","username","password"],"domain_id"?,"alias_format"?,"destination_id"?,"password_options"?}` | `201` full identity including the generated plaintext values; 409 `destination_unverified` or `no_domain` |
| GET /v1/identities/{id} | S,E,C,U | | `{"id","label","sites","username","password","totp":{"uri","issuer","digits","period","algorithm"}|null,"notes","favorite","is_default","alias":{...},"fields":[{"id","kind","label","value","sensitive","position"}],"password_history":[{"password","replaced_at"}],"created_at","updated_at","deleted_at"}` |
| PATCH /v1/identities/{id} | S,E,C,U | any of `label, sites, username, password, notes, favorite, is_default` | full identity; a password change pushes the old value onto the history (max 5); a sites change updates the site index |
| DELETE /v1/identities/{id} | S,C | `?purge=1` (S only) | 204; soft delete sets `deleted_at` and `purge_after = now + 30d`, alias status deleted, backend updated |
| POST /v1/identities/{id}/restore | S,C | | full identity; the alias is restored when still within the window |
| POST /v1/identities/{id}/generate | S,E,C,U | `{"field":"email"|"username"|"password","options"?}` | `{"value"}`; regenerating email burns the old alias and creates a new one |
| GET /v1/identities/{id}/fill | S,E,U | | `{"username","email","password","totp":{"code","seconds_left"}|null}`; audit event `fill` |
| GET /v1/identities/{id}/totp | S,E,C,U | | `{"code","seconds_left","period","digits"}` |
| PUT /v1/identities/{id}/totp | S,E,C,U | `{"otpauth_uri"}` or `{"secret","issuer"?,"digits"?,"period"?,"algorithm"?}` | `{"code","seconds_left"}` |
| DELETE /v1/identities/{id}/totp | S,E,C,U | | 204 |
| GET /v1/identities/{id}/otp-codes | S,E,U | | `[{"code","received_at","from","message_id"}]`: 4 to 8 digit codes from the subject and text of mail to this identity's alias in the last 15 minutes |
| GET /v1/identities/{id}/history | S,U | | `[{"password","replaced_at"}]` |
| GET /v1/identities/{id}/fields | S,U | | list of fields |
| POST /v1/identities/{id}/fields | S,U | `{"kind","label","value","sensitive"}` | 201 field; kind `date` must match `^\d{4}-\d{2}-\d{2}$` |
| PATCH /v1/fields/{fid} | S,U | `{"label"?,"value"?,"sensitive"?,"position"?}` | field |
| DELETE /v1/fields/{fid} | S,U | | 204 |
| GET /v1/identities/{id}/messages | S,E,U | `?limit` | message summaries for this identity's alias |

## Generators

| Method and path | Auth | Request | Response |
|---|---|---|---|
| POST /v1/generate/password | S,E,C | `{"length":20,"upper":true,"lower":true,"digits":true,"symbols":true,"min_digits":1,"min_symbols":1,"avoid_ambiguous":false}` or `{"passphrase":{"words":5,"separator":"-","capitalize":true,"number":true}}` | `{"value"}` |
| POST /v1/generate/username | S,E,C | | `{"value"}` |
| POST /v1/generate/alias | S,E,C | `{"domain_id","format","site"?}` | `{"local_part","address"}`; preview only, nothing is stored |

## Aliases, contacts, requests

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/aliases | S,C | `?identity_id=&status=&domain_id=` | items `{"id","identity_id","address","format","status","policy","forward","keep_copy","allow_extensions","destination_id","from_name","counters":{...},"last_inbound_at","last_outbound_at","backend":{"synced_at","error","cf_rule_id"},"deleted_at"}` |
| POST /v1/aliases | S,E,C,U | `{"identity_id","domain_id"?,"format"?,"local_part"?,"policy"?,"forward"?,"destination_id"?}` | 201 alias; 409 when the identity already has an alias, `destination_unverified`, `local_part_taken`, `reserved_local_part` |
| GET /v1/aliases/{id} | S,C | | alias |
| PATCH /v1/aliases/{id} | S,C | any of `status ("active"|"disabled"), policy, forward, keep_copy, allow_extensions, destination_id, from_name` | alias; pushed to the backend, `cf_sync_alias` queued on failure; `forward` is 422 on `cloudflare_rules` domains |
| DELETE /v1/aliases/{id} | S,C | | 204 soft delete; 550 at RCPT from now on |
| POST /v1/aliases/{id}/restore | S,C | | alias |
| POST /v1/aliases/{id}/sync | S,C | | alias after re-pushing to the backend |
| GET /v1/aliases/{id}/contacts | S,C | `?status=` | `[{"id","address","name","reverse_alias","status","n_in","n_out","first_seen_at","last_inbound_at","last_outbound_at"}]` (name is null while locked) |
| POST /v1/aliases/{id}/contacts | S,C | `{"address","name"?}` | `201 {"id","reverse_alias"}` to start a conversation from any mail client |
| PATCH /v1/contacts/{id} | S,C | `{"status":"approved"|"blocked"|"pending","name"?}` | contact; approving releases held messages into the outbox |
| DELETE /v1/contacts/{id} | S,C | | 204 |
| GET /v1/requests | S,C | | `[{"contact":{...},"held_count","alias_id","alias_address","identity_label"(empty while locked),"latest_subject"(null while locked),"latest_at"}]` |
| POST /v1/requests/{contact_id}/approve | S,C | | 204 |
| POST /v1/requests/{contact_id}/block | S,C | | 204; held messages are discarded |

## Domains, Cloudflare, destinations

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/cloudflare/zones | S,C | | `[{"zone_id","name","account_id","email_routing_enabled"}]`; 409 `cf_token_missing`, 409 `cf_token_invalid` when Cloudflare rejects the token (401, 403 or a malformed header), 502 `cf_error` for any other Cloudflare API failure (every Cloudflare backed route maps these the same way) |
| GET /v1/domains | S,C | | `[{"id","name","reply_domain","backend","catch_all","catch_all_regex","caps":{"inbox","reverse_alias","policy","catch_all","max_aliases"},"dns_ok","dns_checked_at","cf_rules_count","cf_rules_limit":200,"dkim_selector","created_at"}]` |
| POST /v1/domains | S,C | `{"name","backend","cf_zone_id"?,"reply_domain"?,"catch_all"?}` | `201 {"domain":{...},"worker_secret"?:"base64, shown once","dkim_record"?:{"name","value"}}`; Cloudflare backends enable Email Routing on the zone when needed |
| GET /v1/domains/{id} | S,C | | domain |
| PATCH /v1/domains/{id} | S | `{"catch_all"?,"catch_all_regex"?,"reply_domain"?,"backend"?}` | domain; rules to worker deletes per-alias rules and points the catch-all at the worker; worker to rules recreates rules and fails with 409 above 200 |
| DELETE /v1/domains/{id} | S,C | | 204; 409 `aliases_exist` when any non-purged alias remains |
| GET /v1/domains/{id}/dns | S,C | | `[{"check":"mx"|"spf"|"dkim"|"dmarc"|"cf_routing"|"cf_catch_all"|"worker_reachable"|"ptr","ok":bool,"expected","found","help"}]` |
| POST /v1/domains/{id}/check | S,C | | the same list after live lookups |
| POST /v1/domains/{id}/reconcile | S,C | | `{"managed","unmanaged":[{"rule_id","matcher","actions"}],"missing":[alias ids],"repaired"}` |
| POST /v1/domains/{id}/import-unmanaged | S,U | `{"rule_ids":[]}` | R1: 501 `not_implemented` |
| POST /v1/domains/{id}/dkim/rotate | S | | R1: 501 `not_implemented` (use `veil dkim keygen`) |
| GET /v1/domains/{id}/worker | S,C | | `{"script":"...js...","wrangler_toml":"...","secret_set":bool}` |
| POST /v1/domains/{id}/worker-secret | S | | `{"worker_secret"}`, shown once |
| GET /v1/destinations | S,C | | `[{"id","kind","address","verified_at","cf_verified_at","cf_address_id","is_default","hard_bounces","unhealthy_at"}]`; `cf_address_id` is non empty once the address is registered at Cloudflare (Cloudflare then mails its own verification link) |
| POST /v1/destinations | S,C | `{"kind":"email"|"phone","address"}` | 201 destination; a 6 digit code is sent through egress when configured; the Cloudflare address is created when a token is configured; 3 sends per hour per address |
| POST /v1/destinations/{id}/verify | S,C | `{"code"}` | destination; after 5 attempts a new code is required |
| POST /v1/destinations/{id}/resend | S,C | | 204 |
| PATCH /v1/destinations/{id} | S,C | `{"is_default":true}` | destination |
| DELETE /v1/destinations/{id} | S,C | | 204; 409 `in_use` when any non-purged alias forwards to it |

## Messages and sending

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/messages | S,C,U | `?identity_id=&alias_id=&channel=&status=&unread=1&q=&limit&cursor` | items `{"id","alias_id","identity_label","alias_address","contact":{"address","name","reverse_alias"},"channel","direction","status","subject","snippet","has_attachments","read","auth_results","received_at"}`; `q` matches the decrypted subject and the contact address server side |
| GET /v1/messages/{id} | S,C,U | | summary fields plus `"headers":{"from","to","cc","reply_to","date","message_id","in_reply_to"},"text","has_html":bool,"attachments":[{"n","name","content_type","size","cid"}],"reverse_alias","outbox":{"status","last_error"}|null` |
| GET /v1/messages/{id}/view-token | S,U | | `{"token","expires_at"}` (10 minutes) |
| GET /view/{id} | P with `?t=` | | the HTML part as a full document with `Content-Security-Policy: default-src 'none'; img-src data: cid: 'self'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'`; `?remote=1` adds `https:` to img-src; `cid:` references are rewritten to `/view/{id}/cid/{cid}?t=` |
| GET /view/{id}/cid/{cid} | P with `?t=` | | inline part, `nosniff` |
| GET /view/{id}/att/{n} | P with `?t=` | | attachment with `Content-Disposition: attachment`, `nosniff`, CSP `sandbox` |
| GET /v1/messages/{id}/raw | S,C,U | | `message/rfc822` download |
| PATCH /v1/messages/{id} | S,C,U | `{"read":bool}` | 204 |
| DELETE /v1/messages/{id} | S,C,U | | 204 |
| POST /v1/messages/{id}/release | S,C | `{"approve_contact":bool}` | 204; forwards a held or stored-only message now |
| POST /v1/messages/{id}/reply | S,C,U | `{"text","html"?,"attachments"?:[{"name","content_type","base64"}]}` | `201 {"message_id","outbox_id"}`; sent from the alias to the message's contact with In-Reply-To and References |
| POST /v1/messages/send | S,C,U | `{"alias_id","to":[addresses],"cc"?:[],"subject","text","html"?,"attachments"?:[...]}` | `201 {"message_id","outbox_id"}`; creates contacts; at most 10 recipients; 25 MiB total; CR and LF stripped from every header value |
| GET /v1/outbox | S,C | `?status=` | `[{"id","kind","alias_address","envelope_to","status","attempts","next_attempt_at","last_error","created_at"}]` |
| POST /v1/outbox/{id}/retry | S,C | | 204 |
| DELETE /v1/outbox/{id} | S,C | | 204 |

## Settings, secrets, import, export, audit, doctor

| Method and path | Auth | Request | Response |
|---|---|---|---|
| GET /v1/settings | S,E (read),C | | map of every `setting` key with defaults filled in |
| PATCH /v1/settings | S,C | partial map | map; `default_*` changes never alter existing aliases |
| GET /v1/secrets | S,C | | `[{"key","set":bool,"updated_at"}]` |
| PUT /v1/secrets/{key} | S,C | `{"value"}` | 204; keys: `cf_api_token`, `relay_password`, `twilio_auth_token`, `telnyx_api_key`, `sms_pin` |
| DELETE /v1/secrets/{key} | S,C | | 204 |
| POST /v1/egress/test | S,C | `{"to"}` (must be a destination) | `{"ok","detail"}` |
| POST /v1/import | S,C,U | multipart field `file` (CSV, at most 16 MiB) | `{"upload_id","detected_format":"generic"|"bitwarden"|"onepassword"|"chrome"|"lastpass","columns":[],"preview":[first 5 rows as arrays aligned to columns],"suggested_mapping":{"label","sites","username","email","password","notes","totp","favorite"},"rows":int}`; R1 detects generic and bitwarden, the others fall back to generic column matching; 422 `invalid` with `fields.file` when the file is not a CSV |
| POST /v1/import/commit | S,C,U | `{"upload_id","mapping":{target: column},"extra_columns":"notes"|"ignore"}` | `{"created","skipped","errors":["row 7: reason"]}`; unmapped columns go to the notes as `Column: value` lines with dates normalized to YYYY-MM-DD, or are dropped; rows with nothing importable and Bitwarden non-login items are skipped; 422 `invalid` with `fields["mapping.<target>"]` on a bad mapping |
| POST /v1/export | S,C,U | `{"password","format":"json"|"csv","include_messages":false}` | file download |
| GET /v1/audit | S,C | `?limit&before` | `[{"id","at","actor","event","detail"}]` |
| GET /v1/doctor | S,C | | `[{"check","ok","detail"}]`: db writable, service key present, TLS, reverse proxy coupling (`trust_proxy`, red when insecure is set without it), public_url reachable, Cloudflare token scopes, zone routing enabled, egress login, DNS per domain, port 25 outbound (direct mode, R2), outbox backlog, clock skew, resident memory (`rss`, red above 50 MB; `veil doctor --rss` prints only this row) |

### Import mapping details

The `mapping` object of the commit body uses the same keys as
`suggested_mapping`. Each value is a column name exactly as `columns`
lists it; an empty string or a missing key leaves that field empty.

- `label`: falls back to the first site, then the email, then the username
  when no column is mapped.
- `sites`: the cell may hold several URLs separated by newlines, commas,
  semicolons, pipes or spaces; each is reduced to its lowercase hostname.
- `email`: an address exported from another service cannot become a veil
  alias, so it is written as the first notes line `Email: <address>`.
- `totp`: an `otpauth://` URI is kept; a bare base32 secret becomes an
  otpauth URI with the label as issuer.
- `favorite`: `1`, `true`, `yes`, `y`, `x`, `on` are true.

## Ingress and hooks

Public routes, signature verified, never cookie authenticated.

| Method and path | Auth | Request | Response |
|---|---|---|---|
| POST /ingress/cloudflare | HMAC | body `message/rfc822`; headers `x-veil-ts`, `x-veil-from`, `x-veil-to`, `x-veil-sig` = hex HMAC-SHA256(worker_secret, `ts + "\n" + from + "\n" + to + "\n" + sha256hex(body)`) | 200 accepted or discarded by policy; 550 unknown or deleted recipient; 429 per-alias limit; 500 internal |
| POST /hooks/twilio/* | X-Twilio-Signature | form | TwiML (R2) |
| POST /hooks/telnyx | telnyx-signature-ed25519 | JSON | 200 (R2) |

## Static

| Method and path | Response |
|---|---|
| GET / | `index.html`; `Cache-Control: no-store`, `nosniff` |
| GET /setup, GET /unlock | the same page (the SPA entry points; everything else routes by hash) |
| GET /index.html | 301 to `/` |
| GET /app/{path} | static assets from `ui/`; with a `?v=<build>` query the response is `Cache-Control: public, max-age=31536000, immutable`, without it `no-cache`; always `X-Content-Type-Options: nosniff`; directories, hidden files and dot segments are 404 |

The page replaces every `__BUILD__` in `index.html` with the build string
(the version, plus the commit when known), which the UI appends as `?v=`
to its asset URLs. Share pages under `/s/` are R2.

Every response carries the security headers of SPEC.md section 4.5: CSP
`default-src 'self'` with no inline script, `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, and
HSTS when TLS is on.
