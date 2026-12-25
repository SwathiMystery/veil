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
