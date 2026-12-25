# veil CLI

Everything is one binary. `veil serve` runs the server; the offline
commands open the data directory directly; every other command talks to a
running server over HTTP with a bearer token of scope `cli` (written to
`<data>/cli.token` by `veil init`). Every command on this page works with
that token; the one exception is `identity rm --purge`, which needs a web
session.

After `veil init --data ~/.veil` (the setup guide) the other commands find
`~/.veil` on their own from any directory, as long as the current directory
has no `./data`. For any other location pass `--data DIR` on every command
or export `VEIL_DATA=DIR` once.

## Global flags

Any position on the command line.

| Flag | Default | Meaning |
|---|---|---|
| `--server URL` | `listen` from veil.toml (wildcard host becomes 127.0.0.1), else `http://127.0.0.1:8787`; also `VEIL_SERVER` | API base URL |
| `--token T` | `VEIL_TOKEN`, else `<data>/cli.token` | bearer token with scope `cli` |
| `--data DIR` | `VEIL_DATA`, `data` from veil.toml, else `./data`; when none is set, `./data` does not exist and `~/.veil` holds a database, `~/.veil` | data directory |
| `--config F` | `VEIL_CONFIG`, else `./veil.toml` when present | flat config file |
| `--json` | off | print the raw API response on `ls` and `show` commands |

Flags of a subcommand may come before, between or after its arguments:
`veil identity new shop.example --label Shop` and
`veil identity new --label Shop shop.example` are the same.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | ok |
| 1 | error (the message is on stderr) |
| 2 | usage: unknown command, missing argument, bad flag |
| 3 | the vault is locked and there is no terminal to ask for the password |
| 4 | the server could not be reached |

## Locked vault

Routes that need the vault unlocked return 423. On a terminal the CLI asks
for the master password, calls `POST /v1/vault/unlock` and repeats the
request once. Without a terminal it exits 3; run `veil unlock` from a
terminal or unlock in the web UI first. `doctor` tells you the state.

## Offline commands

These need no server and must not be used on a database the server is
writing to, except `backup` and `doctor --offline`, which are safe at any
time.

### veil init

    veil init [--data ./data] [--kdf-mem-kib 65536] [--kdf-time 3] [--recovery-kit out.txt] [--device-key] [--password-file F]

Creates the data directory (0700), `service.key` (32 random bytes, 0600,
kept if present), the vault row, `cli.token` (a `cli` scope token, 0600)
and prints the recovery key once. `--recovery-kit` also writes a text file
with the instance id, date and key. `--device-key` writes `device.key` and
enables headless unlock (the server opens the vault at startup; anyone with
the data directory can then read everything). `--password-file` reads the
password from the first line of a file for unattended installs; otherwise
the password is asked twice. The Argon2id floor is 19456 KiB and 2 passes.

### veil serve

    veil serve [--config veil.toml] [--listen 127.0.0.1:8787] [--public-url URL] [--data DIR]
               [--tls-cert F --tls-key F | --acme-host H] [--insecure] [--trust-proxy]
               [--smtp-listen :2525] [--smtp-hostname mx.example.com] [--log-level info]
               [--unlock-from CIDR,...]

Flags beat `VEIL_*` environment variables, which beat the config file. A
non loopback listen needs TLS or `--insecure` (reverse proxy on the same
host). When the vault does not exist yet, serve prints the one time setup
token the web setup page needs from a non local browser. `SIGHUP` locks
the vault; `SIGINT` and `SIGTERM` lock and stop. The service key comes from
`VEIL_SERVICE_KEY` (base64) or `service_key_file`, default
`<data>/service.key`.

### veil migrate

    veil migrate [--data DIR]

Applies pending schema migrations and prints the version. `serve` and every
offline command do this on open too; `migrate` is for running it
deliberately after an upgrade.

### veil backup

    veil backup <file> [--with-service-key] [--data DIR]

Consistent copy with `VACUUM INTO`, mode 0600, refuses to overwrite. With
`--with-service-key` the service key is copied to `<file>.service.key`;
without it the backup holds the vault and routing but S-class secrets
(Cloudflare token, relay password, DKIM keys) need the original
`service.key`.

### veil restore

    veil restore <file> [--data DIR] [--force]

Stop the server first. Copies the backup to `<data>/veil.db` (`--force` to
replace an existing one), removes stale WAL files, restores
`<file>.service.key` when the data directory has no key, and opens the
database once to verify it.

### veil dkim keygen

    veil dkim keygen <domain> [--selector veil1] [--force] [--data DIR]

Generates an RSA-2048 DKIM key for a domain already in the table, stores
the private key S-class and prints the TXT record. Refuses when a key
exists unless `--force`. `dkim rotate` is a later release.

### veil secret rotate-service-key

    veil secret rotate-service-key [--yes] [--data DIR]

Stop the server first. Generates a new random service key, re-encrypts
every S class value (Cloudflare token, relay password, DKIM private keys,
worker secrets, alias From names, queued outbound mail) under it in one
transaction and replaces `service.key` atomically (the new key is written
to `service.key.new` first and renamed over the old file after the commit;
an interrupted run is finished or cleaned up by the next run, and `doctor
--offline` reports a leftover `service.key.new`). Asks for confirmation on
a terminal unless `--yes`. Copies of the old key can no longer read the
database. Pending pairing codes and destination verification codes were
hashed under the old key and must be requested again. When the key comes
from `VEIL_SERVICE_KEY`, update that variable from the new file before
starting the server. This is the recovery path of docs/THREAT_MODEL.md A2.

### veil doctor --offline

    veil doctor [--offline] [--rss] [--data DIR]

Offline: data directory mode, database opens and schema version, vault row
present, device key state consistent, active cli tokens, outbox backlog,
service key and cli.token present with mode 0600. Online (default): `GET
/v1/doctor` (TLS, reverse proxy coupling, public URL reachable, Cloudflare
token, egress login, DNS per domain, outbox, clock, resident memory). Any
failing check exits 1. `veil doctor --rss` prints only the resident memory
row of the running server (the figure the README footprint table quotes);
`make smoke` (scripts/smoke.sh) is the CI gate that fails above
`RSS_MAX_MB`, default 50.

## Vault and access

    veil unlock                    ask for the master password, POST /v1/vault/unlock
    veil lock                      POST /v1/vault/lock
    veil status [--json]           vault state, idle lock, version, instance id
    veil passwd [--kdf-mem-kib N] [--kdf-time N]
                                   change the master password (current, new twice)
    veil recover                   recovery key plus new password; prints the NEW recovery key
    veil device-key enable|disable headless unlock, asks for the master password
    veil pair [--name N]           9 digit pairing code for the browser extension, valid 5 minutes
    veil token new --name N --scope cli|smtp [--expires 30d]
    veil token ls [--json]
    veil token revoke <id>
    veil pw [--len 20] [--no-symbols] [--no-ambiguous] [-n 3]
    veil pw --words 5 [--sep -]    passphrase

`recover` needs no token (the route is public and rate limited to 5 per
hour). `passwd` and `export` re-check the master password server side; a
stolen CLI token cannot do either.

## Identities

    veil identity new <site> [--label L] [--email] [--username] [--password] [--domain D] [--dest ID] [--format words|site|chars|uuid]
    veil identity ls [--q text] [--host site] [--favorite] [--deleted] [--json]
    veil identity show <id> [--json]
    veil identity rm <id> [--purge]
    veil identity restore <id>
    veil identity totp <id>                        current code and seconds left
    veil identity totp <id> --set otpauth://...    store a TOTP secret
    veil identity totp <id> --secret BASE32 [--issuer X]
    veil identity totp <id> --clear
    veil identity gen <id> email|username|password [--len N] [--no-symbols]

`new` with none of `--email`, `--username`, `--password` creates all three.
`--domain` takes a name or id. The response prints the plaintext values
once. `ls` columns: id, flags (`*` favorite, `D` default), label, sites,
alias (with status when not active), username, updated. `rm` trashes for
30 days and deletes the alias at the backend right away; `--purge` needs
a web session. `gen email` burns the old alias for good.

## Aliases, contacts, requests

Aliases are named by address or id.

    veil alias ls [--identity ID] [--status S] [--domain D] [--json]
    veil alias show <addr> [--json]
    veil alias disable <addr> | enable <addr>
    veil alias forward <addr> on|off           (422 on cloudflare_rules domains)
    veil alias policy <addr> unrestricted|approval|locked
    veil alias name <addr> <display name>      From name on outbound mail
    veil alias dest <addr> <destination id>
    veil alias rm <addr> | restore <addr> | sync <addr>

    veil contact ls <alias> [--status pending|approved|blocked] [--json]
    veil contact approve <id> | block <id> | pending <id>
    veil contact new <alias> <email> [--name N]   prints the reverse alias to mail from your real mailbox
    veil contact rm <id>

    veil requests [--json]                     held senders: contact id, from, alias, held count, latest subject
    veil requests approve <contact id>         forwards the held mail and future mail
    veil requests block <contact id>           discards it

## Inbox and sending

    veil inbox ls [--alias A] [--identity ID] [--held] [--unread] [--q text] [--limit 50] [--json]
    veil inbox read <id>                        headers and text; marks read
    veil inbox raw <id>                         RFC 5322 bytes to stdout
    veil inbox release <id> [--approve]         forward a held or stored message now
    veil inbox reply <id> [--body F] < body.txt
    veil inbox mark <id> [read|unread]
    veil inbox rm <id>

    veil send --from <alias> --to a@x,b@y [--cc c@z] [--subject S] [--body F] < body.txt

    veil outbox ls [--status queued|failed|sent] [--json]
    veil outbox retry <id> | rm <id>

The message body comes from stdin (or `--body F`). Up to 10 recipients;
every header value is CR/LF stripped server side.

## Destinations, domains, Cloudflare

    veil dest add email|phone <address>
    veil dest verify <id> <code> | resend <id> | default <id> | ls [--json] | rm <id>

`dest add` tells you how the address gets verified: with `egress_mode`
relay veil mails a 6 digit code for `dest verify`; otherwise there is no
code, Cloudflare mails its own link when a token is set, and `dest ls`
shows `cloudflare` once it has been clicked.

    veil domain add <name> --backend cloudflare_rules|cloudflare_worker|native_smtp [--zone ID] [--reply-domain D] [--catch-all reject|auto_create]
    veil domain ls [--json]
    veil domain show <name> [--json]
    veil domain dns <name>                      records to publish, last known state
    veil domain check <name>                    live lookups; exits 1 when anything fails
    veil domain reconcile <name>                Cloudflare rules vs aliases
    veil domain worker <name> [--out DIR]       worker.js and wrangler.toml for worker mode
    veil domain rm <name>

    veil cloudflare zones [--json]

Phone destinations are a later release; the server answers 501.

## Secrets, settings, tokens

    veil secret set <key> [--stdin]            keys: cf_api_token, relay_password (prompted without echo)
    veil secret ls [--json] | rm <key>
    veil secret rotate-service-key [--yes]     offline, server stopped; see the offline commands above

    veil settings get [key] [--json]
    veil settings set <key> <value>            idle_lock_seconds, default_policy, egress_mode, relay_host, ...

Secrets are encrypted under service.key; settings are plain preferences
(`GET /v1/settings` lists every key with its default).

## Import and export

    veil import <file.csv> [--format auto|bitwarden|generic] [--map label=Title,sites=URL,...] [--extra notes|ignore] [--dry-run]
    veil export --format json|csv [--out F] [--include-messages]

`import` uploads the file, prints the detected format, columns, suggested
mapping and a 5 row preview, then commits unless `--dry-run`. `--map`
overrides single fields (`field=` removes one). `export` asks for the
master password; the output contains every secret in clear text, so write
it to an encrypted volume. 1Password, Chrome and LastPass formats are a
later release; use `generic` with `--map`.

## Examples

Create an identity for a shop and copy its password:

    veil identity new shop.example --label "Shop" | grep password

Turn on approval for a noisy alias and review who is waiting:

    veil alias policy quiet.harbor@example.com approval
    veil requests

Reply to a held message from the alias:

    veil inbox ls --held
    echo "Thanks, received." | veil inbox reply 01hzx...

Script against the JSON API:

    veil identity ls --json | jq -r '.items[] | [.id, .label] | @tsv'

Nightly backup from cron (the server may keep running):

    veil backup /backups/veil-$(date +%F).db --data /var/lib/veil
