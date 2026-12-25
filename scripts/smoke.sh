#!/usr/bin/env bash
# scripts/smoke.sh: end to end smoke test of the real veil binary.
#
# Builds the stripped static binary with the Makefile flags, runs veil init
# and veil serve against a throwaway data directory, then walks the daily
# path over HTTP, SMTP and the CLI: setup state, login, a native_smtp domain,
# a destination, an identity with alias, username and password, fill, TOTP
# (checked against an independent computation), lock and unlock, soft delete
# and restore, doctor, one inbound message through the SMTP listener, the
# outbox row it produces, the CLI and the embedded web UI. It exits non zero
# on the first failure.
#
# Needs: go, make, curl, python3 (stdlib only), ps. No network access.
#
#   scripts/smoke.sh                 # temp dir under $TMPDIR
#   SMOKE_DIR=/path scripts/smoke.sh # keep everything in /path
#   KEEP=1 scripts/smoke.sh          # do not delete the directory afterwards
#   RSS_MAX_MB=50 scripts/smoke.sh   # idle RSS gate in MB (default 50)
#   RSS_SETTLE=2 scripts/smoke.sh    # seconds to wait before reading RSS
#
# The relay is deliberately left unconfigured, so the forward stays in the
# outbox with an error (section 7.5 backoff); the destination is marked
# verified directly in the database because the verification code only
# travels by mail.

set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
SMOKE_DIR=${SMOKE_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/veil-smoke.XXXXXX")}
KEEP=${KEEP:-0}
DATA="$SMOKE_DIR/data"
JAR="$SMOKE_DIR/cookies"
BODY="$SMOKE_DIR/body"
PASSWORD="smoke-master-password-1"
SERVER_PID=""

mkdir -p "$SMOKE_DIR"
rm -rf "$DATA" "$JAR" "$BODY"

pass() { printf 'ok   %s\n' "$*"; }
fail() {
  printf 'FAIL %s\n' "$*" >&2
  if [ -f "$BODY" ]; then
    printf -- '---- last response body\n' >&2
    head -c 2000 "$BODY" >&2
    printf '\n' >&2
  fi
  if [ -f "$SMOKE_DIR/serve.log" ]; then
    printf -- '---- last server log lines\n' >&2
    tail -n 30 "$SMOKE_DIR/serve.log" >&2
  fi
  exit 1
}

cleanup() {
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [ "$KEEP" != "1" ] && [ -z "${SMOKE_DIR_GIVEN:-}" ]; then
    rm -rf "$SMOKE_DIR"
  fi
}
[ -n "${SMOKE_DIR+x}" ] && [ "$SMOKE_DIR" != "" ] && SMOKE_DIR_GIVEN=${SMOKE_DIR_GIVEN:-}
trap cleanup EXIT

# jget JSON PYTHON_EXPR: evaluates PYTHON_EXPR with the parsed JSON bound to j.
jget() {
  python3 -c 'import json,sys
j=json.loads(sys.argv[1]) if sys.argv[1].strip() else None
v=eval(sys.argv[2])
if isinstance(v,bool): print("true" if v else "false")
elif v is None: print("")
elif isinstance(v,(dict,list)): print(json.dumps(v))
else: print(v)' "$1" "$2"
}

free_port() {
  python3 -c 'import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

# req METHOD PATH [JSON_BODY]: session request with the CSRF headers the web
# UI sends. Sets CODE and RESP.
req() {
  local method=$1 path=$2 data=${3:-}
  local args=(-sS -X "$method" -H 'X-Veil-Request: 1' -H "Origin: $BASE" -H 'Accept: application/json'
    -b "$JAR" -c "$JAR" -o "$BODY" -w '%{http_code}')
  if [ -n "$data" ]; then
    args+=(-H 'Content-Type: application/json' --data "$data")
  fi
  CODE=$(curl "${args[@]}" "$BASE$path") || fail "curl $method $path"
  RESP=$(cat "$BODY")
}

# tok METHOD PATH [JSON_BODY]: the same with the cli bearer token.
tok() {
  local method=$1 path=$2 data=${3:-}
  local args=(-sS -X "$method" -H "Authorization: Bearer $CLI_TOKEN" -H 'Accept: application/json'
    -o "$BODY" -w '%{http_code}')
  if [ -n "$data" ]; then
    args+=(-H 'Content-Type: application/json' --data "$data")
  fi
  CODE=$(curl "${args[@]}" "$BASE$path") || fail "curl $method $path"
  RESP=$(cat "$BODY")
}

expect_code() { [ "$CODE" = "$1" ] || fail "$2: HTTP $CODE, want $1"; }

# 1. Build.
printf '==> build\n'
make -C "$REPO" build >/dev/null || fail "make build"
BIN="$REPO/dist/veil"
[ -x "$BIN" ] || fail "no binary at $BIN"
BIN_BYTES=$(wc -c <"$BIN" | tr -d ' ')
BIN_MB=$(python3 -c "print(round($BIN_BYTES/1048576,1))")
pass "binary $BIN_MB MB"
[ "$BIN_BYTES" -le 20971520 ] || fail "binary over 20 MB"

"$BIN" version | grep -q '^veil ' || fail "veil version"
"$BIN" help | grep -q 'identity' || fail "veil help lists the commands"
pass "version and help"

# 2. veil init.
printf '==> init\n'
printf '%s\n' "$PASSWORD" >"$SMOKE_DIR/pw.txt"
"$BIN" init --data "$DATA" --password-file "$SMOKE_DIR/pw.txt" --recovery-kit "$SMOKE_DIR/kit.txt" >"$SMOKE_DIR/init.out" 2>&1 \
  || { cat "$SMOKE_DIR/init.out" >&2; fail "veil init"; }
[ -f "$DATA/veil.db" ] || fail "init wrote no veil.db"
[ -f "$DATA/service.key" ] || fail "init wrote no service.key"
[ -f "$DATA/cli.token" ] || fail "init wrote no cli.token"
grep -q 'recovery key' "$SMOKE_DIR/kit.txt" || fail "recovery kit"
CLI_TOKEN=$(head -n1 "$DATA/cli.token")
pass "init (db, service.key, cli.token, recovery kit)"

# 3. veil serve.
printf '==> serve\n'
HTTP_PORT=$(free_port)
SMTP_PORT=$(free_port)
BASE="http://127.0.0.1:$HTTP_PORT"
"$BIN" serve --data "$DATA" --listen "127.0.0.1:$HTTP_PORT" --public-url "$BASE" --insecure \
  --smtp-listen "127.0.0.1:$SMTP_PORT" --smtp-hostname mx.smoke.test --log-level info \
  >"$SMOKE_DIR/serve.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do
  if curl -sf "$BASE/v1/health" >"$BODY" 2>/dev/null; then break; fi
  kill -0 "$SERVER_PID" 2>/dev/null || { cat "$SMOKE_DIR/serve.log" >&2; fail "server exited early"; }
  sleep 0.1
done
grep -q '"ok":true' "$BODY" || fail "health"
pass "serve on $BASE, smtp on 127.0.0.1:$SMTP_PORT (pid $SERVER_PID)"

# 4. Setup state: init already created the vault, so POST /v1/setup is 409.
req GET /v1/setup
expect_code 200 "GET /v1/setup"
[ "$(jget "$RESP" 'j["initialized"]')" = "true" ] || fail "setup should be initialized"
req POST /v1/setup '{"password":"another-password-9"}'
expect_code 409 "POST /v1/setup after init"
pass "setup state (initialized, second setup refused)"

# Unauthenticated access is refused.
req GET /v1/identities
expect_code 401 "GET /v1/identities without a session"

# 5. Login (unlocks the vault).
req POST /v1/auth/login "{\"password\":\"$PASSWORD\"}"
expect_code 200 "POST /v1/auth/login"
req GET /v1/auth/session
expect_code 200 "GET /v1/auth/session"
[ "$(jget "$RESP" 'j["locked"]')" = "false" ] || fail "vault still locked after login"
[ -n "$(jget "$RESP" 'j["instance_id"]')" ] || fail "session has no instance_id"
pass "login and session"

# 6. Domain (native_smtp, no DNS needed to create it).
printf '==> domain, destination, identity\n'
req POST /v1/domains '{"name":"smoke.test","backend":"native_smtp"}'
expect_code 201 "POST /v1/domains"
DOMAIN_ID=$(jget "$RESP" 'j["domain"]["id"]')
[ -n "$DOMAIN_ID" ] || fail "domain id"
[ -n "$(jget "$RESP" 'j.get("dkim_record",{}).get("value","")')" ] || fail "native domain without a DKIM record"
req GET "/v1/domains/$DOMAIN_ID/dns"
expect_code 200 "GET /v1/domains/{id}/dns"
pass "domain smoke.test ($DOMAIN_ID) with DKIM record and DNS checklist"

# 7. Destination. The code travels by mail and the relay is not configured,
# so verify it in the database the way a delivered code would.
req POST /v1/destinations '{"kind":"email","address":"inbox@dest.test"}'
expect_code 201 "POST /v1/destinations"
DEST_ID=$(jget "$RESP" 'j["id"]')
[ -n "$DEST_ID" ] || fail "destination id"
req POST "/v1/destinations/$DEST_ID/verify" '{"code":"000000"}'
[ "$CODE" = "400" ] || [ "$CODE" = "409" ] || [ "$CODE" = "422" ] || fail "wrong code accepted (HTTP $CODE)"
python3 - "$DATA/veil.db" "$DEST_ID" <<'EOF'
import sqlite3, sys, time
c = sqlite3.connect(sys.argv[1], timeout=10)
c.execute("UPDATE destination SET verified_at = ?, verify_code_hmac = NULL, verify_expires_at = NULL WHERE id = ?", (int(time.time()), sys.argv[2]))
c.commit(); c.close()
EOF
req GET /v1/destinations
expect_code 200 "GET /v1/destinations"
[ "$(jget "$RESP" '[d for d in j if d["id"]=="'"$DEST_ID"'"][0]["verified_at"] > 0')" = "true" ] || fail "destination not verified"
pass "destination inbox@dest.test ($DEST_ID)"

# 8. Identity with email, username and password.
req POST /v1/identities "{\"label\":\"Smoke Shop\",\"host\":\"shop.example.com\",\"want\":[\"email\",\"username\",\"password\"],\"domain_id\":\"$DOMAIN_ID\",\"destination_id\":\"$DEST_ID\"}"
expect_code 201 "POST /v1/identities"
ID=$(jget "$RESP" 'j["id"]')
ALIAS=$(jget "$RESP" 'j["alias"]["address"]')
USERNAME=$(jget "$RESP" 'j["username"]')
PASSWORD_GEN=$(jget "$RESP" 'j["password"]')
[ -n "$ID" ] && [ -n "$USERNAME" ] && [ -n "$PASSWORD_GEN" ] || fail "identity missing generated values"
case "$ALIAS" in *@smoke.test) ;; *) fail "alias $ALIAS is not on smoke.test" ;; esac
pass "identity $ID with alias $ALIAS"

req GET "/v1/identities?host=shop.example.com"
expect_code 200 "GET /v1/identities?host="
[ "$(jget "$RESP" 'len(j["items"])')" = "1" ] || fail "host match should find one identity"
[ "$(jget "$RESP" 'j.get("site","")')" = "example.com" ] || fail "list envelope site"
pass "site match (site=example.com)"

req GET "/v1/identities/$ID/fill"
expect_code 200 "GET fill"
[ "$(jget "$RESP" 'j["email"]')" = "$ALIAS" ] || fail "fill email"
[ "$(jget "$RESP" 'j["username"]')" = "$USERNAME" ] || fail "fill username"
[ "$(jget "$RESP" 'j["password"]')" = "$PASSWORD_GEN" ] || fail "fill password"
pass "fill"

# An identity with want [] (typed credential saved later by the extension).
req POST /v1/identities '{"host":"bank.example.org","want":[]}'
expect_code 201 "POST /v1/identities want []"
ID2=$(jget "$RESP" 'j["id"]')
req PATCH "/v1/identities/$ID2" '{"username":"typed-user","password":"typed-pass-1"}'
expect_code 200 "PATCH typed credential"
[ "$(jget "$RESP" 'j["username"]')" = "typed-user" ] || fail "typed username"
pass "identity without generated values + typed credential"

# 9. TOTP against an independent computation (RFC 6238, SHA1, 6 digits).
printf '==> totp\n'
req PUT "/v1/identities/$ID/totp" '{"secret":"JBSWY3DPEHPK3PXP","issuer":"Smoke","digits":6,"period":30}'
expect_code 200 "PUT totp"
SERVER_CODE=$(jget "$RESP" 'j["code"]')
python3 - "$SERVER_CODE" <<'EOF' || fail "TOTP code does not match an independent computation"
import base64, hmac, hashlib, struct, sys, time
secret = base64.b32decode("JBSWY3DPEHPK3PXP")
def code(t):
    msg = struct.pack(">Q", t // 30)
    h = hmac.new(secret, msg, hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000)
now = int(time.time())
ok = sys.argv[1] in {code(now - 30), code(now), code(now + 30)}
sys.exit(0 if ok else 1)
EOF
req GET "/v1/identities/$ID/totp"
expect_code 200 "GET totp"
pass "totp code $SERVER_CODE verified independently"

# 10. Lock, 423, unlock.
printf '==> lock and unlock\n'
req POST /v1/vault/lock
expect_code 204 "POST /v1/vault/lock"
req GET "/v1/identities/$ID"
expect_code 423 "identity read while locked"
[ "$(jget "$RESP" 'j["error"]["code"]')" = "vault_locked" ] || fail "423 body code"
req POST /v1/vault/unlock '{"password":"wrong-password-00"}'
expect_code 401 "unlock with the wrong password"
req POST /v1/vault/unlock "{\"password\":\"$PASSWORD\"}"
expect_code 204 "POST /v1/vault/unlock"
req GET "/v1/identities/$ID"
expect_code 200 "identity read after unlock"
pass "lock, 423, wrong password 401, unlock"

# 11. Soft delete and restore.
printf '==> delete and restore\n'
req DELETE "/v1/identities/$ID"
expect_code 204 "DELETE identity"
req GET "/v1/identities?deleted=1"
expect_code 200 "GET trash"
[ "$(jget "$RESP" 'any(i["id"]=="'"$ID"'" for i in j["items"])')" = "true" ] || fail "identity not in the trash"
req GET "/v1/aliases?identity_id=$ID"
expect_code 200 "GET aliases of deleted identity"
[ "$(jget "$RESP" 'j["items"][0]["status"]')" = "deleted" ] || fail "alias not deleted with the identity"
req POST "/v1/identities/$ID/restore"
expect_code 200 "POST restore"
[ "$(jget "$RESP" 'j["deleted_at"] in (None, 0, "")')" = "true" ] || fail "restore left deleted_at"
req GET "/v1/aliases?identity_id=$ID"
[ "$(jget "$RESP" 'j["items"][0]["status"]')" = "active" ] || fail "alias not restored"
pass "soft delete, trash listing, restore (alias follows)"

# 12. Doctor.
req GET /v1/doctor
expect_code 200 "GET /v1/doctor"
[ "$(jget "$RESP" 'isinstance(j, list) and len(j) > 0')" = "true" ] || fail "doctor list"
pass "doctor ($(jget "$RESP" 'len(j)') checks)"

# 13. Inbound mail through the SMTP listener.
printf '==> smtp\n'
python3 - "$SMTP_PORT" "$ALIAS" <<'EOF' || fail "SMTP delivery"
import smtplib, sys, time, email.utils
port, alias = int(sys.argv[1]), sys.argv[2]
raw = ("From: Shop <noreply@outside.test>\r\n"
       "To: <%s>\r\n"
       "Subject: Your verification code is 482913\r\n"
       "Date: %s\r\n"
       "Message-ID: <smoke-%d@outside.test>\r\n"
       "MIME-Version: 1.0\r\n"
       "Content-Type: text/plain; charset=utf-8\r\n"
       "\r\n"
       "Hello from the smoke test. Your code is 482913.\r\n") % (alias, email.utils.formatdate(), int(time.time()))
s = smtplib.SMTP("127.0.0.1", port, timeout=10)
s.ehlo("smoke.client")
s.sendmail("noreply@outside.test", [alias], raw)
# Unknown recipient on our domain: 550 5.1.1.
try:
    s.sendmail("noreply@outside.test", ["nobody-here@smoke.test"], raw)
    sys.exit("unknown recipient accepted")
except smtplib.SMTPRecipientsRefused as e:
    code, msg = list(e.recipients.values())[0]
    if code != 550: sys.exit("unknown recipient: %d %r" % (code, msg))
# Foreign domain: 550 5.7.1 relay denied.
try:
    s.sendmail("noreply@outside.test", ["someone@gmail.com"], raw)
    sys.exit("relay accepted")
except smtplib.SMTPRecipientsRefused as e:
    code, msg = list(e.recipients.values())[0]
    if code != 550 or b"5.7.1" not in msg: sys.exit("relay: %d %r" % (code, msg))
s.quit()
EOF
pass "smtp: accepted for $ALIAS, 550 unknown, 550 5.7.1 relay"

MSG_ID=""
for _ in $(seq 1 50); do
  req GET "/v1/messages?identity_id=$ID"
  expect_code 200 "GET /v1/messages"
  if [ "$(jget "$RESP" 'len(j["items"])')" != "0" ]; then
    MSG_ID=$(jget "$RESP" 'j["items"][0]["id"]')
    break
  fi
  sleep 0.2
done
[ -n "$MSG_ID" ] || fail "no message row after SMTP delivery"
[ "$(jget "$RESP" 'j["items"][0]["subject"]')" = "Your verification code is 482913" ] || fail "message subject"
req GET "/v1/messages/$MSG_ID"
expect_code 200 "GET /v1/messages/{id}"
[ "$(jget "$RESP" '"482913" in j["text"]')" = "true" ] || fail "message text"
req GET "/v1/identities/$ID/otp-codes"
expect_code 200 "GET otp-codes"
[ "$(jget "$RESP" 'any(c["code"]=="482913" for c in (j if isinstance(j,list) else j["items"]))')" = "true" ] || fail "OTP code not extracted"
pass "message stored, body decrypts, OTP 482913 extracted"

OUTBOX_KIND=""
for _ in $(seq 1 50); do
  req GET /v1/outbox
  expect_code 200 "GET /v1/outbox"
  if [ "$(jget "$RESP" 'any(o["kind"]=="forward" for o in j)')" = "true" ]; then
    OUTBOX_KIND=forward
    OUTBOX_STATUS=$(jget "$RESP" '[o for o in j if o["kind"]=="forward"][0]["status"]')
    OUTBOX_ERR=$(jget "$RESP" '[o for o in j if o["kind"]=="forward"][0].get("last_error") or ""')
    break
  fi
  sleep 0.2
done
[ "$OUTBOX_KIND" = "forward" ] || fail "no forward in the outbox"
case "$OUTBOX_STATUS" in queued|sending|sent|failed) ;; *) fail "unexpected outbox status $OUTBOX_STATUS" ;; esac
pass "outbox has the forward (status $OUTBOX_STATUS${OUTBOX_ERR:+, error: $OUTBOX_ERR})"

# 14. CLI against the running server.
printf '==> cli\n'
"$BIN" --server "$BASE" --data "$DATA" status >"$SMOKE_DIR/cli-status.out" 2>&1 || { cat "$SMOKE_DIR/cli-status.out" >&2; fail "veil status"; }
grep -q 'unlocked' "$SMOKE_DIR/cli-status.out" || fail "veil status does not say unlocked"
"$BIN" --server "$BASE" --data "$DATA" identity ls >"$SMOKE_DIR/cli-ls.out" 2>&1 || { cat "$SMOKE_DIR/cli-ls.out" >&2; fail "veil identity ls"; }
grep -q 'Smoke Shop' "$SMOKE_DIR/cli-ls.out" || fail "veil identity ls does not list the identity"
"$BIN" --server "$BASE" --data "$DATA" --json identity show "$ID" >"$SMOKE_DIR/cli-show.out" 2>&1 || { cat "$SMOKE_DIR/cli-show.out" >&2; fail "veil identity show"; }
grep -q "$ALIAS" "$SMOKE_DIR/cli-show.out" || fail "veil identity show lacks the alias"
tok GET /v1/vault/status
expect_code 200 "bearer GET /v1/vault/status"
pass "cli status, identity ls, identity show, bearer token"

# 15. Web UI.
printf '==> web ui\n'
CODE=$(curl -sS -o "$BODY" -w '%{http_code}' "$BASE/") || fail "GET /"
expect_code 200 "GET /"
grep -qi '<!doctype html>' "$BODY" || fail "GET / is not the SPA"
grep -q '/app/app.js?v=' "$BODY" || fail "index.html does not reference app.js"
grep -q '__BUILD__' "$BODY" && fail "index.html still contains the build placeholder"
CODE=$(curl -sS -o "$BODY" -w '%{http_code}' -D "$SMOKE_DIR/js.hdr" "$BASE/app/app.js?v=smoke") || fail "GET /app/app.js"
expect_code 200 "GET /app/app.js"
grep -qi 'content-type: .*javascript' "$SMOKE_DIR/js.hdr" || fail "app.js content type"
grep -qi 'cache-control: .*immutable' "$SMOKE_DIR/js.hdr" || fail "app.js cache header"
CODE=$(curl -sS -o "$BODY" -w '%{http_code}' "$BASE/unlock") || fail "GET /unlock"
expect_code 200 "GET /unlock"
pass "SPA at /, /unlock and /app/app.js (immutable)"

# 16. Footprint: idle RSS after unlock with the rows above in place. This is
# the RSS gate from spec section 15: VmRSS of the server process from
# /proc/PID/status on Linux (ps -o rss elsewhere), measured RSS_SETTLE seconds
# after the last request, must stay under RSS_MAX_MB (default 50).
printf '==> footprint\n'
RSS_MAX_MB=${RSS_MAX_MB:-50}
RSS_SETTLE=${RSS_SETTLE:-2}
sleep "$RSS_SETTLE"
if [ -r "/proc/$SERVER_PID/status" ]; then
  RSS_KB=$(awk '/^VmRSS:/ {print $2}' "/proc/$SERVER_PID/status")
else
  RSS_KB=$(ps -o rss= -p "$SERVER_PID" | tr -d ' ')
fi
[ -n "$RSS_KB" ] || fail "could not read the RSS of pid $SERVER_PID"
RSS_MB=$(python3 -c "print(round($RSS_KB/1024,1))")
[ "$RSS_KB" -le $((RSS_MAX_MB * 1024)) ] || fail "idle RSS $RSS_MB MB exceeds the $RSS_MAX_MB MB gate"
pass "idle RSS $RSS_MB MB (gate $RSS_MAX_MB MB)"

# 17. Clean shutdown on SIGTERM.
kill -TERM "$SERVER_PID"
wait "$SERVER_PID" && SERVER_EXIT=0 || SERVER_EXIT=$?
SERVER_PID=""
[ "$SERVER_EXIT" = "0" ] || fail "server exit code $SERVER_EXIT on SIGTERM"
grep -q 'shutting down' "$SMOKE_DIR/serve.log" || fail "no shutdown line in the log"
pass "SIGTERM shutdown"

printf '\nsmoke ok: binary_mb=%s idle_rss_mb=%s dir=%s\n' "$BIN_MB" "$RSS_MB" "$SMOKE_DIR"
