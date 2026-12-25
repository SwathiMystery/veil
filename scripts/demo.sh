#!/usr/bin/env bash
# scripts/demo.sh: boot veil with a seeded demo data directory for screenshots
# and local exploration. Everything is fake: the domain is demo.veil.test, no
# relay is configured, and the destination is marked verified directly.
#
#   scripts/demo.sh            # serves http://127.0.0.1:8787, smtp 127.0.0.1:2525
#   DEMO_DIR=/path scripts/demo.sh
#
# Master password: demo-master-password-1
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
DEMO_DIR=${DEMO_DIR:-${TMPDIR:-/tmp}/veil-demo}
DATA="$DEMO_DIR/data"; JAR="$DEMO_DIR/cookies"; BODY="$DEMO_DIR/body"
PASSWORD="demo-master-password-1"
HTTP_PORT=${HTTP_PORT:-8787}; SMTP_PORT=${SMTP_PORT:-2525}
BASE="http://127.0.0.1:$HTTP_PORT"
rm -rf "$DEMO_DIR"; mkdir -p "$DEMO_DIR"

jget() { python3 -c 'import json,sys
j=json.loads(sys.argv[1]); v=eval(sys.argv[2])
print(json.dumps(v) if isinstance(v,(dict,list)) else ("" if v is None else v))' "$1" "$2"; }
req() {
  local method=$1 path=$2 data=${3:-}
  local args=(-sS -X "$method" -H 'X-Veil-Request: 1' -H "Origin: $BASE" -H 'Accept: application/json' -b "$JAR" -c "$JAR" -o "$BODY" -w '%{http_code}')
  [ -n "$data" ] && args+=(-H 'Content-Type: application/json' --data "$data")
  CODE=$(curl "${args[@]}" "$BASE$path"); RESP=$(cat "$BODY")
  case "$CODE" in 2*) ;; *) echo "FAIL $method $path -> $CODE: $RESP" >&2; exit 1;; esac
}

make -C "$REPO" build >/dev/null
BIN="$REPO/dist/veil"
printf '%s\n' "$PASSWORD" >"$DEMO_DIR/pw.txt"
"$BIN" init --data "$DATA" --password-file "$DEMO_DIR/pw.txt" --recovery-kit "$DEMO_DIR/kit.txt" >/dev/null
"$BIN" serve --data "$DATA" --listen "127.0.0.1:$HTTP_PORT" --public-url "$BASE" --insecure \
  --smtp-listen "127.0.0.1:$SMTP_PORT" --smtp-hostname mx.demo.veil.test >"$DEMO_DIR/serve.log" 2>&1 &
echo $! >"$DEMO_DIR/serve.pid"
for _ in $(seq 1 100); do curl -sf "$BASE/v1/health" >/dev/null 2>&1 && break; sleep 0.1; done

req POST /v1/auth/login "{\"password\":\"$PASSWORD\"}"
req POST /v1/domains '{"name":"demo.veil.test","backend":"native_smtp"}'
DOMAIN_ID=$(jget "$RESP" 'j["domain"]["id"]')
req POST /v1/destinations '{"kind":"email","address":"you@gmail.com"}'
DEST_ID=$(jget "$RESP" 'j["id"]')
python3 - "$DATA/veil.db" "$DEST_ID" <<'PY'
import sqlite3,sys,time
c=sqlite3.connect(sys.argv[1],timeout=10)
c.execute("UPDATE destination SET verified_at=?, verify_code_hmac=NULL, verify_expires_at=NULL WHERE id=?",(int(time.time()),sys.argv[2])); c.commit()
PY
req PATCH /v1/settings "{\"default_domain_id\":\"$DOMAIN_ID\",\"default_destination_id\":\"$DEST_ID\"}"

mk() { # label host [policy]
  req POST /v1/identities "{\"label\":\"$1\",\"host\":\"$2\",\"want\":[\"email\",\"username\",\"password\"],\"domain_id\":\"$DOMAIN_ID\",\"destination_id\":\"$DEST_ID\"}"
  LAST_ID=$(jget "$RESP" 'j["id"]'); LAST_ALIAS=$(jget "$RESP" 'j["alias"]["address"]'); LAST_ALIAS_ID=$(jget "$RESP" 'j["alias"]["id"]')
  if [ -n "${3:-}" ]; then req PATCH "/v1/aliases/$LAST_ALIAS_ID" "{\"policy\":\"$3\"}"; fi
}
mk "Netflix" "netflix.com";            NETFLIX=$LAST_ID; NETFLIX_ALIAS=$LAST_ALIAS
mk "Amazon" "amazon.com";              AMAZON=$LAST_ID; AMAZON_ALIAS=$LAST_ALIAS
mk "LinkedIn" "linkedin.com" approval; LINKEDIN=$LAST_ID; LINKEDIN_ALIAS=$LAST_ALIAS
mk "Airbnb" "airbnb.com";              AIRBNB=$LAST_ID; AIRBNB_ALIAS=$LAST_ALIAS
mk "Substack" "substack.com";          SUBSTACK=$LAST_ID; SUBSTACK_ALIAS=$LAST_ALIAS
mk "Apartment hunting" "zillow.com";   ZILLOW=$LAST_ID; ZILLOW_ALIAS=$LAST_ALIAS
mk "GitHub" "github.com";              GITHUB=$LAST_ID; GITHUB_ALIAS=$LAST_ALIAS
mk "Car insurance quote" "geico.com";  GEICO=$LAST_ID; GEICO_ALIAS=$LAST_ALIAS

req PATCH "/v1/identities/$GITHUB" '{"favorite":true,"is_default":true}'
req PATCH "/v1/identities/$NETFLIX" '{"favorite":true}'
req PUT "/v1/identities/$GITHUB/totp" '{"secret":"JBSWY3DPEHPK3PXP","issuer":"GitHub","digits":6,"period":30}'
req PUT "/v1/identities/$AMAZON/totp" '{"secret":"GEZDGNBVGY3TQOJQ","issuer":"Amazon","digits":6,"period":30}'
req POST "/v1/identities/$AIRBNB/fields" '{"kind":"address","label":"Billing address","value":"12 Example Street, Springfield","sensitive":false}'
req POST "/v1/identities/$AIRBNB/fields" '{"kind":"date","label":"Member since","value":"2026-11-02","sensitive":false}'
req POST "/v1/identities/$GEICO/fields" '{"kind":"text","label":"Quote reference","value":"Q-55819-AX","sensitive":true}'
req PATCH "/v1/identities/$ZILLOW" '{"notes":"Used for every listing enquiry. Mute after the move."}'

python3 - "$SMTP_PORT" "$NETFLIX_ALIAS" "$AMAZON_ALIAS" "$LINKEDIN_ALIAS" "$AIRBNB_ALIAS" "$SUBSTACK_ALIAS" "$ZILLOW_ALIAS" "$GITHUB_ALIAS" <<'PY'
import smtplib,sys,time,email.utils
port=int(sys.argv[1]); netflix,amazon,linkedin,airbnb,substack,zillow,github=sys.argv[2:9]
def send(frm,name,to,subject,body,ago):
    raw=("From: %s <%s>\r\nTo: <%s>\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%d@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n"
         %(name,frm,to,subject,email.utils.formatdate(time.time()-ago),int(time.time()*1000),frm.split('@')[1],body))
    s=smtplib.SMTP("127.0.0.1",port,timeout=10); s.ehlo("demo"); s.sendmail(frm,[to],raw); s.quit(); time.sleep(0.3)
send("info@mailer.netflix.com","Netflix",netflix,"Your sign-in code is 731 904","Enter this code to finish signing in: 731904\n\nIt expires in 15 minutes.",120)
send("ship-confirm@amazon.com","Amazon.com",amazon,"Your order has shipped","Your package with 1 item is on its way and will arrive tomorrow by 9 PM.",3600)
send("no-reply@github.com","GitHub",github,"[GitHub] A new SSH key was added to your account","A new SSH key was added. If this was you, no action is needed.",5400)
send("newsletter@substack.com","Substack",substack,"This week in distributed systems","Three essays on consensus, one on clocks, and a reader mailbag.",86400)
send("agent@realty-partners.example","Dana Whitfield",zillow,"Re: 2BR on Maple Ave, viewing Saturday?","Hi, the unit is still available. Would 11 AM Saturday work for a viewing?",7200)
send("security@airbnb.com","Airbnb",airbnb,"Your reservation is confirmed","Check-in Friday 3 PM. Your host has been notified.",172800)
send("recruiter@talent-reach.example","Priya N.",linkedin,"Quick question about your background","Hi, I came across your profile and would love to chat about a senior role.",900)
send("growth@coldmail.example","Outreach Team",linkedin,"Scale your pipeline 10x","We help companies like yours book 40 meetings a month.",600)
PY

echo "demo ready: $BASE (password: $PASSWORD, smtp 127.0.0.1:$SMTP_PORT, data $DATA, pid $(cat "$DEMO_DIR/serve.pid"))"
echo "stop with: kill \$(cat $DEMO_DIR/serve.pid)"
