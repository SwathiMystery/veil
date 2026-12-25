# Cloudflare Email Routing backends

veil has two Cloudflare backends behind one interface. Both need a zone on
Cloudflare with Email Routing enabled and an API token stored with
`veil secret set cf_api_token`. They differ in what Cloudflare does with the
mail.

| | cloudflare_rules | cloudflare_worker |
|---|---|---|
| How mail reaches your mailbox | Cloudflare forwards directly, one routing rule per alias | Cloudflare hands every message to a small Email Worker, which posts it to veil; veil stores it, applies policy and forwards it |
| Inbox in veil | no | yes |
| Sender approval, block, held mail | no | yes |
| Reply and compose from the alias | no | yes (needs egress, see below) |
| Reverse aliases (reply from Gmail) | no | yes |
| Alias limit | 200 rules per zone | none |
| veil must be reachable from the internet | no | yes, over HTTPS |
| Forwarding keeps working when veil is down | yes | only with the optional fallback address |

You can mix: one domain in rules mode, another in worker mode, and switch a
domain between the two later (`PATCH /v1/domains/{id}` or the web UI).

## API token

Dashboard, My Profile, API Tokens, Create Token, Custom token:

- Zone, Zone, Read (zone discovery)
- Zone, Email Routing Rules, Edit (rules and catch-all)
- Account, Email Routing Addresses, Edit (destination addresses)

Restrict zone resources to the zones you will use. Store it:

    veil secret set cf_api_token

The token is S-class: encrypted under service.key, readable by the server
while the vault is locked so rule changes keep working.

## Destinations

A destination is the real mailbox aliases forward to. Cloudflare only
forwards to addresses verified in your Cloudflare account, so:

    veil dest add email you@example.net

veil creates the address in your Cloudflare account; Cloudflare mails a
verification link; veil polls for up to 24 hours and marks the destination
verified when you click it. `veil dest resend <id>` re-creates the address if
the link expired.

When egress is configured (worker mode, see below), veil also sends its own
6 digit code, verified with `veil dest verify <id> <code>`. Either proof is
enough.

## Rules mode (cloudflare_rules)

    veil domain add example.com --backend cloudflare_rules

veil enables Email Routing on the zone when needed and manages one rule per
alias, named `veil:<alias id>`:

- active alias: forward to the destination
- disabled alias: rule action drop
- deleted alias: rule deleted when the zone catch-all is off or drops; set
  to drop when the catch-all forwards (so dead aliases do not leak into it);
  deleted for good at purge, and the address is burned so it is never reused

Provider failures never fail your request: the alias is written locally
first, the Cloudflare call is retried with backoff (1m, 5m, 15m, 1h, 6h),
and `veil alias ls` shows "pending" or the error until it syncs.
`veil alias sync <addr>` retries now. `veil domain reconcile example.com`
lists rules veil does not manage and re-creates missing ones.

`forward on|off` is rejected in rules mode because there is no inbox to
keep mail in.

At 180 rules the UI suggests switching to worker mode.

## Worker mode (cloudflare_worker)

Needs a public HTTPS URL for veil. Options:

- a small VPS running veil with `acme_host` set (built-in Let's Encrypt), or
  behind Caddy (deploy/caddy.example)
- your laptop plus a Cloudflare Tunnel (`cloudflared tunnel`) pointing at
  127.0.0.1:8787

Set `public_url` in veil.toml to that URL, then:

    veil domain add example.com --backend cloudflare_worker

veil prints the worker secret once. Deploy the worker:

    veil domain worker example.com --out ./veil-worker
    cd veil-worker
    npm install -g wrangler
    wrangler login
    wrangler secret put VEIL_URL        # your public_url, no trailing slash
    wrangler secret put VEIL_SECRET     # the secret veil printed
    wrangler deploy

veil sets the zone catch-all to the worker (`veil-shim`) and deletes its
per-alias rules. Check reachability:

    veil domain check example.com

The `worker_reachable` check posts a signed probe through the same path as
mail.

What the worker does (deploy/cloudflare/worker.js, 40 lines): reads the
raw message, computes `HMAC-SHA256(secret, ts + "\n" + from + "\n" + to +
"\n" + sha256(body))` and posts the bytes to `POST /ingress/cloudflare`.
veil checks the signature with a 300 second window and dedupes for 24
hours. A 550 from veil (unknown or deleted alias) makes the worker reject
the message so the sender gets a bounce from Cloudflare. If veil is
unreachable the worker throws and Cloudflare tells the sending server to
retry later; with the optional `VEIL_FALLBACK` secret (a verified address)
it forwards there instead. Fallback is a privacy trade: mail that policy
would have held or blocked goes to that address too. Leave it unset unless
you accept that.

If you lose the worker secret, rotate it in the web UI (Domains) and run
`wrangler secret put VEIL_SECRET` again.

### Egress: sending from the alias

Forwarding in worker mode, replies and compose all go out through veil, so
veil needs a way to send mail: a relay. Any authenticated SMTP provider that
may send for your domain works (Postmark, SES, Mailgun, Fastmail, Resend,
Brevo, SendGrid, or your own mail server). In the web UI under Settings,
Delivery, or:

    veil settings set egress_mode relay
    veil settings set relay_host smtp.postmarkapp.com
    veil settings set relay_port 587
    veil settings set relay_tls starttls
    veil settings set relay_username <user>
    veil secret set relay_password

Publish SPF for the domain so the relay may send for it. For a Cloudflare
domain the record is the union of what Cloudflare needs and your relay:

    example.com.  TXT  "v=spf1 include:_spf.mx.cloudflare.net include:<relay spf> ~all"

`veil domain dns example.com` prints the exact value for the relay you
configured. If the relay signs DKIM for your domain (most do once you verify
the domain there), turn on "Relay signs DKIM" (`relay_signs = 1`);
otherwise create a key with `veil dkim keygen example.com` and publish the
TXT record it prints, and veil signs.

Test it: Settings, Delivery, "Send test mail" in the web UI sends to a
destination through the relay. From the CLI, compose from an alias to your
own destination:

    echo "hello from the alias" | veil send --from quiet.harbor@example.com --to you@example.net --subject test
    veil outbox ls

### Policy, contacts, requests

With an inbox, each alias has a policy:

- unrestricted: forward everyone, remember each sender as a contact
- approval: first mail from a new sender is held; `veil requests` lists it;
  approve forwards it and all later mail from that sender, block discards
- locked: unknown senders are dropped silently, approved contacts still get
  through

    veil alias policy quiet.harbor@example.com approval
    veil requests
    veil requests approve <contact id>

`veil alias forward <addr> off` keeps mail in the inbox (`veil inbox ls`)
without forwarding: the inbox keeps the mail and nothing reaches your real address.

### Reverse aliases

Forwarded mail arrives with `From: ra+<token>@example.com` (the contact's
reverse alias) and the original sender named in the display name. Reply from
Gmail as usual: veil receives the reply, checks that it really came from
your destination (envelope sender and From both equal a verified
destination, and the DKIM signature of your provider verifies and aligns),
rebuilds the message with the alias as From and sends it. The site never
sees your address.

To write first, create a contact and mail its reverse alias:

    veil contact new quiet.harbor@example.com support@shop.example

## Switching modes

rules to worker: veil deletes the per-alias rules and sets the catch-all to
the worker; deploy the worker first. worker to rules: veil re-creates one
rule per active alias and refuses with 409 above 200 aliases.

## Removing

    veil domain rm example.com

fails while aliases exist. Trash the identities first (their aliases are
purged after 30 days), or purge them.
