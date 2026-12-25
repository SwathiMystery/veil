# Native SMTP backend (native_smtp)

veil receives mail itself on port 25. No Cloudflare, no third party, full
inbox, policy and reverse aliases. The price is running a mail receiver:
a public IP with inbound 25, DNS records, and a sending path.

Use this on a VPS. Most home connections and some clouds block port 25;
check with your provider first. Outbound 25 (direct egress) is deferred to
a later release, so sending goes through a relay in this release.

## 1. Server and DNS

Pick a host name for the server, for example `mx.example.com`, and make
sure of:

- `mx.example.com` A (and AAAA) record to the server IP
- a PTR record from the server IP back to `mx.example.com` (set at your VPS
  provider; recommended, required by some receivers for direct sending)
- port 25 inbound open in the firewall and the provider's network policy
- port 443 (or whatever you use for the web UI) open

## 2. Run veil

veil.toml:

    listen = "0.0.0.0:443"
    acme_host = "veil.example.com"
    public_url = "https://veil.example.com"
    data = "/var/lib/veil"
    smtp_listen = ":25"
    smtp_hostname = "mx.example.com"

Binding 25 and 443 without root: the systemd unit in deploy/veil.service
grants `CAP_NET_BIND_SERVICE`; Docker maps `25:2525` with
`smtp_listen = ":2525"` inside the container (deploy/docker-compose.yml).

    veil init --data /var/lib/veil
    systemctl enable --now veil

STARTTLS on port 25 needs `tls_cert` and `tls_key` in veil.toml (the same
certificate files as HTTPS, reloaded on every handshake so a renewal needs
no restart). `acme_host` alone leaves the SMTP listener in plaintext: the
ACME certificate is issued for the web host, not for the MX host. Senders
that do not offer STARTTLS deliver in plaintext either way, which is normal
on port 25.

The SMTP listener advertises no AUTH, accepts at most 10 recipients and 25
MiB, 200 header lines, 10 concurrent connections and 60 per minute per IP.
It decides at RCPT time: 550 for unknown or deleted aliases (no backscatter),
450 when an alias is over its inbound rate limit, accept for everything else.
250 is returned only after the message is committed to the database.

## 3. Add the domain

    veil domain add example.com --backend native_smtp

veil generates an RSA-2048 DKIM key (selector `veil1`) and prints the TXT
record. The full record set, also shown by `veil domain dns example.com`:

    example.com.                  MX   10 mx.example.com.
    mx.example.com.               A    <server ip>
    example.com.                  TXT  "v=spf1 include:<relay spf> -all"
    veil1._domainkey.example.com. TXT  "v=DKIM1; k=rsa; p=<public key>"
    _dmarc.example.com.           TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com; adkim=r; aspf=r"

Publish them, then:

    veil domain check example.com

runs the live lookups (mx, spf, dkim, dmarc, ptr) and tells you what is
missing. `dns_ok` on the domain turns green when everything resolves.

If you added the domain before the server had its service key, or you
want a key offline:

    veil dkim keygen example.com

## 4. Destination and egress

    veil dest add email you@example.net

veil mails a 6 digit code through egress; `veil dest verify <id> <code>`.
Egress is a relay in this release (Settings, Delivery in the UI, or):

    veil settings set egress_mode relay
    veil settings set relay_host smtp.fastmail.com
    veil settings set relay_port 465
    veil settings set relay_tls implicit
    veil settings set relay_username <user>
    veil secret set relay_password

Put the relay's SPF include in the TXT record above (`veil domain dns`
prints the right one for well known relays). If the relay signs DKIM for
your domain, set `relay_signs` to 1 and veil skips its own signature;
otherwise veil signs with the `veil1` key.

Every outbound message carries a VERP return path `b+<outbox id>@example.com`
so bounces come back to veil and are matched to the send; three hard
bounces mark a destination unhealthy.

## 5. Catch-all

By default unknown local parts get 550. To let any new address work on
first use (handy for typing an alias into a form without creating it):

    veil domain add example.com --backend native_smtp --catch-all auto_create

or `PATCH` the domain later. veil creates the identity (label "auto:
<local part>") and alias on the first message, 20 per hour per domain, and
an optional regular expression restricts which local parts qualify.

## 6. Replies and compose

Identical to worker mode (docs/SETUP_CLOUDFLARE.md, sections on egress,
policy and reverse aliases). Reverse alias replies are authorized only when
the envelope sender and the single From address equal a verified
destination and veil's own DKIM verification of the reply passes with a
signing domain aligned to that destination. Rejections return 550 at DATA
when the envelope sender is a destination, so you see a bounce in your
real mailbox, and are logged in the audit log and as a system message in
the inbox.

## Postfix in front of veil (LMTP) is a later release

If you already run Postfix, keep it on 25 for now and let it relay the
domain to veil on another port with `smtp_listen = "127.0.0.1:2525"` and a
Postfix transport map. Proper LMTP support comes in R2.

## Checklist when mail does not arrive

1. `veil domain check example.com`: MX must point at `smtp_hostname`.
2. `dig MX example.com` from outside; TTLs.
3. `nc -vz mx.example.com 25` from outside: firewall and provider policy.
4. `veil inbox ls --held`: approval policy holding it.
5. `veil alias ls`: alias disabled or deleted.
6. Server log at `log_level = "debug"` shows each RCPT decision.
7. For replies not going out: `veil outbox ls`, then `veil outbox retry <id>`
   after fixing the relay settings.
