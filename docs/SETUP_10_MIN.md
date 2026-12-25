# veil in 10 minutes (laptop, Cloudflare rules mode)

This is the shortest path to a working masked email alias. It runs veil on
your own computer, keeps the vault there, and lets Cloudflare Email Routing
do the forwarding. No public URL, no port 25, no server.

What you get: identities with generated usernames, passwords, TOTP, and an
alias per identity on your domain that forwards to your real mailbox. What
you do not get in this mode: an inbox inside veil, sender approval, and
replies from the alias. For those, read docs/SETUP_CLOUDFLARE.md (worker
mode) or docs/SETUP_SMTP.md (native) later; you can switch a domain without
losing anything.

You need:

- a domain whose DNS is on Cloudflare (free plan is fine)
- a Cloudflare account with Email Routing available for that zone
- Go 1.26 to build, or a release binary
- about 10 minutes

## 1. Build or download (1 minute)

    git clone https://github.com/SwathiMystery/veil
    cd veil
    make build
    ./dist/veil version

One binary, no runtime, no database server. Put it anywhere on your PATH.

## 2. Create the vault (1 minute)

    veil init --data ~/.veil --recovery-kit ~/veil-recovery-kit.txt

You are asked for a master password twice. veil then writes:

- `~/.veil/veil.db` the database (encrypted fields, mode 0600)
- `~/.veil/service.key` the key for operational secrets (the Cloudflare token)
- `~/.veil/cli.token` the token the CLI uses to talk to the server

and prints the 43 character recovery key once. It is also in the kit file
you named. Move that file somewhere safe and offline. Losing both the
password and the recovery key means the vault cannot be recovered; there is
no reset.

The rest of this guide runs `veil` without `--data`. That works because
`~/.veil` is the one directory the CLI looks in on its own (when the
current directory has no `./data`). If you chose another directory, export
it once so every later command finds the token and the database:

    export VEIL_DATA=/path/you/chose

## 3. Start the server (10 seconds)

    veil serve --data ~/.veil

It listens on http://127.0.0.1:8787. Plain HTTP is allowed because the
address is loopback only; nothing leaves your machine. Leave it running in
this terminal (or see the systemd unit and Docker files under deploy/).

Open http://127.0.0.1:8787 in your browser and unlock with the master
password. The vault was created by `veil init`, so there is no setup
screen to go through.

## 4. Create a Cloudflare API token (2 minutes)

In the Cloudflare dashboard: My Profile, API Tokens, Create Token, Custom
token. Give it exactly these permissions:

- Zone, Zone, Read
- Zone, Email Routing Rules, Edit
- Account, Email Routing Addresses, Edit

Zone resources: include the one zone you will use. Copy the token.

Store it in veil (it is encrypted under service.key, never written to the
config file):

    veil secret set cf_api_token --server http://127.0.0.1:8787

Paste the token when asked. Check it works:

    veil cloudflare zones

You should see your zone and whether Email Routing is enabled on it.

## 5. Add your real mailbox as a destination (2 minutes)

    veil dest add email you@gmail.com

The command tells you how verification works here: there is no egress
configured in this mode, so veil itself mails no code. Cloudflare sends a
verification mail to that address (veil created the destination address
in your Cloudflare account). Click the link in that mail. veil polls
Cloudflare and marks the destination verified within a minute:

    veil dest ls

Cloudflare forwards nothing to an unverified address, so wait for the
"cloudflare" mark before the next step. Make it the default:

    veil dest default <id from dest ls>

## 6. Add the domain (1 minute)

    veil domain add example.com --backend cloudflare_rules

veil enables Email Routing on the zone if it is off and tells you which DNS
records Cloudflare requires (it adds them itself when you click Enable in
the Cloudflare dashboard, or you confirm them here):

    veil domain check example.com

Every check should read ok. The MX records must point at Cloudflare for
this mode to work; if the domain also runs a real mailbox elsewhere, use a
subdomain such as `m.example.com` instead.

## 7. Your first identity (1 minute)

    veil identity new shop.example.com --label "Some shop"

veil prints the new identity: a generated alias such as
`quiet.harbor.42@example.com`, a username, a password. The alias is live as
soon as the Cloudflare rule exists (a second or two; `veil alias ls` shows
the sync state). Mail sent to it lands in your Gmail.

Test it: send a mail from any account to the alias and watch it arrive.

## 8. Daily use

- Web UI at http://127.0.0.1:8787: search, copy, generate, TOTP codes, trash.
- Browser extension (extension/ in the repo, docs/EXTENSION.md): pair it with
  `veil pair`, then one click on a signup page creates and fills an identity.
- CLI: `veil identity ls`, `veil identity show <id>`, `veil identity totp <id>`,
  `veil alias disable <addr>` when an alias starts receiving spam,
  `veil identity rm <id>` to trash an identity (its alias is deleted at
  Cloudflare right away; 30 days to restore).
- `veil lock` when you leave the machine; the vault also locks itself after
  12 hours idle. Mail keeps flowing while locked because Cloudflare does the
  forwarding.

## Limits of this mode

- 200 rules per zone (Cloudflare's limit); `veil domain ls` shows the count.
- Cloudflare rejects inbound mail whose sender fails its own DMARC check.
- No inbox, policy or reply from the alias. Switching the domain to
  `cloudflare_worker` adds all three and removes the rule limit; it needs a
  public HTTPS URL for veil (a VPS, or a Cloudflare Tunnel to your laptop).
  See docs/SETUP_CLOUDFLARE.md.

## Backups

    veil backup ~/veil-backup-$(date +%F).db

copies the database consistently while the server runs (it finds `~/.veil`
like every other command; pass `--data` for another directory, and it
refuses to run on a directory without a database). Back up
`service.key` separately (or pass `--with-service-key`, which writes it
next to the backup). If a copy of `service.key` ever leaks, stop the server
and run `veil secret rotate-service-key`. The database without service.key still contains your
vault, aliases and routing; the service key only unlocks operational
secrets such as the Cloudflare token.
