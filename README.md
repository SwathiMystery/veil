<p align="center">
  <img src="docs/assets/hero.svg" alt="veil: one identity per site, none of them yours" width="100%">
</p>

<div align="center">

# veil

### *Every signup gets its own email, password and 2FA. None of it is yours to leak.*

Self-hosted identity masking. One 14 MB binary. Your domain. Your machine. Free.

[![CI](https://github.com/SwathiMystery/veil/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/SwathiMystery/veil/actions/workflows/ci.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/SwathiMystery/veil?include_prereleases&sort=semver)](https://github.com/SwathiMystery/veil/releases)
[![Go](https://img.shields.io/badge/go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![Binary](https://img.shields.io/badge/binary-14%20MB%20static-2ea44f)](#footprint)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Try it](#try-it-in-60-seconds) | [Tour](#a-tour) | [How it works](#how-mail-reaches-veil) | [Who else does this](#who-else-does-this) | [Get started](#get-started) | [Security](#security) | [Docs](docs/)

</div>

---

## Try it in 60 seconds

```bash
git clone https://github.com/SwathiMystery/veil && cd veil
scripts/demo.sh
```

A seeded instance at <http://127.0.0.1:8787>, password `demo-master-password-1`. Eight identities, a full inbox, two senders waiting for approval. No domain or account needed.

<p align="center">
  <img src="docs/assets/demo-new-identity.gif" alt="Creating an identity: label, site, one click, alias plus username plus password" width="100%">
</p>

<p align="center"><sub>One click. A fresh alias on your domain, a username, a password. Your real address never leaves the vault.</sub></p>

---

## What you get

| | |
|---|---|
| **An identity per site** | Alias, username, password with history, TOTP, notes and custom fields in one record. |
| **Masked email on your domain** | Forwards to your real inbox. Switch it off, hold new senders, or lock it, per alias. |
| **A private inbox** | Every mail is kept, encrypted. Read it, grab the one-time code, reply from the app. |
| **Reply as the alias** | Answer from Gmail and arrive as the alias. The site never sees you. |
| **Sender approval** | First-time senders wait in a queue. Approve once, block forever. |
| **Extension, CLI, API** | One click fills a signup. One command scripts it. Every screen is a JSON call. |

---

## A tour

<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/identities-dark.png"><img src="docs/assets/screens/identities-light.png" alt="Identities: every identity in one table" width="100%"></picture></p>
<p align="center"><sub>Every identity in one table, with its alias, where mail goes, and what arrived last.</sub></p>

<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/identity-dark.png"><img src="docs/assets/screens/identity-light.png" alt="Identity detail: alias controls, credentials, live TOTP" width="100%"></picture></p>
<p align="center"><sub>One identity, everything about it. Alias controls, credentials, a live two-factor code.</sub></p>

<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/inbox-dark.png"><img src="docs/assets/screens/inbox-light.png" alt="Inbox with a message open and a reply box sending from the alias" width="100%"></picture></p>
<p align="center"><sub>The inbox. Read, forward now, or reply as the alias.</sub></p>

<table>
<tr>
<td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/requests-dark.png"><img src="docs/assets/screens/requests-light.png" alt="Requests queue with approve and block per sender" ></picture></td>
<td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/settings-dark.png"><img src="docs/assets/screens/settings-light.png" alt="Domains settings" ></picture></td>
</tr>
<tr>
<td><sub>New senders wait for your decision.</sub></td>
<td><sub>Domains, destinations, delivery, extension pairing, import, audit, doctor.</sub></td>
</tr>
</table>

<table>
<tr>
<td width="62%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/identities-light.png"><img src="docs/assets/screens/identities-dark.png" alt="Identities in the other theme"></picture></td>
<td width="19%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/phone-identities-dark.png"><img src="docs/assets/screens/phone-identities-light.png" alt="Identities on a phone"></picture></td>
<td width="19%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/phone-inbox-dark.png"><img src="docs/assets/screens/phone-inbox-light.png" alt="A message open on a phone"></picture></td>
</tr>
<tr>
<td><sub>Dark and light, following your system setting. The screens above match the theme you are reading this in; this one is the other.</sub></td>
<td colspan="2"><sub>The same screens at phone width. A home-screen bookmark is the mobile app.</sub></td>
</tr>
</table>

<p align="center">
  <a href="docs/veil-overview.pdf"><img src="docs/assets/overview-cover.png" alt="veil overview deck" width="640"></a><br>
  <sub>Prefer slides? <a href="docs/veil-overview.pdf">Eleven pages</a> on the problem, the product, security and who else does this.</sub>
</p>

---

## How mail reaches veil

Pick a mode per domain. Mix them if you like.

| Mode | You need | You get | Setup |
|---|---|---|---|
| **Cloudflare rules** | A domain on Cloudflare | Aliases forwarded by Cloudflare. Runs on a laptop, no public URL. | 10 min |
| **Cloudflare worker** | The above plus a public HTTPS URL | Inbox, sender policy, reverse aliases. | 20 min |
| **Your own mail server** | A public IP with port 25 | Everything, with nobody else in the path. | An afternoon |

Forwarded mail arrives from a reverse alias such as `ra+k7m2p9qx@yourdomain.com`. Reply to it like any mail. veil checks it really came from you, rebuilds the message as the alias, signs it and sends it.

---

## Who else does this

Good products, all of them rented. Prices from each vendor's own page, 25 Dec 2026.

| Product | What you pay | Where your identities live |
|---|---|---|
| Cloaked | $9.99 a month yearly, $14.99 monthly | Their servers |
| SimpleLogin (Proton) | $36 a year, 10 aliases free | Proton |
| addy.io | $12 to $36 a year, free tier | One developer's servers |
| Firefox Relay | about $12 a year, phone mask $48 | Mozilla |
| Proton Pass | $35.88 a year, 10 aliases free | Proton |
| Fastmail | about $60 a year | Fastmail |
| IronVest, MySudo | $40 to $180 a year | Theirs |
| **veil** | **$0, MIT.** A domain, and a $4 VPS if you want it online | **Your machine** |

What veil adds: one identity per site rather than a bare alias, a vault file you own, forwarding you can switch off per alias, reverse aliases, sender approval, an API and a CLI. What they keep: real phone numbers today, data broker removal and insurance, shared domains with zero setup. The full table with features and sources: [docs/COMPARISON.md](docs/COMPARISON.md).

---

## Get started

Needs a domain on Cloudflare and Go 1.26 or a [release binary](https://github.com/SwathiMystery/veil/releases).

```bash
make build
./dist/veil init --data ~/.veil --recovery-kit ~/veil-recovery-kit.txt
./dist/veil serve --data ~/.veil &
./dist/veil secret set cf_api_token
./dist/veil dest add email you@gmail.com
./dist/veil domain add example.com --backend cloudflare_rules
./dist/veil identity new shop.example --label "Some shop"
```

Then load `extension/` unpacked in Chrome and pair it from Settings.

- [Ten minute walkthrough](docs/SETUP_10_MIN.md), [inbox and replies with Cloudflare](docs/SETUP_CLOUDFLARE.md), [your own mail server](docs/SETUP_SMTP.md)
- [Using veil](docs/USING.md): for people, and for developers with curl and CLI examples
- [Browser extension](docs/EXTENSION.md), [CLI](docs/CLI.md), [HTTP API](docs/API.md), [deploy files](deploy/)

---

## Security

- Master password never stored. Argon2id and HKDF wrap a random vault key; a 43 character recovery key wraps the same key.
- Three kinds of secret. Your data is readable only while unlocked. Mail is sealed to a public key so it can arrive while locked. Operational secrets live under a key file outside the database.
- Every ciphertext is bound to its row and column. Secure delete, key zeroing on lock.
- Replies are checked five ways before anything is sent as an alias, including an aligned DKIM signature that covers the reverse alias.
- Not zero knowledge: the server holds the key in memory while unlocked. Every hosted alias inbox has the same boundary.

Full adversary table: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Report issues per [SECURITY.md](SECURITY.md).

---

## Footprint

| | |
|---|---|
| Static binary, UI embedded | 14 MB |
| Idle memory with the vault open | about 18 MB |
| Dependencies | 8 Go modules, no JS framework, no build step |
| Tests | unit, end-to-end round trips, smoke run of the real binary in CI |

## Roadmap

- **Next**: masked phone numbers through your own Twilio or Telnyx account, SMTP submission on 587, more import formats, Firefox packaging, Have I Been Pwned checks.
- **Later**: SimpleLogin and addy.io passthrough, WebAuthn unlock, multi-user.
- **Never**: VPN, insurance, eSIM, cards, AI assistants. Services, not software.

## Contributing and license

Issues and pull requests welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Design tokens in [docs/DESIGN.md](docs/DESIGN.md), the full spec in [docs/SPEC.md](docs/SPEC.md). MIT, see [LICENSE](LICENSE); third party notices in [NOTICE](NOTICE).
