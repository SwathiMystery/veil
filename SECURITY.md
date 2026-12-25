# Security policy

## Reporting a vulnerability

Please report security issues privately to **swatzdev@gmail.com** with "veil security" in the subject. Include what you found, how to reproduce it and what you think the impact is. You will get an acknowledgement within 48 hours and a fix or a mitigation plan before any public disclosure. Credit is given in the release notes unless you prefer otherwise.

Please do not open public issues for vulnerabilities.

## Scope

veil is self-hosted software. The threat model in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) lists fourteen adversaries and what each one gets. Reports are most valuable when they show one of those adversaries getting more than the table says, for example:

- reading vault fields (passwords, TOTP, usernames, notes) from a copy of `veil.db` without the master password
- reading stored mail while the vault is locked
- relaying mail as an alias without passing the reverse-alias authorization rules
- bypassing CSRF, token scope or origin checks on the web UI or extension
- making the Cloudflare ingress accept an unsigned or replayed message
- escaping the sandboxed mail view or injecting headers through compose

Out of scope, because the model already concedes them: a compromised machine while the vault is unlocked, a stolen data directory together with a device key, and the server reading inbound mail in clear to apply policy.

## Supported versions

The latest release on the `main` branch. Alpha releases receive fixes on `main` only.
