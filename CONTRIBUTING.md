# Contributing to veil

Thanks for your interest. veil is early and contributions are welcome.

## What we need most

1. **Real-world setup reports.** Cloudflare rules, Cloudflare worker and native SMTP against live zones and relay providers. Open an issue with what broke, even if you fixed it.
2. **Browser extension coverage.** Sites whose signup or login forms are not detected, React or shadow DOM forms that resist filling, Firefox packaging.
3. **Import formats.** 1Password, Chrome, LastPass, KeePass exports.
4. **Phone aliases (R2).** Twilio or Telnyx integration per docs/SPEC.md section 8.
5. **Tests and docs.** Edge cases, translations of the setup guides, screenshots on other platforms.

## Development

```bash
git clone https://github.com/SwathiMystery/veil && cd veil
make build          # dist/veil
make test           # go test -race ./...
make smoke          # builds, boots a throwaway instance, walks the API, SMTP, CLI and UI
scripts/demo.sh     # seeded instance at http://127.0.0.1:8787 for poking at the UI
```

Go 1.26 or later, no cgo. The web UI and extension are plain JavaScript with no build step; `node ui/check.mjs` lints the UI bundle.

## Ground rules

- **The spec is the contract.** docs/SPEC.md describes every route, table and flow. Change the spec in the same pull request when behaviour changes.
- **Every change ships with tests.** Unit tests in the package, and an end-to-end case in internal/e2e when a flow changes.
- **No new dependencies** without a line in docs/SPEC.md section 12 explaining why the standard library is not enough.
- **Plain punctuation** in every user-facing string, doc and comment: no em dashes, no emoji, no ellipsis characters, no arrows. `make punct-check` enforces it.
- **Security findings** go to the address in SECURITY.md, not to a public issue.

## Pull requests

- Branch off `main`. One logical change per pull request.
- `make test`, `make vet`, `make punct-check` and `make smoke` must pass. CI runs the same plus govulncheck, the 20 MB binary gate and the 50 MB RSS gate.
- Write a real commit message that explains why.
- Update README.md or the docs when you add a command, route or setting.

## Where things live

```
cmd/veil           entry point and subcommand dispatch
internal/httpapi   one file per API area; routes register themselves
internal/mail      inbound pipeline, policy, forward and reply builders
internal/vault     key hierarchy and lock state
ui/                web UI (views/*.js, one per screen)
extension/         MV3 extension
docs/SPEC.md       the full design; docs/CONTRACTS.md the shared interfaces
```

## License

By contributing you agree your work is licensed under the MIT license.
