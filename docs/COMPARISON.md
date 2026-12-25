# Who already does this well?


Plenty of products, and most of them are worth the money if you want someone else to run things. Prices were read from each vendor's own pricing page on 25 Dec 2026, in US dollars; the few places where a page hides its prices are marked.

| Product | What you pay | What you get | Where your data lives |
|---|---|---|---|
| **Cloaked** | $14.99 a month, or $9.99 a month paid yearly ($119.99) | Unlimited email and phone aliases, a hosted inbox per identity, passwords and TOTP, extension and apps, data broker removal, VPN, $1M identity theft insurance | Cloaked's servers (US) |
| **SimpleLogin** (Proton) | Free for 10 aliases; Premium $4 a month or $36 a year | Unlimited aliases on shared or your own domains, reply from the alias, PGP, extension. Open source | Proton (Switzerland) |
| **addy.io** | Free; Lite $12 a year; Pro $4 a month or $36 a year | Same idea, cheaper; 50 to 200 replies a day, tracker stripping. Open source and self-hostable | One developer's servers (Netherlands) |
| **Firefox Relay** | 5 masks free; Premium about $0.99 a month yearly; email plus one phone mask $3.99 a month yearly (page is geo-gated, figures from Mozilla's own posts) | Email masks on mozmail.com, one US or Canadian phone number with monthly limits, built into Firefox | Mozilla (US) |
| **Apple Hide My Email** | Inside iCloud+ from $0.99 a month | Unlimited @icloud.com aliases offered in every signup field on Apple devices | Apple |
| **DuckDuckGo Email Protection** | Free | Unlimited @duck.com addresses with tracker stripping, no inbox, no custom domain | DuckDuckGo (US) |
| **Fastmail** | Masked Email in every plan; Individual about $5 a month paid yearly (page shows local currency) | Masked addresses inside a full hosted mailbox | Fastmail (US data centres) |
| **Proton Pass** | 10 aliases free; Plus $2.99 a month on promo or $35.88 a year | Aliases, passwords and TOTP in one vault; the alias backend is SimpleLogin | Proton (Switzerland) |
| **Bitwarden** | Free; Premium $19.80 a year | Passwords and TOTP; its generator mints aliases at SimpleLogin, addy.io, Relay, Fastmail, DuckDuckGo or Forward Email. Forwards nothing itself | Bitwarden cloud or your server |
| **IronVest** (ex Blur) | Plus $39.99 a year, Ultimate $99.99 a year (App Store; the website no longer lists prices) | Masked email, a masked phone number, masked cards | IronVest (US) |
| **MySudo** | SudoGo $1.99 a month to SudoMax $14.99 a month | A few whole personas, each with a phone number, an email and a virtual card. Personas, not one identity per site | Anonyome Labs (US) |
| **Forward Email** | Free forwarding on your own domain; $3 a month for a mailbox and sending | The closest commercial cousin of a self-hosted forwarder. Open source | Forward Email (US) or yours |
| Numbers and cards only | Privacy.com free for 12 cards a month; Hushed from $6.99 a month; Burner $7.99 a month | Virtual cards, or a second phone line | Each vendor |

### What veil does that most of them do not

- **It costs nothing, and stays that way.** MIT licensed. Your only bills are a domain you probably already own and, if you want the inbox reachable from anywhere, a $4 VPS. Even then it is less than one alias subscription, and it covers passwords and TOTP too.
- **One identity per site, not just an alias.** Alias, username, password, two-factor secret, notes and custom fields live in one record. Of the products above only Cloaked and Proton Pass bundle this; the alias services leave your passwords to another app.
- **Your domain, your machine.** If a vendor raises prices, gets acquired or shuts a product down, aliases on a shared domain die with it. Aliases on your own domain keep working, and the vault file is yours to back up.
- **A private inbox with forwarding you can switch off per alias.** Among the alias services only Cloaked, Fastmail and the paid Forward Email tier keep your mail; the rest forward and forget.
- **Reply from the mailbox you already use.** Reverse aliases let you answer from Gmail and arrive as the alias. SimpleLogin, addy.io and Relay have this; Cloaked does not.
- **Sender approval per alias**, so a new sender on a sensitive alias waits for your decision instead of reaching you.
- **A full HTTP API and a CLI in the same binary**, so a script can mint an identity, read the one-time code and move on.
- **Small.** 14 MB on disk, about 18 MB of memory, one SQLite file. No account anywhere.

### What they do that veil does not, in fairness

- **Real phone numbers** with calls and texts (Cloaked, Relay, MySudo, IronVest). veil's next release adds them through your own Twilio or Telnyx account; nothing in software gives you a number for free.
- **Data broker removal and identity theft insurance** (Cloaked). Those are services with people behind them, not code.
- **Shared domains with years of sender reputation and zero setup** (SimpleLogin, addy.io, DuckDuckGo, Apple). With veil you bring a domain and ten minutes.
- **Someone else carries the pager.** If your laptop is off in Cloudflare rules mode, mail still forwards, because Cloudflare does the forwarding. In worker or native mode, your server has to be up.

Back to the [README](../README.md).
