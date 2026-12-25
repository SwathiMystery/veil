# veil design system

Source of truth: the Claude Design canvas "veil visual identity" (private artifact
FDbsabHaG71uJnDyhhdqEt). Reference copies of every artboard live in docs/design/*.dc.html;
they are plain HTML with inline styles and are the pixel reference for the web UI,
the extension popup, the README banner and the deck cover.

## Logo

- Mark: a ring (you) half covered by a gradient veil (the identity a site sees). The ring
  stays faintly visible through the veil. SVG, viewBox 0 0 120 120:
  ring `circle cx=46 cy=60 r=33 stroke-width=10` in the text colour;
  veil `rect x=56 y=12 width=52 height=96 rx=24 transform=rotate(-12 82 60)` filled with
  the gradient; ring redrawn over the veil in the ground colour at opacity 0.22, clipped
  to the veil rect.
- Below 24 px: stroke-width 12 to 14 and no see-through ring.
- Wordmark: "veil" in Bricolage Grotesque 800, letter-spacing about -0.05 em.
- App icon: rounded square (radius 24 percent) on `linear-gradient(145deg, #121828, #07090f)`
  with a 1 px white border at 10 percent, mark at 62 percent of the tile.
- Files: docs/assets/logo.svg (lockup), docs/assets/logo-mark.svg, ui/favicon.svg,
  extension/icons/icon-{16,32,48,128}.png.

## Colour

Dark is the default; light follows prefers-color-scheme. Settings offers an Appearance preference (System, Light, Dark) kept per browser as a data-theme attribute on the root.

| Token | Dark | Light |
|---|---|---|
| --bg (ground) | #07090f | #f6f7fb |
| --surface | #0f131d | #ffffff |
| --surface-2 (raised) | #151b28 | #eef0f6 |
| --sidebar | #0a0d15 | #f0f2f8 |
| --border (hairline) | rgba(255,255,255,0.08) | rgba(11,14,23,0.08) |
| --border-strong | rgba(255,255,255,0.14) | rgba(11,14,23,0.14) |
| --text | #f2f4fb | #0b0e17 |
| --text-2 (secondary) | #a7afc9 | #4a5370 |
| --muted | #7b84a3 | #5f6883 |
| --link | #9aa8ff | #4c5ae6 |
| --grad-1 | #7c8cff | #5b6cf2 |
| --grad-2 | #5ee7df | #2ec4b6 |
| --ok | #6ee7b7 | #0c7556 |
| --warn | #f5c56b | #8f5e12 |
| --danger | #ff8a8a | #c23b3b |
| --shadow | none on dark | 0 10px 30px rgba(11,14,23,0.08) |

Light --muted, --ok and --warn are darker than the canvas values (#6b7490, #16a37a,
#b7791f) so that 11 to 13 px text in those colours reaches 4.5:1 on every light ground,
including --surface-2 (#5f6883 is 4.9:1 there, the canvas value was 4.1:1). Text on the
gradient button is #07090f in both themes (4.6:1 on the light grad-1; white would be 2.2:1
on grad-2).

The gradient `linear-gradient(135deg, var(--grad-1), var(--grad-2))` appears once per
screen: the one primary button, focus rings (`0 0 0 3px rgba(124,140,255,0.22)` plus a
grad-1 border), the TOTP countdown ring. Status pills: colour text on a 10 percent tint
with a 28 percent border of the same colour. Status is always a dot or pill plus a word.

## Type

- Display and titles: Bricolage Grotesque 800 (bundled, ui/fonts/bricolage-grotesque-800.woff2,
  latin subset, OFL). h1 36 px, letter-spacing -1.6 px; h2 24 px, -0.8 px; card titles 20 px.
- Body and controls: Inter where installed, else the system stack
  (`Inter, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`). 14 to 15 px, line-height 1.5.
- Mono (aliases, codes, ids, column labels): `ui-monospace, "JetBrains Mono", Menlo, monospace`.
  Column labels are 10 px, letter-spacing 2 px, uppercase, muted.

## Shape and spacing

Radius 12 px on controls, 18 px on cards, 10 px on nav items, 999 on pills. Controls are
at least 40 px tall, primary actions 44 px. Cards have a hairline border and no shadow on
dark. Page padding 32 px by 40 px. Gaps 12 to 22 px.

## Layout

- Sidebar 232 px: logo lockup, nav (Identities with count, Inbox with held badge, Requests,
  Trash, divider, Settings), vault status card pinned to the bottom with Lock now.
  On phones the sidebar becomes a top bar with the same items in a row that wraps.
- Identities: page header with h1 and subtitle, Import CSV and the gradient New identity
  button; a four-tile stat strip (identities, aliases active, mail today, waiting for you);
  search with a "/" hint and filter pills; the table in a card with mono column labels and
  per-row copy buttons; default row tinted with grad-1 at 5 percent.
- Inbox: h1 with pill tabs (Messages, Requests with badge, Unread) and Compose as alias;
  two panes, 400 px list of message cards and a reading pane with a header card
  (subject, from, to, check pills), body, a warn-tinted "forwarding off" strip with
  Forward now, and a composer that ends in the gradient Send as alias button.
- Identity detail: breadcrumb, a 56 px monogram tile, h1 with favourite star and default
  pill, site pill and dates; underline tabs; two columns (alias card with four controls and
  counters, then a credentials list with the TOTP ring; notes and fields, sites, contacts).
- Extension popup 360 by 600: header with mark and lock state, "This site" block, the
  matched identity card with copy buttons and Fill login, New identity for this host,
  codes that just arrived, pairing footer.

## Copy

Plain punctuation. Short sentences. No exclamation marks, no emoji, no mascots.
