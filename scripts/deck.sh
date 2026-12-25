#!/usr/bin/env bash
# scripts/deck.sh: render docs/deck/deck.html to docs/veil-overview.pdf and
# docs/assets/overview-cover-light.png with headless Chrome. Run after editing the deck
# or replacing a screenshot in docs/assets (the deck copies them).
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
CHROME=${CHROME:-}
for c in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" google-chrome chromium chromium-browser; do
  if [ -z "$CHROME" ] && command -v "$c" >/dev/null 2>&1; then CHROME=$c; fi
done
[ -n "$CHROME" ] || { echo "no Chrome or Chromium found; set CHROME=/path/to/chrome" >&2; exit 1; }
cd "$REPO/docs/deck"
cp ../assets/screens/identities-light.png ./identities.png; cp ../assets/screens/inbox-light.png ./inbox.png; cp ../assets/screens/identity-light.png ./identity-detail.png; cp ../assets/screens/requests-light.png ./requests.png
"$CHROME" --headless=new --disable-gpu --no-pdf-header-footer --virtual-time-budget=3000 \
  --print-to-pdf="$REPO/docs/veil-overview.pdf" "file://$PWD/deck.html" 2>/dev/null
"$CHROME" --headless=new --disable-gpu --hide-scrollbars --window-size=1280,720 --virtual-time-budget=2000 \
  --screenshot="$REPO/docs/assets/overview-cover-light.png" "file://$PWD/deck.html" 2>/dev/null
ls -la "$REPO/docs/veil-overview.pdf" "$REPO/docs/assets/overview-cover-light.png"
