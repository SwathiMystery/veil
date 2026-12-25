#!/usr/bin/env bash
# scripts/update-tap.sh vX.Y.Z: regenerate the Homebrew formula for a published
# release and push it to github.com/SwathiMystery/homebrew-tap.
# Needs: gh (logged in), curl. Run after the release workflow has uploaded
# SHA256SUMS for the tag.
set -euo pipefail
VERSION=${1:?usage: scripts/update-tap.sh vX.Y.Z}
REPO=SwathiMystery/veil
TAP=SwathiMystery/homebrew-tap
BASE="https://github.com/$REPO/releases/download/$VERSION"
sums=$(curl -fsSL "$BASE/SHA256SUMS")
sha() { printf '%s\n' "$sums" | grep " veil_${VERSION}_$1.tar.gz\$" | awk '{print $1}'; }
for t in darwin_arm64 darwin_amd64 linux_arm64 linux_amd64; do [ -n "$(sha $t)" ] || { echo "no checksum for $t" >&2; exit 1; }; done
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
if gh repo view "$TAP" >/dev/null 2>&1; then
  gh repo clone "$TAP" "$work/tap" -- -q
else
  gh repo create "$TAP" --public --description "Homebrew tap for veil" >/dev/null
  git init -q "$work/tap" && (cd "$work/tap" && git checkout -q -b main && git remote add origin "https://github.com/$TAP.git")
fi
mkdir -p "$work/tap/Formula"
cat > "$work/tap/Formula/veil.rb" <<RB
class Veil < Formula
  desc "Self-hosted identity masking: a new email and password for every website you use"
  homepage "https://github.com/$REPO"
  version "${VERSION#v}"
  license "MIT"

  on_macos do
    on_arm do
      url "$BASE/veil_${VERSION}_darwin_arm64.tar.gz"
      sha256 "$(sha darwin_arm64)"
    end
    on_intel do
      url "$BASE/veil_${VERSION}_darwin_amd64.tar.gz"
      sha256 "$(sha darwin_amd64)"
    end
  end

  on_linux do
    on_arm do
      url "$BASE/veil_${VERSION}_linux_arm64.tar.gz"
      sha256 "$(sha linux_arm64)"
    end
    on_intel do
      url "$BASE/veil_${VERSION}_linux_amd64.tar.gz"
      sha256 "$(sha linux_amd64)"
    end
  end

  def install
    bin.install "veil"
    pkgshare.install "extension"
    doc.install "README.md", "NOTICE"
  end

  def caveats
    <<~EOS
      First run:
        veil init --data ~/.veil
        veil serve --data ~/.veil
      then open http://127.0.0.1:8787
      The browser extension is in #{pkgshare}/extension (load it unpacked).
    EOS
  end

  test do
    assert_match "veil", shell_output("#{bin}/veil version")
  end
end
RB
[ -f "$work/tap/README.md" ] || printf '# homebrew-tap\n\n    brew install SwathiMystery/tap/veil\n\nFormulae for [veil](https://github.com/%s).\n' "$REPO" > "$work/tap/README.md"
cd "$work/tap" && git add -A && git -c user.name=Swathi -c user.email=swatzdev@gmail.com commit -q -m "veil $VERSION" && git push -q -u origin main
echo "tap updated to $VERSION"
