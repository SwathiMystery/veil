#!/bin/sh
# veil installer. Downloads the latest release for this machine, checks the
# SHA256, and puts the binary on your PATH.
#
#   curl -fsSL https://raw.githubusercontent.com/SwathiMystery/veil/main/scripts/install.sh | sh
#
# Options (environment variables):
#   VEIL_VERSION=v0.1.5      install a specific tag instead of the latest
#   VEIL_INSTALL_DIR=~/bin   where to put the binary (default: /usr/local/bin
#                            if writable, else ~/.local/bin)
set -eu

REPO="SwathiMystery/veil"

say() { printf '%s\n' "$*"; }
die() { printf 'veil install: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required"; }

need curl; need tar; need uname; need mktemp

os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
case "$os" in
  darwin|linux) ;;
  mingw*|msys*|cygwin*) die "on Windows, download veil-windows-amd64.zip from https://github.com/$REPO/releases/latest" ;;
  *) die "unsupported operating system: $os" ;;
esac
case "$arch" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) die "unsupported architecture: $arch" ;;
esac

if [ -n "${VEIL_VERSION:-}" ]; then
  base="https://github.com/$REPO/releases/download/$VEIL_VERSION"
else
  base="https://github.com/$REPO/releases/latest/download"
fi
asset="veil-$os-$arch.tar.gz"

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t veil)
trap 'rm -rf "$tmp"' EXIT

say "Downloading $asset"
curl -fsSL --retry 3 -o "$tmp/$asset" "$base/$asset" || die "download failed: $base/$asset"
curl -fsSL --retry 3 -o "$tmp/SHA256SUMS" "$base/SHA256SUMS" || die "could not fetch SHA256SUMS"

want=$(grep " $asset\$" "$tmp/SHA256SUMS" | awk '{print $1}')
[ -n "$want" ] || die "no checksum for $asset in SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$tmp/$asset" | awk '{print $1}')
else
  got=$(shasum -a 256 "$tmp/$asset" | awk '{print $1}')
fi
[ "$want" = "$got" ] || die "checksum mismatch for $asset (expected $want, got $got)"
say "Checksum verified"

tar -xzf "$tmp/$asset" -C "$tmp"
bin=$(find "$tmp" -type f -name veil | head -n 1)
[ -n "$bin" ] || die "binary not found in archive"

dir="${VEIL_INSTALL_DIR:-}"
if [ -z "$dir" ]; then
  if [ -w /usr/local/bin ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
fi
mkdir -p "$dir"
install -m 0755 "$bin" "$dir/veil" 2>/dev/null || { cp "$bin" "$dir/veil" && chmod 0755 "$dir/veil"; }

case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "Note: $dir is not on your PATH. Add it, for example:  export PATH=\"$dir:\$PATH\"" ;;
esac

say ""
say "Installed $("$dir/veil" version 2>/dev/null || echo veil) to $dir/veil"
say ""
say "Next:"
say "  veil init --data ~/.veil        # create the vault, prints a recovery key"
say "  veil serve --data ~/.veil       # then open http://127.0.0.1:8787"
say ""
say "Ten minute setup guide: https://github.com/$REPO/blob/main/docs/SETUP_10_MIN.md"
