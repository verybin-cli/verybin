#!/bin/sh
# verybin installer
#   curl -fsSL https://github.com/YOUR_GITHUB_USER/verybin/releases/latest/download/install.sh | sh
# Downloads the binary for this platform from GitHub Releases, verifies it
# against SHA256SUMS, and installs to /usr/local/bin (sudo if needed).
set -eu

# TODO: set to the real "owner/repo" before publishing the release.
REPO="YOUR_GITHUB_USER/verybin"
DEST="${VERYBIN_INSTALL_DIR:-/usr/local/bin}"

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) ASSET=verybin-linux-amd64 ;;
  Linux/aarch64 | Linux/arm64) ASSET=verybin-linux-arm64 ;;
  *) echo "Error: unsupported platform $(uname -s)/$(uname -m); releases cover Linux amd64/arm64 only." >&2; exit 1 ;;
esac

BASE="https://github.com/$REPO/releases/latest/download"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$2" "$1"
  else
    wget -qO "$2" "$1"
  fi
}

echo "Downloading $ASSET ..."
fetch "$BASE/$ASSET" "$TMP/verybin"
fetch "$BASE/SHA256SUMS" "$TMP/SHA256SUMS"

(cd "$TMP" && sha256sum --quiet --ignore-missing -c SHA256SUMS) ||
  { echo "Error: checksum verification failed for $ASSET" >&2; exit 1; }

if [ "$(id -u)" = 0 ] || [ -d "$DEST" ] && [ -w "$DEST" ]; then
  INSTALL="install"
else
  echo "Installing to $DEST (needs sudo) ..."
  INSTALL="sudo install"
fi
mkdir -p "$DEST"
$INSTALL -m 755 "$TMP/verybin" "$DEST/verybin"

"$DEST/verybin" --version
echo "Installed. Try: echo hello | verybin"
