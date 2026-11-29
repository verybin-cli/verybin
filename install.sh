#!/bin/sh
# verybin installer
#   curl -fsSL https://github.com/verybin-cli/verybin/releases/latest/download/install.sh | sh
# Downloads the binary for this platform from GitHub Releases, verifies it
# against SHA256SUMS, and installs to /usr/local/bin (sudo if needed).
set -eu

# TODO: set to the real "owner/repo" before publishing the release.
REPO="verybin-cli/verybin"
DEST="${VERYBIN_INSTALL_DIR:-/usr/local/bin}"

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) ASSET=verybin-linux-amd64 ;;
  Linux/aarch64 | Linux/arm64) ASSET=verybin-linux-arm64 ;;
  Darwin/x86_64) ASSET=verybin-darwin-amd64 ;;
  Darwin/arm64) ASSET=verybin-darwin-arm64 ;;
  *) echo "Error: unsupported platform $(uname -s)/$(uname -m); releases cover Linux and macOS (amd64/arm64) only." >&2; exit 1 ;;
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
fetch "$BASE/$ASSET" "$TMP/$ASSET"
fetch "$BASE/SHA256SUMS" "$TMP/SHA256SUMS"

case "$(uname)" in
  Darwin) SHASUM="shasum -a 256" ;;
  *) SHASUM="sha256sum" ;;
esac
(cd "$TMP" && $SHASUM --quiet --ignore-missing -c SHA256SUMS) ||
  { echo "Error: checksum verification failed for $ASSET" >&2; exit 1; }

if [ "$(id -u)" = 0 ] || { [ -d "$DEST" ] && [ -w "$DEST" ]; }; then
  mkdir -p "$DEST"
  install -m 755 "$TMP/$ASSET" "$DEST/verybin"
else
  echo "Installing to $DEST (needs sudo) ..."
  command -v sudo >/dev/null 2>&1 ||
    { echo "Error: destination is not writable and sudo is unavailable" >&2; exit 1; }
  sudo mkdir -p "$DEST"
  sudo install -m 755 "$TMP/$ASSET" "$DEST/verybin"
fi

"$DEST/verybin" --version
echo "Installed. Try: echo hello | verybin"
