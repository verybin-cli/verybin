#!/bin/sh
# Build release binaries into dist/ and generate SHA256SUMS.
set -e
cd "$(dirname "$0")"
mkdir -p dist
for arch in amd64 arm64; do
  GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist/verybin-linux-$arch .
done
cp install.sh dist/
cd dist
case "$(uname)" in
  Darwin) SHASUM="shasum -a 256" ;;
  *) SHASUM="sha256sum" ;;
esac
$SHASUM verybin-linux-amd64 verybin-linux-arm64 > SHA256SUMS
ls -la
