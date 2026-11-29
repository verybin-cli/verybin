#!/bin/sh
# Build release binaries into dist/ and generate SHA256SUMS.
set -e
cd "$(dirname "$0")"
mkdir -p dist
for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  os=${platform%/*} arch=${platform#*/}
  GOOS=$os GOARCH=$arch CGO_ENABLED=0 \
    go build -trimpath -ldflags "-s -w" -o dist/verybin-$os-$arch .
done
cp install.sh dist/
cd dist
case "$(uname)" in
  Darwin) SHASUM="shasum -a 256" ;;
  *) SHASUM="sha256sum" ;;
esac
$SHASUM verybin-* > SHA256SUMS
ls -la
