#!/usr/bin/env bash
# Build the embedded static Linux guest helpers and the host ocjail binary.
#
# Normal build on Linux/macOS/Windows (needs a C compiler for cgo):
#   ./scripts/build.sh
#
# Cross-compile examples:
#   GOOS=linux GOARCH=amd64 CC="zig cc -target x86_64-linux-gnu.2.28" ./scripts/build.sh
#   GOOS=linux GOARCH=arm64 CC="zig cc -target aarch64-linux-gnu.2.28" ./scripts/build.sh
#   GOOS=windows GOARCH=amd64 CC="zig cc -target x86_64-windows-gnu" ./scripts/build.sh
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -z "${VERSION:-}" ]; then
  if [ -f VERSION ]; then
    VERSION="$(tr -d '\r\n' < VERSION)"
  else
    VERSION="dev"
  fi
fi

# 1. Guest helpers are always Linux binaries, built statically without cgo.
mkdir -p internal/assets/guest
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -buildvcs=false -trimpath -ldflags "-s -w" \
    -o "internal/assets/guest/ocjail-guest-linux-$arch" ./cmd/ocjail-guest
done

# 2. Host binary. cgo is required by the microsandbox Go SDK (it dlopens the embedded FFI library).
TARGET_OS="${GOOS:-$(go env GOOS)}"
TARGET_ARCH="${GOARCH:-$(go env GOARCH)}"
EXT=""
if [ "$TARGET_OS" = "windows" ]; then
  EXT=".exe"
fi
OUT="${OUT:-dist/ocjail-${TARGET_OS}-${TARGET_ARCH}${EXT}}"
mkdir -p "$(dirname "$OUT")"
CGO_ENABLED=1 go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" -o "$OUT" ./cmd/ocjail
echo "built $OUT (version ${VERSION})"
