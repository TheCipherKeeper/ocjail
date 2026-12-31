#!/usr/bin/env bash
# Run formatting, vet and unit-test checks. Set OCJAIL_RACE=1 to also run the race detector.
set -euo pipefail
cd "$(dirname "$0")/.."

bash scripts/build.sh
unformatted="$(gofmt -l cmd internal)"
if [ -n "$unformatted" ]; then
  echo "gofmt is required for:" >&2
  echo "$unformatted" >&2
  exit 1
fi

go vet ./...
go test -count=1 ./...
if [ "${OCJAIL_RACE:-0}" = "1" ]; then
  go test -race -count=1 ./...
fi
echo "checks passed"
