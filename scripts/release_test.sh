#!/usr/bin/env bash
# Exercise the release policy without a token, network or real repository.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/release.sh"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
mkdir release
for arch in windows-amd64.exe linux-amd64 linux-arm64 darwin-arm64; do
  for suffix in '' .modules.txt .cdx.json; do
    echo test > "release/ocjail-$arch$suffix"
  done
done

export GITHUB_SHA=abc123 GITHUB_REPOSITORY=test/project GITHUB_REF=refs/heads/main
gh() {
  if [[ $2 == view ]]; then
    [[ -n ${EXISTING:-} ]] || return 1
    echo "$EXISTING"
  else
    echo "$*" >> "$tmp/calls"
  fi
}
run_release() ( source "$script" release )
echo 1.0.0-alpha.2 > VERSION
run_release
grep -q 'release create v1.0.0-alpha.2 .*--prerelease --target abc123' calls
test "$(wc -l < release/SHA256SUMS)" -eq 12
EXISTING=false run_release
if EXISTING=true run_release; then exit 1; fi
echo 1.0.0 > VERSION
run_release
test "$(wc -l < calls)" -eq 1
export GITHUB_REF=refs/tags/v1.0.1
if run_release; then exit 1; fi
export GITHUB_REF=refs/tags/v1.0.0
run_release
grep -q 'release create v1.0.0 .*--verify-tag' calls
rm release/ocjail-linux-arm64
if run_release; then exit 1; fi
test "$(wc -l < calls)" -eq 2
echo 'Release policy checks passed'
