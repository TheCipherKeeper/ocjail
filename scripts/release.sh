#!/usr/bin/env bash
# CI calls this only after every target has passed its checks.
set -euo pipefail
version="$(tr -d '\r\n' < VERSION)"
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]]; then
  echo "Invalid VERSION: $version" >&2
  exit 1
fi
tag="v$version"
flags=()
if [[ $version == *-* ]]; then
  flags+=(--prerelease)
fi
case "$GITHUB_REF" in
  refs/heads/main)
    if [[ $version != *-* ]]; then
      echo "Stable releases require an explicit $tag tag."
      exit 0
    fi
    flags+=(--target "$GITHUB_SHA")
    ;;
  refs/tags/v*)
    if [[ $GITHUB_REF != "refs/tags/$tag" ]]; then
      echo "Expected tag $tag, got $GITHUB_REF" >&2
      exit 1
    fi
    flags+=(--verify-tag)
    ;;
  *) echo "Unexpected release ref $GITHUB_REF" >&2; exit 1 ;;
esac

if state="$(gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json isDraft --jq .isDraft)"; then
  if [[ $state == true ]]; then
    echo "An unpublished draft already exists for $tag. Review it before retrying." >&2
    exit 1
  fi
  echo "Release $tag already exists. Existing assets are immutable."
  exit 0
fi

cd "${1:?missing artifact directory}"
assets=()
for target in windows-amd64.exe linux-amd64 linux-arm64 darwin-arm64; do
  for suffix in '' .modules.txt .cdx.json; do
    path="ocjail-$target$suffix"
    if [[ ! -s $path ]]; then
      echo "Missing release asset $path" >&2
      exit 1
    fi
    assets+=("$path")
  done
done
sha256sum "${assets[@]}" > SHA256SUMS
sha256sum -c SHA256SUMS
gh release create "$tag" --repo "$GITHUB_REPOSITORY" "${flags[@]}" \
  --title "ocjail $tag" --notes-file ../CHANGELOG.md "${assets[@]}" SHA256SUMS
