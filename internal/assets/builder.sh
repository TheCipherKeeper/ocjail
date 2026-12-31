#!/bin/sh
set -eu
export DEBIAN_FRONTEND=noninteractive
export PNPM_HOME=/usr/local/share/pnpm
export PATH="/usr/local/share/pnpm/bin:$PATH"
mkdir -p "$PNPM_HOME/bin"

CACHE_DIR=/opt/ocjail-cache
mkdir -p "$CACHE_DIR/apt/archives/partial" "$CACHE_DIR/apt/lists/partial" "$CACHE_DIR/downloads" \
  "$CACHE_DIR/uv" "$CACHE_DIR/pnpm/store" "$CACHE_DIR/pnpm/cache" "$CACHE_DIR/npm" "$CACHE_DIR/nuget"
export UV_CACHE_DIR="$CACHE_DIR/uv"
export UV_LINK_MODE=copy
export npm_config_cache="$CACHE_DIR/npm"
export NUGET_PACKAGES="$CACHE_DIR/nuget"
# pnpm reads settings from ~/.config/pnpm/rc (and npm_config_store_dir/cache_dir).
mkdir -p /root/.config/pnpm
printf 'store-dir=%s\ncache-dir=%s\n' "$CACHE_DIR/pnpm/store" "$CACHE_DIR/pnpm/cache" > /root/.config/pnpm/rc

echo "[builder] apt-get update (apt archives/lists cached in $CACHE_DIR)"
# Official Ubuntu images ship docker-clean, which deletes *.deb from
# /var/cache/apt/archives after every install; drop it so the bind-mounted
# cache keeps packages for the next build.
rm -f /etc/apt/apt.conf.d/docker-clean
apt-get -o Dir::State::lists="$CACHE_DIR/apt/lists" update
rm -rf /var/cache/apt/archives
ln -s "$CACHE_DIR/apt/archives" /var/cache/apt/archives

echo "[builder] apt-get install"
apt-get -o Dir::State::lists="$CACHE_DIR/apt/lists" install -y --no-install-recommends \
{{APT_ARGS}}
# Runtime shared libraries required by the official Node.js Linux binary.
apt-get -o Dir::State::lists="$CACHE_DIR/apt/lists" install -y --no-install-recommends libatomic1 libstdc++6

case "$(uname -m)" in
  x86_64|amd64) GLAB_ARCH=amd64; NODE_ARCH=x64 ;;
  aarch64|arm64) GLAB_ARCH=arm64; NODE_ARCH=arm64 ;;
  *) echo "[builder] unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
TOOLS_TMP="$(mktemp -d)"
trap 'rm -rf "$TOOLS_TMP"' EXIT

fetch_cached() {
  url="$1"
  name="$2"
  dest="$CACHE_DIR/downloads/$name"
  if [ ! -s "$dest" ]; then
    echo "[builder] download: $name" >&2
    tmp="$dest.part.$$"
    curl -fsSL --retry 3 --retry-delay 2 "$url" -o "$tmp"
    mv "$tmp" "$dest"
  else
    echo "[builder] из кэша: $name" >&2
  fi
  printf '%s' "$dest"
}

echo "[builder] installing uv (latest)"
curl -fsSL --retry 3 --retry-delay 2 https://astral.sh/uv/install.sh -o "$TOOLS_TMP/uv-install.sh"
UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh "$TOOLS_TMP/uv-install.sh"
uv --version

echo "[builder] installing glab (latest release)"
curl -fsSL --retry 3 --retry-delay 2 \
  "https://gitlab.com/api/v4/projects/gitlab-org%2Fcli/releases/permalink/latest" \
  -o "$TOOLS_TMP/glab-release.json"
GLAB_VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tag_name"].lstrip("v"))' "$TOOLS_TMP/glab-release.json")"
GLAB_ASSET="glab_${GLAB_VERSION}_linux_${GLAB_ARCH}.tar.gz"
GLAB_BASE="https://gitlab.com/api/v4/projects/gitlab-org%2Fcli/packages/generic/glab/${GLAB_VERSION}"
GLAB_ARCHIVE="$(fetch_cached "$GLAB_BASE/$GLAB_ASSET" "$GLAB_ASSET")"
curl -fsSL --retry 3 --retry-delay 2 "$GLAB_BASE/checksums.txt" -o "$TOOLS_TMP/glab-checksums.txt"
(cd "$CACHE_DIR/downloads" && grep -F "  ${GLAB_ASSET}" "$TOOLS_TMP/glab-checksums.txt" | sha256sum -c -)
mkdir -p "$TOOLS_TMP/glab"
tar -xzf "$GLAB_ARCHIVE" -C "$TOOLS_TMP/glab"
install -m 0755 "$TOOLS_TMP/glab/bin/glab" /usr/local/bin/glab
glab --version

echo "[builder] installing Node.js LTS (latest)"
curl -fsSL --retry 3 --retry-delay 2 https://nodejs.org/dist/index.json -o "$TOOLS_TMP/node-index.json"
NODE_VERSION="$(python3 - "$TOOLS_TMP/node-index.json" <<'PY'
import json, sys
for release in json.load(open(sys.argv[1])):
    if release.get("lts"):
        print(release["version"])
        break
else:
    raise SystemExit("no Node.js LTS release found")
PY
)"
NODE_ASSET="node-${NODE_VERSION}-linux-${NODE_ARCH}.tar.gz"
NODE_BASE="https://nodejs.org/dist/${NODE_VERSION}"
NODE_ARCHIVE="$(fetch_cached "$NODE_BASE/$NODE_ASSET" "$NODE_ASSET")"
curl -fsSL --retry 3 --retry-delay 2 "$NODE_BASE/SHASUMS256.txt" -o "$TOOLS_TMP/node-SHASUMS256.txt"
(cd "$CACHE_DIR/downloads" && grep -F "  ${NODE_ASSET}" "$TOOLS_TMP/node-SHASUMS256.txt" | sha256sum -c -)
tar -xzf "$NODE_ARCHIVE" --strip-components=1 -C /usr/local
node --version

echo "[builder] installing pnpm (latest)"
npm install -g --no-audit --no-fund pnpm@latest
rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx \
  /usr/local/lib/node_modules/corepack /usr/local/bin/corepack
pnpm --version

if command -v dotnet >/dev/null 2>&1; then
  echo "[builder] installing PowerShell 7 LTS (dotnet global tool)"
  DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet tool install --global PowerShell --version 7.4.22
  ln -sf /root/.dotnet/tools/pwsh /usr/local/bin/pwsh
  pwsh --version
fi

if command -v java >/dev/null 2>&1; then
  echo "[builder] installing Ghidra 11.4.2 (headless)"
  GHIDRA_ZIP="$(fetch_cached \
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.4.2_build/ghidra_11.4.2_PUBLIC_20250826.zip" \
    "ghidra_11.4.2_PUBLIC_20250826.zip")"
  python3 -m zipfile -e "$GHIDRA_ZIP" "$TOOLS_TMP/ghidra-unpack"
  GHIDRA_DIR="$(find "$TOOLS_TMP/ghidra-unpack" -maxdepth 1 -type d -name 'ghidra_*' | head -n 1)"
  test -n "$GHIDRA_DIR"
  rm -rf /opt/ghidra
  mv "$GHIDRA_DIR" /opt/ghidra
  cat > /usr/local/bin/analyzeHeadless <<'EOF'
#!/bin/sh
export GHIDRA_INSTALL_DIR=/opt/ghidra
exec /opt/ghidra/support/analyzeHeadless "$@"
EOF
  chmod 0755 /usr/local/bin/analyzeHeadless
  (analyzeHeadless 2>&1 || true) | head -n 3
fi

{{UV_RUN}}

{{PNPM_RUN}}

mkdir -p /root/.config/ocjail /workspace /var/log/ocjail /run/ocjail /opt/ocjail/state /opt/ocjail/opencode-config
install -m 0755 {{BUILD_DIR}}/opencode /usr/local/bin/opencode
install -m 0755 {{BUILD_DIR}}/ocjail-guest /usr/local/bin/ocjail-guest
ln -sf /usr/local/bin/ocjail-guest /usr/local/bin/ocjail-prepare
ln -sf /usr/local/bin/ocjail-guest /usr/local/bin/ocjail-doctor

# Signal the host that apt/tools/setup succeeded; only then it starts
# downloading preload Docker images, so an apt/tool failure fails fast.
touch {{BUILD_DIR}}/.setup-ok
waited=0
while [ ! -f {{BUILD_DIR}}/.preloads-ready ]; do
  sleep 1
  waited=$((waited + 1))
  if [ "$waited" -ge 3600 ]; then
    echo "[builder] timeout waiting for preload archives" >&2
    exit 1
  fi
done

mkdir -p /opt/ocjail/preloads
if [ -d /opt/ocjail-preloads-cache ]; then
  cp -a /opt/ocjail-preloads-cache/. /opt/ocjail/preloads/
fi

echo "[builder] exporting rootfs"
# microsandbox ingests at most 10 GiB of uncompressed tar data per image layer.
# Pack the rootfs into independent tar.gz layers (paths are disjoint) so each
# layer stays far below that limit; the host appends them in order.
python3 - <<'PY'
import os
import subprocess

BUILD_DIR = "{{BUILD_DIR}}"
TARGET = 6 * 1024 * 1024 * 1024
EXCLUDED = {
    "proc", "sys", "dev", "run", "tmp", "mnt", "media", "lost+found",
    "opt/ocjail-build", "opt/ocjail-cache", "opt/ocjail-preloads-cache",
    "etc/hosts", "etc/hostname", "etc/resolv.conf", "etc/mtab", "root/.cache",
}

sizes = {}

def walk(rel):
    total = 0
    full = "/" + rel
    try:
        entries = list(os.scandir(full))
    except OSError:
        return 0
    for entry in entries:
        child = rel + "/" + entry.name
        if child in EXCLUDED:
            continue
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if entry.is_dir(follow_symlinks=False):
            sub = walk(child)
            sizes[child] = sub
            total += sub
        elif entry.is_file(follow_symlinks=False):
            total += st.st_size
    return total

top = []
for entry in sorted(os.scandir("/"), key=lambda e: e.name):
    rel = entry.name
    if rel in EXCLUDED:
        continue
    try:
        st = entry.stat(follow_symlinks=False)
    except OSError:
        continue
    if entry.is_dir(follow_symlinks=False):
        size = walk(rel)
        sizes[rel] = size
        top.append((rel, size, True))
    elif entry.is_file(follow_symlinks=False):
        top.append((rel, st.st_size, False))
    else:
        top.append((rel, 0, False))

units = []

def expand(rel, size):
    if size <= TARGET:
        units.append((rel, size))
        return
    try:
        children = sorted(os.scandir("/" + rel), key=lambda e: e.name)
    except OSError:
        units.append((rel, size))
        return
    for entry in children:
        child = rel + "/" + entry.name
        if child in EXCLUDED:
            continue
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if entry.is_dir(follow_symlinks=False):
            expand(child, sizes.get(child, 0))
        elif entry.is_file(follow_symlinks=False):
            if st.st_size > TARGET:
                raise SystemExit("file too large for image layer: /" + child)
            units.append((child, st.st_size))
        else:
            units.append((child, 0))

for rel, size, is_dir in top:
    if is_dir:
        expand(rel, size)
    else:
        if size > TARGET:
            raise SystemExit("file too large for image layer: /" + rel)
        units.append((rel, size))

layers = []
paths = []
current = 0
for rel, size in units:
    if paths and current + size > TARGET:
        layers.append(paths)
        paths = []
        current = 0
    paths.append(rel)
    current += size
if paths:
    layers.append(paths)

excludes = ["--exclude=" + p for p in sorted(EXCLUDED) if "/" in p]
for index, layer_paths in enumerate(layers):
    out = os.path.join(BUILD_DIR, "rootfs-%03d.tar.gz" % index)
    cmd = [
        "tar", "--one-file-system", "--numeric-owner",
        "--xattrs", "--xattrs-include=*",
    ] + excludes + [
        "-czf", out, "-C", "/",
    ] + layer_paths
    subprocess.run(cmd, check=True)
    print("[builder] rootfs layer %d/%d: %s (%d paths)" % (
        index + 1, len(layers), os.path.basename(out), len(layer_paths)), flush=True)
PY
echo "[builder] rootfs export complete"

