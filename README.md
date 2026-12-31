# ocjail

Run OpenCode in a fresh Linux microVM with explicit host mounts and network rules. A separate builder VM installs packages and prepares the image. The host needs neither Docker nor Podman.

**Prerelease.** Download a [release](https://github.com/TheCipherKeeper/ocjail/releases) or check the [CI results](https://github.com/TheCipherKeeper/ocjail/actions/workflows/ci.yml). See [security](SECURITY.md), [architecture](ARCHITECTURE.md) and [release criteria](RELEASE.md) before deployment.

## Install

Choose the binary for your **host**. Verify its SHA-256 against the release's `SHA256SUMS`. Rename it to `ocjail` or `ocjail.exe` and place it on PATH. On Unix, run `chmod +x ocjail`.

| Host | Release asset | Requirements |
|---|---|---|
| Windows x64 | ocjail-windows-amd64.exe | Hardware virtualization and Windows Hypervisor Platform |
| Linux x64 | ocjail-linux-amd64 | glibc, KVM and access to /dev/kvm |
| Linux ARM64 | ocjail-linux-arm64 | glibc, KVM and access to /dev/kvm |
| macOS on Apple Silicon | ocjail-darwin-arm64 | macOS 14 or later and Hypervisor.framework |

The binaries are unsigned. macOS may require signing and virtualization entitlements. CI checks compilation and tests on each platform. Full VM operation requires separate [native acceptance tests](RELEASE.md).

## First run

Run these commands from the directory that will contain your project configuration.

```sh
ocjail doctor --host
ocjail init
```

Edit the generated `ocjail.toml`. The template contains placeholders.

1. Set `[endpoint].url` to the model API URL with an explicit port. Point `ca_cert` at a trusted PEM CA bundle.
2. Set `[opencode].config_dir` to the directory containing either `opencode.json` or `opencode.jsonc`. The provider's `baseURL` must match the endpoint. The proxy reads `providers.<id>.settings` and `provider.<id>.options`. A key can use `{env:NAME}` or `{file:secrets/key}`.
3. Choose a Linux OpenCode binary for the **guest**. Use an HTTPS URL for a specific version or a local path to a Linux ELF file. Set `binary_sha256` to the verified hash of the extracted ELF file, even when downloading a ZIP or tarball.
4. Review the endpoint, dependencies and mounts before granting trust.

```sh
ocjail validate
ocjail plan
ocjail trust
ocjail apply
ocjail doctor
ocjail run "Describe the available tools"
```

Run `ocjail` without arguments for the interactive terminal. Use `ocjail -- ARG...` to forward arguments that would otherwise match an ocjail command.

The first build downloads the microsandbox runtime, base image, packages and tools. The builder uses at least two CPUs, 2 GiB RAM and a 20 GiB virtual root disk. Large builds, retained images and workspace copies can consume tens of GiB of host storage.

## Profiles

| Profile | Behavior |
|---|---|
| `standard` (default) | Host auth proxy, verified HTTPS, strict networking, pinned OpenCode SHA-256 and nonzero duration, TCP connection, output and request limits |
| `strict` | All standard checks, no extra network destinations and no writable source mounts |
| `custom` | Direct access unless a proxy setting is present. Direct access exposes the OpenCode configuration and its keys to the guest |

The [full custom example](ocjail.example.toml) demonstrates package and preload options. Its endpoint and CA are examples. Start with `ocjail init` for the standard profile.

## Working with source files

The guest starts with an empty `/workspace`. Add the following settings to the corresponding sections in your TOML to give each OpenCode session a writable copy of a read-only source directory.

```toml
[security]
profile = "strict"
workspace_copy = true
mount_quota = "4G"

[[mounts]]
source = "./src"
target = "/workspace"
readonly = true
```

The copy includes hidden files and files ignored by Git. It skips entries named `.git` and rejects symlinks and special files. Keep secrets outside the source tree.

After a session ends, run `ocjail sessions` and then `ocjail diff ID`. The report lists added, modified and deleted files by content hash. It excludes permission changes and empty directories. Review the saved copy and transfer selected changes yourself. Copies stay in the cache until you remove them.

Without copy mode, setting `readonly = false` writes directly to the host. Each writable mount defaults to a 4 GiB write quota.

## Images and recovery

- `ocjail apply` builds or reuses an image. Use `--rebuild` to rebuild from cache or `--refresh-images` to download Docker preloads again.
- `ocjail update` refreshes the base image, Docker preloads and OpenCode URL. Select components with `--base`, `--images` and `--opencode`.
- `ocjail apply --write-lock` saves a complete image archive and an `ocjail.lock` file. To move the build, transfer the trusted lock file next to the target TOML and place the archive at `locked/<archive_sha256>.tar` in the target cache. Run `ocjail apply --locked`. The guest architecture and image specification, including the embedded helper, must match.
- `ocjail rollback` switches to the previous image. If the TOML changed, restore the previous configuration and review it before running `trust` again.
- `ocjail uninstall` removes the project's current and previous images and applied metadata. It preserves the TOML, history, workspace copies and cached archives.

Docker is off in the starter template. To use it, set `[docker].enabled = true`, include `docker.io` in `[image].apt_packages` and optionally set `[docker].preload`. Leave the list empty when Docker is disabled.

## Operations

| Command | Purpose |
|---|---|
| `doctor --host` | Check host virtualization without a config or a running guest |
| `validate`, `plan`, `apply --dry-run` | Inspect configuration and local dependencies without starting a VM |
| `status` | Read local applied state and trust status |
| `sessions`, `logs ID` | Show session metadata or the proxy audit log as JSON Lines |
| `stop ID` | Request cancellation. Confirm completion with `sessions` |
| `repair` | Mark interrupted records when no active command holds the project lock. This does not remove orphaned VMs |
| `cache list --json` | Report logical cache sizes |
| `cache prune --dry-run` | Preview abandoned build directories. Omit the flag to remove marked directories |

Use `--json` with `doctor --host`, `validate`, `plan`, `status` or cache commands. Local checks do not inspect the runtime image store. Set `OCJAIL_CACHE_DIR` to override the default user cache directory.

## Build from source

Install Go and a C compiler for cgo. Run the build script before standalone Go tests so that both guest helpers exist for embedding.

| Host | Build | Checks |
|---|---|---|
| Windows with PowerShell 7 and MinGW-w64 on PATH | `./scripts/build.ps1` | `./scripts/check.ps1 -Race` |
| Linux with GCC or Clang | `bash scripts/build.sh` | `OCJAIL_RACE=1 bash scripts/check.sh` |
| macOS with Command Line Tools | `bash scripts/build.sh` | `OCJAIL_RACE=1 bash scripts/check.sh` |

Build outputs go to `dist/`. The initial build needs access to Go modules.
