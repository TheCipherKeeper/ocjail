# Architecture

The CLI reads `ocjail.toml` from the current directory. The host talks to microsandbox through cgo. Two static Linux guest helpers are built from `cmd/ocjail-guest` and embedded for amd64 and arm64.

## Project and image lifecycle

1. Configuration parsing resolves paths and validates the selected security profile. The canonical TOML and sessions directory paths identify the project.
2. `trust` records a digest of the TOML bytes, runtime fingerprint and CA in the user's cache. The fingerprint covers resolved paths and runtime settings.
3. `apply` checks trust, virtualization, host paths and proxy settings. It takes exclusive project and build-cache locks. Conflicting operations fail immediately.
4. The host checks the Linux OpenCode ELF and any configured digest before publishing a download to the cache. The key includes architecture, URL and expected digest. The image specification covers the builder format, base reference, rendered script, preload references and guest helper.
5. A disposable builder VM receives a working directory, package cache and a read-only view of the selected preloads. It installs packages with network access and exports rootfs layers. The host assembles an OCI image and imports it under a fresh project-specific tag.
6. After checking the imported tag, the host replaces the state file. It keeps a pointer to the previous generation and attempts to remove the older image. The SDK import, lock file and state updates are separate operations. A crash can leave an unregistered image.
7. `--locked` checks the guest architecture, specification, configured OpenCode pin and complete archive hash. It reuses a frozen build. Building from scratch can resolve different package versions.
8. Each runtime command holds a shared project lock, checks the applied state and helper specification, then creates an ephemeral VM with automatic pulls disabled. The guest prepares OpenCode and starts Docker when enabled.
9. Shutdown stops the VM, closes the proxy and records the result. The OS releases locks on process exit. An abrupt termination can leave resources behind.

## State layout

```text
sessions_dir/
  applied-<project>.json       active and previous images
  .project-<project>.lock      local process lock
  <session>/
    session.json               project, timing, status and exit code
    guest/                     read-only CA and Docker manifest
    proxy.jsonl                proxy audit log
    baseline.json              SHA-256 index for workspace copies
    stop                       cancellation request
cache/
  trust/                       local configuration approvals
  locked/                      complete image archives
  workspaces/<project>/        retained session copies
  images/ preloads/ builder/   shared caches
  opencode/<key>/              Linux ELF
  tmp/                         temporary build files
```

The locks assume a local filesystem and a single user. Multiple sessions can run together. Build-cache updates are serialized. Audit log rotation only considers completed sessions in the current project.

## Access control

The proxy maps a session token to a provider key on the host. It restricts paths, body size, concurrency and request counts. Direct mode passes the original OpenCode configuration to the guest. The output limit applies to streamed commands without a TTY. Network enforcement, mount quotas and VM termination depend on the SDK and hypervisor.

See [security boundaries](SECURITY.md) and [release checks](RELEASE.md).
