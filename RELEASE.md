# Release process

[GitHub Actions](https://github.com/TheCipherKeeper/ocjail/actions/workflows/ci.yml) builds pull requests, pushes and manual runs. The matrix covers Windows x64, Linux x64 and ARM64, and macOS ARM64. Each job builds both guest helpers, compiles the host binary, runs vet and unit tests, and checks the CLI version. Linux x64 also runs the race detector with coverage.

## Publishing

1. Set `VERSION` and the default version in `cmd/ocjail/main.go` to the same value. Update `CHANGELOG.md` for the release.
2. For a prerelease, use a new version ending in `-alpha.N`, `-beta.N` or `-rc.N`. A successful push to `main` creates the tag and publishes the prerelease at the tested commit. An existing release is left untouched. Increment the version to publish new assets.
3. For a stable version, complete the acceptance checklist and push a matching tag such as `v1.0.0` on the approved commit. A branch push alone cannot publish a stable release.
4. Verify the [release](https://github.com/TheCipherKeeper/ocjail/releases) has four binaries, four module lists, four CycloneDX inventories and SHA256SUMS. The inventories cover host Go modules. The external runtime and guest packages require separate inventory. Public repositories also run GitHub build provenance attestation.

Pull requests and manual CI runs only produce temporary artifacts. If publication fails, check the release job and any draft created by the GitHub CLI. Resolve incomplete drafts before retrying. Never replace a published build with different bytes under the same version.

Protect main, restrict tag creation and require review of workflow changes. Configure the native-acceptance environment to require approval and permit only protected main.

## Native microVM tests

Use disposable self-hosted runners labeled `ocjail-test` and Windows, Linux or macOS. Do not expose these runners to untrusted pull requests. Install PowerShell 7, Git, Go, a C compiler and the host hypervisor.

Outside the checkout, create a dedicated project with a marker file named `.ocjail-test-project`, test provider credentials and isolated paths. Set `OCJAIL_TEST_PROJECT` and `OCJAIL_CACHE_DIR` for the runner service. Review the TOML and run `ocjail trust` as the runner account. The test rebuilds the project and replaces its test lock file.

Start Native microVM acceptance from main with one cycle, then repeat with 100. For local testing after building, run `./scripts/acceptance.ps1 -Project <path> -Cycles 100`. Inspect doctor warnings separately from exit codes.

## Stable release checklist

- [ ] Pass CI from a clean checkout, including both ARM64 targets.
- [ ] Complete 100 launches per supported platform, including TUI, Ctrl+C and clean shutdown.
- [ ] Run five projects together and confirm separate images, logs and working directories.
- [ ] Measure cold and warm starts and check memory, file handles and orphaned VMs over 24 hours.
- [ ] Exercise network loss, disk exhaustion, cache corruption, interrupted builds and rollback.
- [ ] Verify networking, write quotas, read-only mounts and credential handling on real hosts.
- [ ] Check Windows ACLs, junctions, locked files, spaces and Unicode paths. Check unprivileged KVM on Linux and signed binaries on macOS.
- [ ] Record tool versions, produce a complete SBOM and verify platform signatures and provenance.
- [ ] Complete independent security review and confirm licensing and support policy.
