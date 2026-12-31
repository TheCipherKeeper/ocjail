## ocjail 1.0.0-alpha.2

This prerelease targets Windows x64, Linux x64 and ARM64, and Apple Silicon Macs. The native microVM acceptance suite still requires dedicated hardware.

- All CLI output, errors, guest diagnostics and documentation are now in English.
- New configurations default to the standard security profile. Direct model access requires an explicit custom profile.
- Project state, image generations, workspace copies and session controls are documented in the README.
- Passing CI builds publish new prerelease versions automatically. Stable versions require a matching Git tag.

Download the executable for your host, verify it against `SHA256SUMS`, then run `ocjail doctor --host`. On Linux and macOS, make the binary executable with `chmod +x` first. The accompanying `.cdx.json` and `.modules.txt` files describe the Go dependencies of each host executable.
