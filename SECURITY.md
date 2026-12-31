# Security boundaries

ocjail assumes one owner per host account. It trusts the host, local filesystem, cache, hypervisor, SDK, runtime, OpenCode configuration and build sources. Isolation between hostile users of one account has not been tested.

## Before running a project

- Review the TOML, endpoint, CA, provider configuration, mounts and build dependencies before running `ocjail trust`. Trust records your decision for the current configuration. It does not verify the provenance of downloaded components or plugins.
- Verify the origin of both the lock file and the archive before using `--locked`. SHA-256 checks the archive against the manifest. The manifest itself is unsigned and outside the TOML trust record.
- Use standard or strict with scoped provider keys and spending limits. The proxy protects credentials but the agent can still send accessible data to an allowed endpoint.
- Direct mode shares the OpenCode configuration directory with the guest. Writable mounts persist changes on the host after the VM exits.
- Workspace copies can include ignored files, secrets and private code. Choose a narrow source directory. Remove retained copies after reviewing them.
- Keep session data and caches on a local disk with permissions restricted to your account. Check the parent directory ACLs on Windows.
- Review logs and diagnostics before sharing them. URLs, filenames and upstream errors can reveal private information.
- A warning about an unconfirmed policy check is inconclusive. Test the network policy with controlled endpoints on the actual deployment hardware.

## Reporting

Contact the repository owner privately. Include the host OS, architecture, ocjail version and a sanitized description of the behavior. Do not send credentials, private keys or unredacted configurations.
