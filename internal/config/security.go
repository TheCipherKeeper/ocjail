package config

// SecurityConfig controls guest access to the host and model endpoint.
type SecurityConfig struct {
	Profile       string
	WorkspaceCopy bool
	MountQuotaMiB uint32
}

func parseSecurity(data map[string]any) (SecurityConfig, error) {
	raw, err := tableSection(data, "security", false)
	if err != nil {
		return SecurityConfig{}, err
	}
	if err := checkKeys(raw, []string{"profile", "mount_quota", "workspace_copy"}, "[security]"); err != nil {
		return SecurityConfig{}, err
	}
	profile, _ := defaultValue(raw, "profile", "standard").(string)
	switch profile {
	case "strict", "standard", "custom":
	default:
		return SecurityConfig{}, Errorf("[security].profile must be strict, standard or custom")
	}
	quota, err := ParseSizeMiB(defaultValue(raw, "mount_quota", "4G"), "[security].mount_quota")
	if err != nil {
		return SecurityConfig{}, err
	}
	copyWorkspace, ok := defaultValue(raw, "workspace_copy", false).(bool)
	if !ok {
		return SecurityConfig{}, Errorf("[security].workspace_copy must be true or false")
	}
	return SecurityConfig{Profile: profile, MountQuotaMiB: uint32(quota), WorkspaceCopy: copyWorkspace}, nil
}

func (c *Config) validateSecurity() error {
	if c.Security.WorkspaceCopy {
		found := false
		for _, m := range c.Mounts {
			if !m.Readonly {
				return Errorf("workspace_copy requires read-only source mounts")
			}
			if m.Target == GuestProjectDir {
				found = true
			}
			cache := resolveExistingPrefix(CacheDir())
			if within(m.Source, cache) || within(cache, m.Source) {
				return Errorf("workspace_copy requires a separate cache outside all mounts")
			}
		}
		if !found {
			return Errorf("workspace_copy requires a read-only /workspace mount")
		}
	}
	for _, m := range c.Mounts {
		cache := resolveExistingPrefix(CacheDir())
		if !m.Readonly && (within(m.Source, cache) || within(cache, m.Source)) {
			return Errorf("writable mount overlaps the ocjail cache")
		}
	}
	if c.Security.Profile == "custom" {
		return nil
	}
	if !c.Endpoint.NeedsCA() || !c.Network.Strict {
		return Errorf("[security] verified HTTPS and network.strict = true are required")
	}
	if c.OpenCode.BinarySHA256 == "" {
		return Errorf("[security] set [opencode].binary_sha256 to the guest ELF digest")
	}
	if c.Limits.MaxDurationSec == 0 || c.Limits.MaxTCPConnections == 0 ||
		c.Limits.MaxOutputBytes == 0 || c.Proxy.MaxRequestsTotal == 0 {
		return Errorf("[security] set nonzero duration, TCP connection, output and request limits")
	}
	for _, m := range c.Mounts {
		for _, private := range []string{c.OpenCode.ConfigDir, resolveExistingPrefix(CacheDir())} {
			if within(m.Source, private) || within(private, m.Source) {
				return Errorf("[security] mount overlaps the OpenCode configuration directory or cache")
			}
		}
		if c.Security.Profile == "strict" && !m.Readonly {
			return Errorf("[security] strict allows only read-only source mounts")
		}
	}
	if c.Security.Profile == "strict" && len(c.Network.ExtraAllow) != 0 {
		return Errorf("[security] strict does not allow network.extra_allow")
	}
	return nil
}
