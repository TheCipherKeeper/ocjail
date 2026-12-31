package config

// Unversioned configurations retain their previous direct/proxy selection.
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
	fallback := "custom"
	if _, exists := data["security"]; exists {
		fallback = "standard"
	}
	profile, _ := defaultValue(raw, "profile", fallback).(string)
	switch profile {
	case "strict", "standard", "custom":
	default:
		return SecurityConfig{}, Errorf("[security].profile: strict, standard или custom")
	}
	quota, err := ParseSizeMiB(defaultValue(raw, "mount_quota", "4G"), "[security].mount_quota")
	if err != nil {
		return SecurityConfig{}, err
	}
	copyWorkspace, ok := defaultValue(raw, "workspace_copy", false).(bool)
	if !ok {
		return SecurityConfig{}, Errorf("[security].workspace_copy должен быть true или false")
	}
	return SecurityConfig{Profile: profile, MountQuotaMiB: uint32(quota), WorkspaceCopy: copyWorkspace}, nil
}

func (c *Config) validateSecurity() error {
	if c.Security.WorkspaceCopy {
		found := false
		for _, m := range c.Mounts {
			if !m.Readonly {
				return Errorf("workspace_copy несовместим с записью в исходные mounts")
			}
			if m.Target == GuestProjectDir {
				found = true
			}
			cache := resolveExistingPrefix(CacheDir())
			if within(m.Source, cache) || within(cache, m.Source) {
				return Errorf("workspace_copy требует отдельного кэша вне mounts")
			}
		}
		if !found {
			return Errorf("workspace_copy требует readonly mount /workspace")
		}
	}
	for _, m := range c.Mounts {
		cache := resolveExistingPrefix(CacheDir())
		if !m.Readonly && (within(m.Source, cache) || within(cache, m.Source)) {
			return Errorf("записываемый mount пересекается с кэшем ocjail")
		}
	}
	if c.Security.Profile == "custom" {
		return nil
	}
	if !c.Endpoint.NeedsCA() || !c.Network.Strict {
		return Errorf("[security] требуется HTTPS с проверкой сертификата и network.strict = true")
	}
	if c.OpenCode.BinarySHA256 == "" {
		return Errorf("[security] укажите [opencode].binary_sha256 для гостевого ELF")
	}
	if c.Limits.MaxDurationSec == 0 || c.Limits.MaxTCPConnections == 0 ||
		c.Limits.MaxOutputBytes == 0 || c.Proxy.MaxRequestsTotal == 0 {
		return Errorf("[security] задайте ненулевые лимиты времени, TCP, вывода и числа запросов")
	}
	for _, m := range c.Mounts {
		for _, private := range []string{c.OpenCode.ConfigDir, resolveExistingPrefix(CacheDir())} {
			if within(m.Source, private) || within(private, m.Source) {
				return Errorf("[security] mount пересекается с каталогом OpenCode или кэшем")
			}
		}
		if c.Security.Profile == "strict" && !m.Readonly {
			return Errorf("[security] strict разрешает только readonly mounts")
		}
	}
	if c.Security.Profile == "strict" && len(c.Network.ExtraAllow) != 0 {
		return Errorf("[security] strict запрещает network.extra_allow")
	}
	return nil
}
