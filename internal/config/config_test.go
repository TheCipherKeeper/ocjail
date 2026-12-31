package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// tomlStr quotes a filesystem path as a TOML basic string (backslashes escaped).
func tomlStr(value string) string { return strconv.Quote(value) }

func repoExampleCA(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "example-ca.pem"))
	if err != nil {
		t.Fatalf("read example CA: %v", err)
	}
	return raw
}

func exampleText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "ocjail.example.toml"))
	if err != nil {
		t.Fatalf("read example config: %v", err)
	}
	caPath, err := filepath.Abs(filepath.Join("..", "..", "example-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(raw), `ca_cert = "example-ca.pem"`,
		`ca_cert = `+tomlStr(filepath.ToSlash(caPath)), 1)
	if text == string(raw) {
		t.Fatal("example config has no ca_cert = \"example-ca.pem\" line")
	}
	return text
}

// exampleWithoutSection returns the example config with one TOML table section
// removed, so tests can append their own block without a duplicate-key error.
func exampleWithoutSection(t *testing.T, section string) string {
	t.Helper()
	text := exampleText(t)
	marker := "\n[" + section + "]\n"
	start := strings.Index(text, marker)
	if start < 0 {
		return text
	}
	rest := text[start+len(marker):]
	next := strings.Index(rest, "\n[")
	if next < 0 {
		return text[:start]
	}
	return text[:start] + rest[next:]
}

func exampleWithoutProxy(t *testing.T) string {
	t.Helper()
	return exampleWithoutSection(t, "proxy")
}

func replaceCACert(t *testing.T, text, line string) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	for i, lineText := range lines {
		if strings.HasPrefix(strings.TrimSpace(lineText), "ca_cert =") {
			lines[i] = line
			return strings.Join(lines, "\n")
		}
	}
	t.Fatal("example config has no ca_cert line")
	return ""
}

func writeTempConfig(t *testing.T, dir, text string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ConfigFilename)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func loadExample(t *testing.T, mutate func(string) string) (*Config, string) {
	t.Helper()
	dir := t.TempDir()
	text := exampleText(t)
	if mutate != nil {
		text = mutate(text)
	}
	path := writeTempConfig(t, dir, text)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return cfg, dir
}

func TestNormalizeModelURL(t *testing.T) {
	cases := []struct {
		in       string
		wantURL  string
		wantHost string
		wantPort int
	}{
		{"https://192.168.77.2:8443/v1", "https://192.168.77.2:8443/v1", "192.168.77.2", 8443},
		{"  https://192.168.77.2:8443/v1/  ", "https://192.168.77.2:8443/v1", "192.168.77.2", 8443},
		{"HTTPS://192.168.77.2:8443/", "https://192.168.77.2:8443", "192.168.77.2", 8443},
		{"https://192.168.77.2:8443/v1.0/models", "https://192.168.77.2:8443/v1.0/models", "192.168.77.2", 8443},
		{"https://192.168.77.2:8443/v1///", "https://192.168.77.2:8443/v1", "192.168.77.2", 8443},
		{"HTTPS://Example.COM:8443/v1/", "https://example.com:8443/v1", "example.com", 8443},
		{"HTTP://192.168.77.2:8080/v1/", "http://192.168.77.2:8080/v1", "192.168.77.2", 8080},
	}
	for _, tc := range cases {
		gotURL, gotHost, gotPort, err := NormalizeModelURL(tc.in)
		if err != nil {
			t.Fatalf("NormalizeModelURL(%q): %v", tc.in, err)
		}
		if gotURL != tc.wantURL || gotHost != tc.wantHost || gotPort != tc.wantPort {
			t.Errorf("NormalizeModelURL(%q) = (%q,%q,%d), want (%q,%q,%d)",
				tc.in, gotURL, gotHost, gotPort, tc.wantURL, tc.wantHost, tc.wantPort)
		}
	}
}

func TestNormalizeModelURLRejectsInvalid(t *testing.T) {
	for _, in := range []string{
		"",
		"ftp://192.168.77.2:8443/v1",
		"https://192.168.77.2/v1",
		"https://user:pass@192.168.77.2:8443/v1",
		"https://192.168.77.2:8443/v1?x=1",
		"https://192.168.77.2:8443/v1#frag",
		"https://bad host:8443/v1",
		"https://192.168.77.2:99999/v1",
		"https://192.168.77.2:8443/v1//models",
		"https://192.168.77.2:8443/v1/../admin",
		"https://192.168.77.2:8443/v1/./models",
		"https://192.168.77.2:8443/v1/..hidden",
		"https://192.168.77.2:8443/v1%2Fmodels",
	} {
		if _, _, _, err := NormalizeModelURL(in); err == nil {
			t.Errorf("NormalizeModelURL(%q): expected error", in)
		}
	}
}

func TestParseSizeMiB(t *testing.T) {
	ok := []struct {
		value any
		want  int
	}{
		{"4G", 4096},
		{"512M", 512},
		{" 2g ", 2048},
		{"4096", 4096},
		{int64(4096), 4096},
		{int(256), 256},
	}
	for _, tc := range ok {
		got, err := ParseSizeMiB(tc.value, "test")
		if err != nil || got != tc.want {
			t.Errorf("ParseSizeMiB(%#v) = %d, %v; want %d", tc.value, got, err, tc.want)
		}
	}
	for _, value := range []any{"", "0", "0G", "-1", "abc", int64(0), int64(-5), true, 1.5} {
		if _, err := ParseSizeMiB(value, "test"); err == nil {
			t.Errorf("ParseSizeMiB(%#v): expected error", value)
		}
	}
}

func TestExampleLoads(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", "")
	cfg, dir := loadExample(t, nil)
	if cfg.Source != resolvePath(filepath.Join(dir, ConfigFilename), dir) {
		t.Errorf("source = %q", cfg.Source)
	}
	if cfg.Endpoint.URL != "https://192.168.77.2:8443/v1" || cfg.Endpoint.Host != "192.168.77.2" || cfg.Endpoint.Port != 8443 {
		t.Errorf("endpoint = %+v", cfg.Endpoint)
	}
	if cfg.Endpoint.CACert != resolvePath(filepath.Join("..", "..", "example-ca.pem"), "") && !strings.HasSuffix(cfg.Endpoint.CACert, "example-ca.pem") {
		t.Errorf("explicit CA path expected, got %q", cfg.Endpoint.CACert)
	}
	if len(cfg.Image.AptPackages) == 0 || len(cfg.Image.UVPackages) != 1 || len(cfg.Image.PNPMPackages) != 0 {
		t.Errorf("packages counts apt=%d uv=%d pnpm=%d", len(cfg.Image.AptPackages), len(cfg.Image.UVPackages), len(cfg.Image.PNPMPackages))
	}
	if cfg.Sandbox.CPUs != 4 || cfg.Sandbox.MemoryMiB != 4096 || cfg.Sandbox.RootDiskMiB != 20480 || !cfg.OwnsImage(cfg.Sandbox.Image) {
		t.Errorf("sandbox = %+v", cfg.Sandbox)
	}
	if len(cfg.Mounts) != 0 {
		t.Errorf("mounts = %+v", cfg.Mounts)
	}
	if cfg.Network.AllowDNS() {
		t.Errorf("DNS must be disabled without domain rules")
	}
	if !cfg.Network.Strict {
		t.Errorf("strict must default to true")
	}
	if len(cfg.Docker.Preload) != 10 {
		t.Errorf("preload count = %d, want 10", len(cfg.Docker.Preload))
	}
	if cfg.OpenCode.ConfigDir != resolvePath("~/.config/opencode", dir) {
		t.Errorf("config_dir = %q", cfg.OpenCode.ConfigDir)
	}
	if cfg.OpenCode.Binary != resolvePath("~/.opencode/bin/opencode", dir) {
		t.Errorf("binary = %q", cfg.OpenCode.Binary)
	}
	if cfg.Sandbox.SessionsDir != resolvePath("~/ocjail-sessions", dir) {
		t.Errorf("sessions_dir = %q, want %q", cfg.Sandbox.SessionsDir, resolvePath("~/ocjail-sessions", dir))
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	for name, mutate := range map[string]func(string) string{
		"top-level": func(s string) string { return s + "\nwat = 1\n" },
		"sandbox": func(s string) string {
			return strings.Replace(s, "[sandbox]\n", "[sandbox]\nwat = 1\n", 1)
		},
		"network": func(s string) string {
			return strings.Replace(s, "[network]\n", "[network]\nwat = 1\n", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeTempConfig(t, dir, mutate(exampleText(t)))
			if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "unknown keys") {
				t.Fatalf("expected unknown key error, got %v", err)
			}
		})
	}
}

func TestUnknownKeysRejected(t *testing.T) {
	cases := map[string]string{
		"top-version":   "version = 1\n" + exampleText(t),
		"top-sessions":  "sessions_dir = \"~/sessions\"\n" + exampleText(t),
		"image-base":    strings.Replace(exampleText(t), "[image]\n", "[image]\nbase = \"ubuntu:24.04\"\n", 1),
		"sandbox-image": strings.Replace(exampleText(t), "[sandbox]\n", "[sandbox]\nimage = \"ocjail:local\"\n", 1),
		"sandbox-state": strings.Replace(exampleText(t), "[sandbox]\n", "[sandbox]\nstate_dir = \"~/.local/share/ocjail\"\n", 1),
		"pip-packages":  strings.Replace(exampleText(t), "[image]\n", "[image]\npip_packages = [\"requests\"]\n", 1),
		"proxy-enabled": strings.Replace(exampleText(t), "[proxy]\n", "[proxy]\nenabled = true\n", 1),
		"mount-quota":   exampleText(t) + "\n[[mounts]]\nsource = \".\"\ntarget = \"/mnt/q\"\nquota = \"1G\"\n",
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil || !strings.Contains(err.Error(), "unknown keys") {
				t.Fatalf("unsupported key %s must be rejected as unknown, got %v", name, err)
			}
		})
	}
}

func TestSandboxResourceValidation(t *testing.T) {
	for name, replacement := range map[string]string{
		"cpus-zero":    `cpus = 0`,
		"cpus-too-big": `cpus = 256`,
		"memory-zero":  `memory = "0G"`,
		"disk-bad":     `root_disk = "nope"`,
	} {
		t.Run(name, func(t *testing.T) {
			text := exampleText(t)
			switch name {
			case "cpus-zero", "cpus-too-big":
				text = strings.Replace(text, "cpus = 4", replacement, 1)
			case "memory-zero":
				text = strings.Replace(text, `memory = "4G"`, replacement, 1)
			case "disk-bad":
				text = strings.Replace(text, `root_disk = "20G"`, replacement, 1)
			}
			dir := t.TempDir()
			if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestSessionsDirRequiredAndResolved(t *testing.T) {
	t.Run("required", func(t *testing.T) {
		dir := t.TempDir()
		text := exampleText(t)
		lines := strings.Split(text, "\n")
		var filtered []string
		for _, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "sessions_dir =") {
				continue
			}
			filtered = append(filtered, line)
		}
		if _, err := LoadConfig(writeTempConfig(t, dir, strings.Join(filtered, "\n"))); err == nil || !strings.Contains(err.Error(), "sessions_dir") {
			t.Fatalf("missing sessions_dir must fail, got %v", err)
		}
	})
	t.Run("section-required", func(t *testing.T) {
		dir := t.TempDir()
		text := exampleText(t)
		start := strings.Index(text, "[sessions]\n")
		end := strings.Index(text, "[opencode]\n")
		if start < 0 || end < start {
			t.Fatal("example config layout changed")
		}
		text = text[:start] + text[end:]
		if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil || !strings.Contains(err.Error(), "sessions") {
			t.Fatalf("missing [sessions] section must fail, got %v", err)
		}
	})
	t.Run("resolved", func(t *testing.T) {
		cfg, dir := loadExample(t, nil)
		want := resolvePath("~/ocjail-sessions", dir)
		if cfg.Sandbox.SessionsDir != want {
			t.Errorf("sessions_dir = %q, want %q", cfg.Sandbox.SessionsDir, want)
		}
	})
	t.Run("inside-project-rejected", func(t *testing.T) {
		root := t.TempDir()
		cfgDir := filepath.Join(root, "project")
		text := strings.Replace(exampleText(t), `sessions_dir = "~/ocjail-sessions"`, `sessions_dir = "./sessions"`, 1)
		if _, err := LoadConfig(writeTempConfig(t, cfgDir, text)); err == nil || !strings.Contains(err.Error(), "inside the configuration directory") {
			t.Fatalf("expected inside-project rejection, got %v", err)
		}
	})
}

func TestSessionsDirComesFromConfigNotXDG(t *testing.T) {
	xdg := filepath.Join(t.TempDir(), "xdg")
	t.Setenv("XDG_DATA_HOME", xdg)
	sessions := filepath.Join(t.TempDir(), "sessions")
	text := strings.Replace(exampleText(t), `sessions_dir = "~/ocjail-sessions"`, `sessions_dir = `+tomlStr(sessions), 1)
	cfg, _ := loadExample(t, func(string) string { return text })
	if cfg.Sandbox.SessionsDir != resolvePath(sessions, "") {
		t.Errorf("sessions_dir = %q, want explicit %q", cfg.Sandbox.SessionsDir, resolvePath(sessions, ""))
	}
}

func TestEndpointDomainRequiresProxyOrNonStrictDirect(t *testing.T) {
	domainURL := "https://Model.Example.COM:8443/v1"
	replaceURL := func(s string) string {
		return strings.Replace(s, `url = "https://192.168.77.2:8443/v1"`, `url = `+tomlStr(domainURL), 1)
	}
	t.Run("direct-strict-rejected", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := LoadConfig(writeTempConfig(t, dir, replaceURL(exampleText(t)))); err == nil ||
			!strings.Contains(err.Error(), "strict") {
			t.Fatalf("domain endpoint in strict direct mode must be rejected, got %v", err)
		}
	})
	t.Run("direct-nonstrict-accepted", func(t *testing.T) {
		cfg, _ := loadExample(t, func(s string) string {
			text := replaceURL(s)
			return strings.Replace(text, "\nstrict = true\n", "\nstrict = false\n", 1)
		})
		if cfg.Endpoint.Host != "model.example.com" || cfg.Endpoint.URL != "https://model.example.com:8443/v1" {
			t.Errorf("domain endpoint = %+v", cfg.Endpoint)
		}
	})
	t.Run("proxy-strict-accepted", func(t *testing.T) {
		cfg, _ := loadExample(t, func(s string) string {
			text := replaceURL(exampleWithoutProxy(t))
			return text + "\n[proxy]\nmax_requests_per_minute = 120\n"
		})
		if cfg.Endpoint.Host != "model.example.com" || !cfg.Proxy.Enabled {
			t.Errorf("proxy domain endpoint = %+v proxy=%+v", cfg.Endpoint, cfg.Proxy)
		}
	})
	t.Run("bad-domain-rejected", func(t *testing.T) {
		dir := t.TempDir()
		text := strings.Replace(exampleText(t), `url = "https://192.168.77.2:8443/v1"`, `url = "https://bad_domain.example:8443/v1"`, 1)
		if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil {
			t.Fatal("invalid domain endpoint must be rejected")
		}
	})
}

func TestExtraAllowIPOnlyKeepsDNSDisabled(t *testing.T) {
	cfg, _ := loadExample(t, func(s string) string {
		return strings.Replace(s, "extra_allow = []", `extra_allow = ["192.168.77.10:5000"]`, 1)
	})
	if cfg.Network.AllowDNS() {
		t.Error("IP-only extra_allow must keep DNS disabled")
	}
	if len(cfg.Network.ExtraAllow) != 1 || cfg.Network.ExtraAllow[0] != (HostPort{"192.168.77.10", 5000}) {
		t.Errorf("extra_allow = %+v", cfg.Network.ExtraAllow)
	}
}

func TestExtraAllowDomainsAutoEnableDNS(t *testing.T) {
	cfg, _ := loadExample(t, func(s string) string {
		return strings.Replace(s, "extra_allow = []",
			`extra_allow = ["192.168.77.10:5000", "Example.COM:443", "*.Example.ORG:80"]`, 1)
	})
	if !cfg.Network.AllowDNS() {
		t.Error("domain extra_allow must auto-enable DNS")
	}
	want := []HostPort{{"192.168.77.10", 5000}, {"example.com", 443}, {"*.example.org", 80}}
	if len(cfg.Network.ExtraAllow) != len(want) {
		t.Fatalf("extra_allow = %+v", cfg.Network.ExtraAllow)
	}
	for i := range want {
		if cfg.Network.ExtraAllow[i] != want[i] {
			t.Errorf("extra_allow[%d] = %+v, want %+v", i, cfg.Network.ExtraAllow[i], want[i])
		}
	}
}

func TestExtraAllowDedupe(t *testing.T) {
	cfg, _ := loadExample(t, func(s string) string {
		return strings.Replace(s, "extra_allow = []",
			`extra_allow = ["Example.COM:443", "example.com:443", "example.com:443", "192.168.77.10:5000", "192.168.77.10:5000"]`, 1)
	})
	if len(cfg.Network.ExtraAllow) != 2 {
		t.Fatalf("extra_allow = %+v, want deduplicated 2 entries", cfg.Network.ExtraAllow)
	}
	if cfg.Network.ExtraAllow[0] != (HostPort{"example.com", 443}) || cfg.Network.ExtraAllow[1] != (HostPort{"192.168.77.10", 5000}) {
		t.Errorf("extra_allow = %+v", cfg.Network.ExtraAllow)
	}
}

func TestSessionsDirCannotContainConfigDirOrMounts(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	withSessions := func(text, sessions string) string {
		return strings.Replace(text, `sessions_dir = "~/ocjail-sessions"`, `sessions_dir = `+tomlStr(sessions), 1)
	}
	sessionsDir := filepath.Join(root, "sessions")
	opencodeInsideSessions := filepath.Join(sessionsDir, "opencode-config")
	text := withSessions(exampleText(t), sessionsDir)
	text = strings.Replace(text, `config_dir = "~/.config/opencode"`, `config_dir = `+tomlStr(opencodeInsideSessions), 1)
	if _, err := LoadConfig(writeTempConfig(t, cfgDir, text)); err == nil || !strings.Contains(err.Error(), "config_dir") {
		t.Fatalf("sessions_dir containing config_dir must be rejected, got %v", err)
	}

	opencodeOutside := filepath.Join(root, "opencode")
	mountInsideSessions := filepath.Join(sessionsDir, "data")
	mountText := withSessions(exampleText(t), sessionsDir)
	mountText = strings.Replace(mountText, `config_dir = "~/.config/opencode"`, `config_dir = `+tomlStr(opencodeOutside), 1)
	mountText += "\n[[mounts]]\nsource = " + tomlStr(mountInsideSessions) + "\ntarget = \"/mnt/data\"\n"
	if _, err := LoadConfig(writeTempConfig(t, cfgDir, mountText)); err == nil || !strings.Contains(err.Error(), "mounts[0].source") {
		t.Fatalf("sessions_dir containing mount source must be rejected, got %v", err)
	}

	// sessions_dir inside config_dir would be copied into the guest with config_dir.
	configRoot := filepath.Join(root, "config-root")
	text = withSessions(exampleText(t), filepath.Join(configRoot, "sessions"))
	text = strings.Replace(text, `config_dir = "~/.config/opencode"`, `config_dir = `+tomlStr(configRoot), 1)
	if _, err := LoadConfig(writeTempConfig(t, cfgDir, text)); err == nil || !strings.Contains(err.Error(), "inside [opencode].config_dir") {
		t.Fatalf("sessions_dir inside config_dir must be rejected, got %v", err)
	}

	// sessions_dir inside a mounted source could be modified from the microVM.
	mountRoot := filepath.Join(root, "mounted")
	insideMountText := withSessions(exampleText(t), filepath.Join(mountRoot, "sessions"))
	insideMountText = strings.Replace(insideMountText, `config_dir = "~/.config/opencode"`, `config_dir = `+tomlStr(opencodeOutside), 1)
	insideMountText += "\n[[mounts]]\nsource = " + tomlStr(mountRoot) + "\ntarget = \"/mnt/data\"\nreadonly = false\n"
	if _, err := LoadConfig(writeTempConfig(t, cfgDir, insideMountText)); err == nil || !strings.Contains(err.Error(), "inside mounts[0].source") {
		t.Fatalf("sessions_dir inside mount source must be rejected, got %v", err)
	}
}

func TestDomainExtraAllowAloneEnablesDNS(t *testing.T) {
	cfg, _ := loadExample(t, func(s string) string {
		return strings.Replace(s, "extra_allow = []", `extra_allow = ["example.com:443"]`, 1)
	})
	if !cfg.Network.AllowDNS() {
		t.Error("domain rule alone must enable DNS")
	}
}

func TestBadExtraAllowHostsRejected(t *testing.T) {
	for _, value := range []string{
		"1.1.1.1", ":443", "1.1.1.1:0", "1.1.1.1:70000", "1.1.1.1:abc",
		"*.com:443", "*.bad_domain.com:443", "http://x:443", "host name:443", "example.com:",
	} {
		t.Run(value, func(t *testing.T) {
			dir := t.TempDir()
			text := strings.Replace(exampleText(t), "extra_allow = []", `extra_allow = ["`+value+`"]`, 1)
			if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil {
				t.Errorf("extra_allow %q: expected error", value)
			}
		})
	}
}

func TestRejectExplicitDNSKey(t *testing.T) {
	dir := t.TempDir()
	text := strings.Replace(exampleText(t), "\nstrict = true\n", "\nstrict = true\ndns = true\n", 1)
	_, err := LoadConfig(writeTempConfig(t, dir, text))
	if err == nil || !strings.Contains(err.Error(), "dns") {
		t.Fatalf("expected unknown key 'dns', got %v", err)
	}
}

func TestPreloadImageValidationAndDedupe(t *testing.T) {
	dir := t.TempDir()
	bad := strings.Replace(exampleText(t), `"postgres:17-alpine",`, `"bad image!",`, 1)
	if _, err := LoadConfig(writeTempConfig(t, dir, bad)); err == nil {
		t.Error("expected bad preload image error")
	}

	dir2 := t.TempDir()
	dup := strings.Replace(exampleText(t), `"postgres:17-alpine",`, "\"postgres:17-alpine\",\n  \"postgres:17-alpine\",", 1)
	cfg, err := LoadConfig(writeTempConfig(t, dir2, dup))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, ref := range cfg.Docker.Preload {
		if ref == "postgres:17-alpine" {
			count++
		}
	}
	if count != 1 || len(cfg.Docker.Preload) != 10 {
		t.Errorf("preload dedupe failed: count=%d total=%d", count, len(cfg.Docker.Preload))
	}
}

func TestCACertRequired(t *testing.T) {
	t.Run("missing-key", func(t *testing.T) {
		dir := t.TempDir()
		text := exampleText(t)
		lines := strings.Split(text, "\n")
		var filtered []string
		for _, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "ca_cert =") {
				continue
			}
			filtered = append(filtered, line)
		}
		if _, err := LoadConfig(writeTempConfig(t, dir, strings.Join(filtered, "\n"))); err == nil || !strings.Contains(err.Error(), "ca_cert") {
			t.Fatalf("missing ca_cert must fail, got %v", err)
		}
	})
	for name, line := range map[string]string{
		"empty":      `ca_cert = ""`,
		"whitespace": `ca_cert = "   "`,
		"non-string": `ca_cert = 123`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			text := replaceCACert(t, exampleText(t), line)
			if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil {
				t.Errorf("%s ca_cert must be rejected", name)
			}
		})
	}
}

func TestEndpointHTTPAndInsecureTLS(t *testing.T) {
	t.Run("http-without-ca", func(t *testing.T) {
		dir := t.TempDir()
		text := exampleText(t)
		text = strings.Replace(text, `url = "https://192.168.77.2:8443/v1"`, `url = "http://192.168.77.2:8080/v1"`, 1)
		lines := strings.Split(text, "\n")
		var filtered []string
		for _, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "ca_cert =") {
				continue
			}
			filtered = append(filtered, line)
		}
		cfg, err := LoadConfig(writeTempConfig(t, dir, strings.Join(filtered, "\n")))
		if err != nil {
			t.Fatalf("http endpoint without CA must load: %v", err)
		}
		if cfg.Endpoint.Scheme != "http" || cfg.Endpoint.NeedsCA() {
			t.Errorf("endpoint = %+v", cfg.Endpoint)
		}
		if pem, err := cfg.CACertPEM(); err != nil || pem != nil {
			t.Errorf("CACertPEM for http = %v, %v", pem, err)
		}
	})
	t.Run("http-domain-strict-allowed", func(t *testing.T) {
		text := strings.Replace(exampleText(t), `url = "https://192.168.77.2:8443/v1"`, `url = "http://model.example.com:8080/v1"`, 1)
		lines := strings.Split(text, "\n")
		var filtered []string
		for _, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "ca_cert =") {
				continue
			}
			filtered = append(filtered, line)
		}
		cfg, _ := loadExample(t, func(string) string { return strings.Join(filtered, "\n") })
		if cfg.Endpoint.Host != "model.example.com" || cfg.Endpoint.Scheme != "http" {
			t.Errorf("endpoint = %+v", cfg.Endpoint)
		}
	})
	t.Run("https-insecure-without-ca", func(t *testing.T) {
		dir := t.TempDir()
		text := exampleText(t)
		lines := strings.Split(text, "\n")
		var filtered []string
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "ca_cert =") {
				continue
			}
			if strings.HasPrefix(trimmed, "url =") {
				filtered = append(filtered, line, "insecure_skip_verify = true")
				continue
			}
			filtered = append(filtered, line)
		}
		cfg, err := LoadConfig(writeTempConfig(t, dir, strings.Join(filtered, "\n")))
		if err != nil {
			t.Fatalf("https insecure endpoint must load: %v", err)
		}
		if cfg.Endpoint.Scheme != "https" || !cfg.Endpoint.InsecureSkipVerify || cfg.Endpoint.NeedsCA() {
			t.Errorf("endpoint = %+v", cfg.Endpoint)
		}
		if pem, err := cfg.CACertPEM(); err != nil || pem != nil {
			t.Errorf("CACertPEM for insecure = %v, %v", pem, err)
		}
	})
	t.Run("https-no-ca-still-rejected", func(t *testing.T) {
		dir := t.TempDir()
		text := exampleText(t)
		lines := strings.Split(text, "\n")
		var filtered []string
		for _, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "ca_cert =") {
				continue
			}
			filtered = append(filtered, line)
		}
		if _, err := LoadConfig(writeTempConfig(t, dir, strings.Join(filtered, "\n"))); err == nil ||
			!strings.Contains(err.Error(), "ca_cert") {
			t.Fatalf("https without CA must be rejected, got %v", err)
		}
	})
	t.Run("bad-insecure-type-rejected", func(t *testing.T) {
		dir := t.TempDir()
		text := strings.Replace(exampleText(t), `ca_cert = `, `insecure_skip_verify = "yes"`+"\n"+`ca_cert = `, 1)
		if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil {
			t.Fatal("non-bool insecure_skip_verify must be rejected")
		}
	})
}

func TestInvalidCACertRejected(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.crt")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	text := replaceCACert(t, exampleText(t), `ca_cert = "empty.crt"`)
	if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil {
		t.Error("empty CA must be rejected")
	}

	dir2 := t.TempDir()
	missing := replaceCACert(t, exampleText(t), `ca_cert = "missing.crt"`)
	if _, err := LoadConfig(writeTempConfig(t, dir2, missing)); err == nil {
		t.Error("missing CA must be rejected")
	}
}

func TestExplicitCACertAccepted(t *testing.T) {
	dir := t.TempDir()
	caPath := filepath.Join(dir, "custom-ca.pem")
	if err := os.WriteFile(caPath, repoExampleCA(t), 0o644); err != nil {
		t.Fatal(err)
	}
	text := replaceCACert(t, exampleText(t), `ca_cert = "custom-ca.pem"`)
	cfg, err := LoadConfig(writeTempConfig(t, dir, text))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Endpoint.CACert != resolvePath(caPath, dir) {
		t.Errorf("explicit CA not resolved: %+v", cfg.Endpoint)
	}
}

func TestBadAptPackageAndUVPNPMPackages(t *testing.T) {
	dir := t.TempDir()
	bad := strings.Replace(exampleText(t), `"docker-compose-v2",`, `"Bad_Pkg",`, 1)
	if _, err := LoadConfig(writeTempConfig(t, dir, bad)); err == nil {
		t.Error("bad apt package must be rejected")
	}

	for name, block := range map[string]string{
		"bad-uv":        "[image]\nuv_packages = [\"bad pkg\"]\n",
		"bad-pnpm":      "[image]\npnpm_packages = [\"bad pkg!\"]\n",
		"uv-not-list":   "[image]\nuv_packages = \"requests\"\n",
		"pnpm-not-list": "[image]\npnpm_packages = \"typescript\"\n",
		"uv-empty-ok":   "",
	} {
		t.Run(name, func(t *testing.T) {
			if block == "" {
				return
			}
			dir := t.TempDir()
			if _, err := LoadConfig(writeTempConfig(t, dir, exampleText(t)+"\n"+block)); err == nil {
				t.Errorf("%s must be rejected", name)
			}
		})
	}

}

func TestUVPnpmPackageDedupe(t *testing.T) {
	text := exampleText(t)
	text = strings.Replace(text, `uv_packages = [
  "poetry",
]`, "uv_packages = [\"poetry\", \"poetry\", \"requests==2.32.3\"]", 1)
	text = strings.Replace(text, `pnpm_packages = [
  # "typescript",
]`, "pnpm_packages = [\"typescript\", \"typescript\", \"@scope/tool@1.2.3\"]", 1)
	cfg, _ := loadExample(t, func(string) string { return text })
	if len(cfg.Image.UVPackages) != 2 || cfg.Image.UVPackages[0] != "poetry" || cfg.Image.UVPackages[1] != "requests==2.32.3" {
		t.Errorf("uv_packages = %v", cfg.Image.UVPackages)
	}
	if len(cfg.Image.PNPMPackages) != 2 || cfg.Image.PNPMPackages[0] != "typescript" || cfg.Image.PNPMPackages[1] != "@scope/tool@1.2.3" {
		t.Errorf("pnpm_packages = %v", cfg.Image.PNPMPackages)
	}
}

func TestRequiredAptPackagesEnforced(t *testing.T) {
	for _, pkg := range RequiredAptPackages {
		t.Run(pkg, func(t *testing.T) {
			dir := t.TempDir()
			text := strings.Replace(exampleText(t), `"`+pkg+`",`, "", 1)
			if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil || !strings.Contains(err.Error(), pkg) {
				t.Fatalf("removing %s: expected missing-package error, got %v", pkg, err)
			}
		})
	}
}

func TestBaseImageIsFixed(t *testing.T) {
	if BaseImage != "ubuntu:24.04" {
		t.Errorf("BaseImage = %q, want fixed ubuntu:24.04", BaseImage)
	}
}

func TestOpenCodeBinaryConfig(t *testing.T) {
	cfg, dir := loadExample(t, func(s string) string {
		text := strings.Replace(s, `binary = "~/.opencode/bin/opencode"`, `binary = "https://example.com/opencode-linux-x64.tar.gz"`, 1)
		return strings.Replace(text, `# binary_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`,
			`binary_sha256 = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"`, 1)
	})
	if cfg.OpenCode.Binary != "" || cfg.OpenCode.BinaryURL != "https://example.com/opencode-linux-x64.tar.gz" {
		t.Errorf("opencode binary = %+v", cfg.OpenCode)
	}
	if cfg.OpenCode.BinarySHA256 != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Errorf("sha = %q", cfg.OpenCode.BinarySHA256)
	}

	dir2 := t.TempDir()
	httpURL := strings.Replace(exampleText(t), `binary = "~/.opencode/bin/opencode"`, `binary = "http://example.com/opencode"`, 1)
	if _, err := LoadConfig(writeTempConfig(t, dir2, httpURL)); err == nil {
		t.Error("http:// binary URL must be rejected")
	}
	dir3 := t.TempDir()
	badSHA := strings.Replace(exampleText(t), `# binary_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`, `binary_sha256 = "xyz"`, 1)
	if _, err := LoadConfig(writeTempConfig(t, dir3, badSHA)); err == nil {
		t.Error("bad sha256 must be rejected")
	}
	_ = dir
}

func TestMounts(t *testing.T) {
	cfg, dir := loadExample(t, func(s string) string {
		return s + `
[[mounts]]
source = "."
target = "/workspace/"
readonly = false

[[mounts]]
source = "~/shared"
target = "/mnt//shared"
`
	})
	if len(cfg.Mounts) != 2 {
		t.Fatalf("mounts = %+v", cfg.Mounts)
	}
	first := cfg.Mounts[0]
	if first.Source != resolvePath(dir, dir) || first.Target != "/workspace" || first.Readonly {
		t.Errorf("mount[0] = %+v", first)
	}
	second := cfg.Mounts[1]
	if second.Source != resolvePath("~/shared", dir) || second.Target != "/mnt/shared" || !second.Readonly {
		t.Errorf("mount[1] = %+v", second)
	}
}

func TestMountWorkspaceAllowedAndReadonlyDefault(t *testing.T) {
	cfg, _ := loadExample(t, func(s string) string {
		return s + "\n[[mounts]]\nsource = \".\"\ntarget = \"/workspace\"\n"
	})
	if len(cfg.Mounts) != 1 || !cfg.Mounts[0].Readonly || cfg.Mounts[0].Target != "/workspace" {
		t.Errorf("mounts = %+v", cfg.Mounts)
	}
}

func TestMountReservedTargetRejected(t *testing.T) {
	for _, target := range []string{
		"/root", "/opt/ocjail/state", "/opt/ocjail", "/proc/x", "/sys/x", "/dev/x",
		"/root/.config", "/root/.config/ocjail/x", "/root/.config/opencode/x",
		"relative/path", "/a/../b", "/", "//server/share", "/bad\\path", "/bad path",
	} {
		t.Run(target, func(t *testing.T) {
			dir := t.TempDir()
			text := exampleText(t) + "\n[[mounts]]\nsource = \".\"\ntarget = \"" + target + "\"\n"
			if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil {
				t.Errorf("target %q: expected error", target)
			}
		})
	}
}

func TestMountDuplicateTargetRejected(t *testing.T) {
	dir := t.TempDir()
	text := exampleText(t) + "\n[[mounts]]\nsource = \".\"\ntarget = \"/workspace\"\n\n[[mounts]]\nsource = \"~/x\"\ntarget = \"/workspace/\"\n"
	if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil {
		t.Error("duplicate normalized target must be rejected")
	}
}

func TestMountNestedTargetsRejected(t *testing.T) {
	for name, blocks := range map[string]string{
		"new-inside-existing": "[[mounts]]\nsource = \".\"\ntarget = \"/data\"\n\n[[mounts]]\nsource = \"~/x\"\ntarget = \"/data/sub\"\n",
		"existing-inside-new": "[[mounts]]\nsource = \".\"\ntarget = \"/data/sub\"\n\n[[mounts]]\nsource = \"~/x\"\ntarget = \"/data\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := LoadConfig(writeTempConfig(t, dir, exampleText(t)+"\n"+blocks)); err == nil || !strings.Contains(err.Error(), "nested") {
				t.Fatalf("expected nested-target rejection, got %v", err)
			}
		})
	}
	// Sibling prefixes like /data and /database are not nested.
	dir := t.TempDir()
	siblings := exampleText(t) + "\n[[mounts]]\nsource = \".\"\ntarget = \"/data\"\n\n[[mounts]]\nsource = \"~/x\"\ntarget = \"/database\"\n"
	if _, err := LoadConfig(writeTempConfig(t, dir, siblings)); err != nil {
		t.Fatalf("sibling targets must be allowed: %v", err)
	}
}

func TestControlCharsRejected(t *testing.T) {
	cases := map[string]string{
		"config-dir": strings.Replace(exampleText(t), `config_dir = "~/.config/opencode"`, `config_dir = "bad\u0000dir"`, 1),
		"binary":     strings.Replace(exampleText(t), `binary = "~/.opencode/bin/opencode"`, `binary = "bad\u0000opencode"`, 1),
		"endpoint":   strings.Replace(exampleText(t), `url = "https://192.168.77.2:8443/v1"`, "url = \"https://192.168.77.2:8443/v1\\u0007\"", 1),
		"ca-cert":    replaceCACert(t, exampleText(t), "ca_cert = \"bad\\u0000ca.pem\""),
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := LoadConfig(writeTempConfig(t, dir, text)); err == nil {
				t.Error("control characters must be rejected")
			}
		})
	}
}

func TestMountFieldsValidation(t *testing.T) {
	for name, block := range map[string]string{
		"missing-source":    "[[mounts]]\ntarget = \"/mnt/x\"\n",
		"empty-source":      "[[mounts]]\nsource = \"  \"\ntarget = \"/mnt/x\"\n",
		"bad-readonly":      "[[mounts]]\nsource = \".\"\ntarget = \"/mnt/x\"\nreadonly = \"yes\"\n",
		"unsupported-quota": "[[mounts]]\nsource = \".\"\ntarget = \"/mnt/x\"\nreadonly = false\nquota = \"1G\"\n",
		"unknown-key":       "[[mounts]]\nsource = \".\"\ntarget = \"/mnt/x\"\nextra = 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := LoadConfig(writeTempConfig(t, dir, exampleText(t)+"\n"+block)); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestRuntimeFingerprintAndEnsureApplied(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "project")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	opencodeDir := filepath.Join(dir, "opencode-config")
	if err := os.MkdirAll(opencodeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sessionsDir := filepath.Join(dir, "sessions")
	shared := filepath.Join(dir, "shared")
	if err := os.MkdirAll(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	text := exampleText(t)
	text = strings.Replace(text, `sessions_dir = "~/ocjail-sessions"`, `sessions_dir = `+tomlStr(sessionsDir), 1)
	text = strings.Replace(text, `config_dir = "~/.config/opencode"`, `config_dir = `+tomlStr(opencodeDir), 1)
	text = strings.Replace(text, `binary = "~/.opencode/bin/opencode"`, `binary = ""`, 1)
	cfg, err := LoadConfig(writeTempConfig(t, cfgDir, text))
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureApplied(cfg); err == nil {
		t.Error("EnsureApplied must fail before apply")
	}
	if err := WriteAppliedMeta(cfg, "opencode-sha", "image-sha"); err != nil {
		t.Fatal(err)
	}
	if err := EnsureApplied(cfg); err != nil {
		t.Fatalf("EnsureApplied after apply: %v", err)
	}

	baseFingerprint := RuntimeFingerprint(cfg)
	withMountText := text + "\n[[mounts]]\nsource = " + tomlStr(shared) + "\ntarget = \"/mnt/shared\"\nreadonly = false\n"
	cfgMounted, err := LoadConfig(writeTempConfig(t, cfgDir, withMountText))
	if err != nil {
		t.Fatal(err)
	}
	if RuntimeFingerprint(cfgMounted) == baseFingerprint {
		t.Error("fingerprint must change when mounts change")
	}
	if err := EnsureApplied(cfgMounted); err == nil {
		t.Error("EnsureApplied must reject changed mounts")
	}

	// Same state dir from another project directory must fail (config_path/fingerprint).
	otherDir := filepath.Join(dir, "other")
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}
	otherText := strings.Replace(text, "https://192.168.77.2:8443/v1", "https://192.168.77.2:8443/v1", 1)
	otherCfg, err := LoadConfig(writeTempConfig(t, otherDir, otherText))
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureApplied(otherCfg); err == nil {
		t.Error("EnsureApplied must reject a different config_path")
	}
}

func TestOversizedConfigRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ConfigFilename)
	if err := os.WriteFile(path, []byte(strings.Repeat("#", maxConfigFileBytes+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected oversized config error, got %v", err)
	}
}

func TestProxyConfigDefaults(t *testing.T) {
	cfg, _ := loadExample(t, nil)
	if cfg.Proxy.Enabled {
		t.Error("empty [proxy] section must keep proxy disabled")
	}
	if len(cfg.Proxy.AllowPaths) != len(DefaultProxyAllowPaths) {
		t.Errorf("default allow_paths = %v", cfg.Proxy.AllowPaths)
	}
	if cfg.Proxy.MaxBodyBytes != DefaultProxyMaxBodyBytes ||
		cfg.Proxy.MaxRequestsPerMinute != DefaultProxyMaxRequestsPerMin ||
		cfg.Proxy.MaxRequestsTotal != DefaultProxyMaxRequestsTotal ||
		cfg.Proxy.MaxConcurrent != DefaultProxyMaxConcurrent ||
		cfg.Proxy.UpstreamTimeoutSec != DefaultProxyUpstreamTimeoutSec {
		t.Errorf("default proxy limits = %+v", cfg.Proxy)
	}
}

func TestProxyConfigParsing(t *testing.T) {
	cfg, _ := loadExample(t, func(_ string) string {
		return exampleWithoutProxy(t) + `
[proxy]
allow_paths = ["/models", "/chat/completions", "/models"]
max_body_bytes = 1048576
max_requests_per_minute = 30
max_requests_total = 500
max_concurrent_requests = 8
upstream_timeout = 600
`
	})
	p := cfg.Proxy
	if !p.Enabled || strings.Join(p.AllowPaths, ",") != "/models,/chat/completions" {
		t.Errorf("proxy paths/enabled = %+v", p)
	}
	if p.MaxBodyBytes != 1048576 || p.MaxRequestsPerMinute != 30 || p.MaxRequestsTotal != 500 ||
		p.MaxConcurrent != 8 || p.UpstreamTimeoutSec != 600 {
		t.Errorf("proxy limits = %+v", p)
	}
}

func TestProxyConfigInvalid(t *testing.T) {
	blocks := map[string]string{
		"unsupported-enabled": "[proxy]\nenabled = true\n",
		"allow-empty":         "[proxy]\nallow_paths = []\n",
		"allow-not-list":      "[proxy]\nallow_paths = \"/models\"\n",
		"allow-relative":      "[proxy]\nallow_paths = [\"models\"]\n",
		"allow-root":          "[proxy]\nallow_paths = [\"/\"]\n",
		"allow-traversal":     "[proxy]\nallow_paths = [\"/models/../admin\"]\n",
		"allow-wildcard":      "[proxy]\nallow_paths = [\"/models/*\"]\n",
		"allow-query":         "[proxy]\nallow_paths = [\"/models?x=1\"]\n",
		"allow-unclean":       "[proxy]\nallow_paths = [\"/a//b\"]\n",
		"body-small":          "[proxy]\nmax_body_bytes = 10\n",
		"body-string":         "[proxy]\nmax_body_bytes = \"8M\"\n",
		"rpm-zero":            "[proxy]\nmax_requests_per_minute = 0\n",
		"rpm-huge":            "[proxy]\nmax_requests_per_minute = 100001\n",
		"total-negative":      "[proxy]\nmax_requests_total = -1\n",
		"total-huge":          "[proxy]\nmax_requests_total = 10000001\n",
		"concurrent-zero":     "[proxy]\nmax_concurrent_requests = 0\n",
		"concurrent-huge":     "[proxy]\nmax_concurrent_requests = 1001\n",
		"timeout-zero":        "[proxy]\nupstream_timeout = 0\n",
		"timeout-huge":        "[proxy]\nupstream_timeout = 86401\n",
		"unknown-key":         "[proxy]\nwat = 1\n",
	}
	for name, block := range blocks {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := LoadConfig(writeTempConfig(t, dir, exampleWithoutProxy(t)+"\n"+block)); err == nil {
				t.Errorf("expected error for %s", name)
			}
		})
	}
}

func TestProxyConfigAffectsFingerprint(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "cfg")
	opencodeDir := filepath.Join(dir, "opencode")
	if err := os.MkdirAll(opencodeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	text := exampleWithoutProxy(t)
	text = strings.Replace(text, `config_dir = "~/.config/opencode"`, `config_dir = `+tomlStr(opencodeDir), 1)
	base, err := LoadConfig(writeTempConfig(t, cfgDir, text))
	if err != nil {
		t.Fatal(err)
	}
	withProxy, err := LoadConfig(writeTempConfig(t, cfgDir, text+"\n[proxy]\nmax_requests_per_minute = 60\n"))
	if err != nil {
		t.Fatal(err)
	}
	if RuntimeFingerprint(base) == RuntimeFingerprint(withProxy) {
		t.Error("proxy settings must affect runtime fingerprint")
	}
}

func TestLimitsConfigDefaultsAndOverrides(t *testing.T) {
	cfg, _ := loadExample(t, nil)
	l := cfg.Limits
	if l.MaxDurationSec != DefaultLimitsMaxDurationSec ||
		l.MaxOutputBytes != DefaultLimitsMaxOutputBytes ||
		l.MaxTCPConnections != DefaultLimitsMaxTCPConns ||
		l.MaxNetworkMbps != 0 ||
		l.MaxAuditLogs != DefaultLimitsMaxAuditLogs {
		t.Errorf("default limits = %+v", l)
	}

	overridden, _ := loadExample(t, func(_ string) string {
		return exampleWithoutSection(t, "limits") + `
[limits]
max_duration = "30m"
max_output_bytes = 1048576
max_tcp_connections = 128
max_network_mbps = 100
max_audit_logs = 10
`
	})
	l = overridden.Limits
	if l.MaxDurationSec != 1800 || l.MaxOutputBytes != 1048576 || l.MaxTCPConnections != 128 ||
		l.MaxNetworkMbps != 100 || l.MaxAuditLogs != 10 {
		t.Errorf("overridden limits = %+v", l)
	}

	for _, tc := range []struct {
		value string
		want  int
	}{
		{`"1h30m"`, 5400},
		{`"45s"`, 45},
		{`"0"`, 0},
		{`0`, 0},
		{`3600`, 3600},
		{`"3600"`, 3600},
	} {
		cfg, _ := loadExample(t, func(_ string) string {
			return exampleWithoutSection(t, "limits") + "\n[limits]\nmax_duration = " + tc.value + "\n"
		})
		if cfg.Limits.MaxDurationSec != tc.want {
			t.Errorf("max_duration = %s -> %d, want %d", tc.value, cfg.Limits.MaxDurationSec, tc.want)
		}
	}
}

func TestLimitsConfigInvalid(t *testing.T) {
	blocks := map[string]string{
		"duration-negative":  "[limits]\nmax_duration = \"-5s\"\n",
		"duration-subsecond": "[limits]\nmax_duration = \"1500ms\"\n",
		"duration-bad":       "[limits]\nmax_duration = \"soon\"\n",
		"duration-too-large": "[limits]\nmax_duration = \"200h\"\n",
		"duration-type":      "[limits]\nmax_duration = true\n",
		"output-negative":    "[limits]\nmax_output_bytes = -1\n",
		"output-too-large":   "[limits]\nmax_output_bytes = 4294967297\n",
		"tcp-negative":       "[limits]\nmax_tcp_connections = -1\n",
		"tcp-too-large":      "[limits]\nmax_tcp_connections = 65536\n",
		"network-negative":   "[limits]\nmax_network_mbps = -1\n",
		"network-too-large":  "[limits]\nmax_network_mbps = 100001\n",
		"audit-negative":     "[limits]\nmax_audit_logs = -1\n",
		"audit-too-large":    "[limits]\nmax_audit_logs = 100001\n",
		"unknown-key":        "[limits]\nwat = 1\n",
	}
	for name, block := range blocks {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := LoadConfig(writeTempConfig(t, dir, exampleWithoutSection(t, "limits")+"\n"+block)); err == nil {
				t.Errorf("expected error for %s", name)
			}
		})
	}
}

func TestLimitsAndMountsAffectFingerprint(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "cfg")
	opencodeDir := filepath.Join(dir, "opencode")
	sharedDir := filepath.Join(dir, "shared")
	for _, d := range []string{opencodeDir, sharedDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	text := exampleWithoutSection(t, "limits")
	text = strings.Replace(text, `config_dir = "~/.config/opencode"`, `config_dir = `+tomlStr(opencodeDir), 1)
	base, err := LoadConfig(writeTempConfig(t, cfgDir, text))
	if err != nil {
		t.Fatal(err)
	}
	withLimits, err := LoadConfig(writeTempConfig(t, cfgDir, text+"\n[limits]\nmax_output_bytes = 1048576\n"))
	if err != nil {
		t.Fatal(err)
	}
	if RuntimeFingerprint(base) == RuntimeFingerprint(withLimits) {
		t.Error("limits must affect runtime fingerprint")
	}
	withMount, err := LoadConfig(writeTempConfig(t, cfgDir,
		text+"\n[[mounts]]\nsource = "+tomlStr(sharedDir)+"\ntarget = \"/mnt/shared\"\nreadonly = false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if RuntimeFingerprint(base) == RuntimeFingerprint(withMount) {
		t.Error("mounts must affect runtime fingerprint")
	}
}

func TestFindConfigOnlyInCWD(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "child")
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ConfigFilename), []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldWD) }()
	if err := os.Chdir(child); err != nil {
		t.Fatal(err)
	}
	if _, err := FindConfig(); err == nil {
		t.Error("config in parent dir must not be found")
	}
	local := filepath.Join(child, ConfigFilename)
	if err := os.WriteFile(local, []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	found, err := FindConfig()
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(local)
	if found != want {
		t.Errorf("FindConfig = %q, want %q", found, want)
	}
}

func TestValidateHostPaths(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "cfg")
	cfgPath := writeTempConfig(t, cfgDir, exampleText(t))
	text := strings.Replace(exampleText(t), `config_dir = "~/.config/opencode"`, `config_dir = `+tomlStr(cfgDir), 1)
	text += "\n[[mounts]]\nsource = \"does-not-exist\"\ntarget = \"/mnt/x\"\n"
	if err := os.WriteFile(cfgPath, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateHostPaths(cfg); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected missing mount source error, got %v", err)
	}
}
