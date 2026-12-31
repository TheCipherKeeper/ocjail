package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIndependentGenerations(t *testing.T) {
	root := t.TempDir()
	a := &Config{Source: filepath.Join(root, "a.toml"), Sandbox: SandboxConfig{SessionsDir: root}}
	b := &Config{Source: filepath.Join(root, "b.toml"), Sandbox: SandboxConfig{SessionsDir: root}}
	for _, cfg := range []*Config{a, b} {
		for _, generation := range []string{"1", "2", "3", "3"} {
			cfg.Sandbox.Image = cfg.ImageTag(strings.Repeat(generation, 32))
			if err := WriteAppliedMeta(cfg, "bin", "spec"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if a.AppliedMetaPath() == b.AppliedMetaPath() || b.OwnsImage(a.Sandbox.Image) || a.OwnsImage("ocjail:local") {
		t.Fatal("project namespace collision")
	}
	for _, cfg := range []*Config{a, b} {
		meta := ReadAppliedMeta(cfg)
		if meta == nil || meta.Image != cfg.Sandbox.Image || meta.Previous == nil ||
			meta.Previous.Image != cfg.ImageTag(strings.Repeat("2", 32)) || meta.Previous.Previous != nil {
			t.Fatalf("generation chain: %+v", meta)
		}
	}
	raw, err := os.ReadFile(a.AppliedMetaPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.AppliedMetaPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if ReadAppliedMeta(b) != nil {
		t.Fatal("foreign metadata accepted")
	}
}

func TestSecurityAndOptionalDocker(t *testing.T) {
	text := strings.Replace(exampleWithoutSection(t, "docker"), `profile = "custom"`, `profile = "standard"`, 1)
	text = strings.Replace(text, "[opencode]", "[opencode]\nbinary_sha256 = \""+strings.Repeat("a", 64)+"\"", 1)
	text = strings.ReplaceAll(text, `"docker.io",`, "")
	text += "\n[docker]\nenabled = false\n"
	load := func(s string) (*Config, error) {
		return LoadConfig(writeTempConfig(t, t.TempDir(), s))
	}
	cfg, err := load(text)
	if err != nil {
		t.Fatal(err)
	}
	withoutSecurity := strings.Replace(text, "[security]\nprofile = \"standard\"\n", "", 1)
	if strings.Contains(withoutSecurity, "[security]") {
		t.Fatal("test setup failed to remove [security]")
	}
	implicit, err := load(withoutSecurity)
	if err != nil || implicit.Security.Profile != "standard" || !implicit.Proxy.Enabled {
		t.Fatalf("missing [security] must select standard with a proxy: %v", err)
	}
	if !cfg.Proxy.Enabled || !cfg.Docker.Disabled || cfg.Security.MountQuotaMiB != 4096 {
		t.Fatal("profile defaults not applied")
	}
	for _, bad := range []string{
		strings.ReplaceAll(text, "standard", "invalid-profile"),
		strings.Replace(text, "enabled = false", "enabled = false\npreload = [\"redis:7\"]", 1),
		strings.ReplaceAll(text, "standard", "strict") + "\n[[mounts]]\nsource = \".\"\ntarget = \"/workspace\"\nreadonly = false\n",
	} {
		if _, err := load(bad); err == nil {
			t.Error("invalid configuration accepted")
		}
	}
}
