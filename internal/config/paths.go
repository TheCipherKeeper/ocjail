package config

import (
	"os"
	"path/filepath"
	"strings"
)

func expandUser(p string) string {
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func resolvePath(value, baseDir string) string {
	p := expandUser(value)
	if !filepath.IsAbs(p) {
		p = filepath.Join(baseDir, p)
	}
	p = filepath.Clean(p)
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	return resolveExistingPrefix(p)
}

// resolveExistingPrefix resolves symlinks in the longest existing ancestor so
// containment checks stay correct even when the final path does not exist yet.
func resolveExistingPrefix(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	parent := filepath.Dir(p)
	if parent == p {
		return p
	}
	return filepath.Join(resolveExistingPrefix(parent), filepath.Base(p))
}

// FindConfig returns ./ocjail.toml resolved in the current working directory only.
func FindConfig() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", Errorf("cannot resolve working directory: %v", err)
	}
	p := filepath.Join(cwd, ConfigFilename)
	info, err := os.Stat(p)
	if err != nil || info.IsDir() {
		return "", Errorf(
			"%s not found in the working directory (%s). Place %s in the project directory where you run ocjail.",
			ConfigFilename, p, ConfigFilename,
		)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	return abs, nil
}

// ValidateHostPaths checks config_dir and mount sources exist as directories.
func ValidateHostPaths(cfg *Config) error {
	info, err := os.Stat(cfg.OpenCode.ConfigDir)
	if err != nil || !info.IsDir() {
		return Errorf("[opencode].config_dir: directory not found: %s", cfg.OpenCode.ConfigDir)
	}
	for index, mount := range cfg.Mounts {
		info, err := os.Stat(mount.Source)
		if err != nil {
			return Errorf("mounts[%d].source not found: %s", index, mount.Source)
		}
		if !info.IsDir() {
			return Errorf("mounts[%d].source must be a directory: %s", index, mount.Source)
		}
	}
	return nil
}

func containsControlChar(s string) bool {
	for _, r := range s {
		if r < 32 || r == 127 {
			return true
		}
	}
	return false
}

func within(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
