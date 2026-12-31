package config

import (
	"os"
	"path/filepath"
	"strings"
)

// CacheDir returns the host cache directory for downloaded artifacts (OpenCode,
// base/preload Docker archives and builder package caches). Unlike sessions_dir
// it may contain binaries and large files, so it is never mounted into the
// runtime VM and never used for session metadata. Override with
// OCJAIL_CACHE_DIR for tests or custom layouts.
func CacheDir() string {
	if value := strings.TrimSpace(os.Getenv("OCJAIL_CACHE_DIR")); value != "" {
		p := expandUser(value)
		if !filepath.IsAbs(p) {
			if wd, err := os.Getwd(); err == nil {
				p = filepath.Join(wd, p)
			}
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		return filepath.Clean(p)
	}
	base, err := os.UserCacheDir()
	if err != nil || strings.TrimSpace(base) == "" {
		base = filepath.Join(os.TempDir(), "ocjail-cache")
	}
	return filepath.Join(base, "ocjail")
}
