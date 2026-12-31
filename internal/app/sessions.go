package app

import (
	"ocjail/internal/config"
	"ocjail/internal/fsutil"
)

// EnsureSessionsDir creates and validates the configured sessions directory.
// Only regular directories are accepted (no symlinks).
func EnsureSessionsDir(cfg *config.Config) error {
	if err := fsutil.EnsureSubdirectory(cfg.Sandbox.SessionsDir, 0o700); err != nil {
		return config.Errorf("не удалось подготовить каталог сессий %s: %v", cfg.Sandbox.SessionsDir, err)
	}
	return nil
}
