package app

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"

	"ocjail/internal/config"
	"ocjail/internal/fsutil"
)

// Freeze the complete built archive, including the resolved OS packages.
type imageLock struct {
	Schema  int    `json:"schema"`
	Arch    string `json:"linux_arch"`
	Spec    string `json:"spec_sha256"`
	Binary  string `json:"opencode_sha256"`
	Archive string `json:"archive_sha256"`
}

func lockPath(cfg *config.Config) string {
	return filepath.Join(filepath.Dir(cfg.Source), "ocjail.lock")
}

func writeImageLock(cfg *config.Config, archive, binary, spec string) error {
	if err := fsutil.EnsureSubdirectory(config.CacheDir(), 0o700, "locked"); err != nil {
		return err
	}
	sum, err := FileSHA256(archive)
	if err != nil {
		return err
	}
	target := filepath.Join(config.CacheDir(), "locked", sum+".tar")
	if err := os.Link(archive, target); err != nil {
		if os.IsExist(err) {
			actual, checkErr := FileSHA256(target)
			if checkErr != nil || actual != sum {
				return config.Errorf("corrupt archive %s", target)
			}
		} else if err := os.Rename(archive, target); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(imageLock{1, runtime.GOARCH, spec, binary, sum}, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteTextAtomic(lockPath(cfg), append(raw, '\n'), 0o600)
}

func readImageLock(cfg *config.Config, spec string) (imageLock, string, error) {
	var lock imageLock
	info, err := os.Lstat(lockPath(cfg))
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return lock, "", config.Errorf("missing or invalid ocjail.lock")
	}
	raw, err := os.ReadFile(lockPath(cfg))
	if err != nil {
		return lock, "", err
	}
	if json.Unmarshal(raw, &lock) != nil || lock.Schema != 1 || lock.Arch != runtime.GOARCH || lock.Spec != spec {
		return lock, "", config.Errorf("ocjail.lock does not match the architecture or image specification")
	}
	for _, sum := range []string{lock.Binary, lock.Archive} {
		if _, err := hex.DecodeString(sum); err != nil || len(sum) != 64 {
			return lock, "", config.Errorf("invalid SHA-256 in ocjail.lock")
		}
	}
	if cfg.OpenCode.BinarySHA256 != "" && cfg.OpenCode.BinarySHA256 != lock.Binary {
		return lock, "", config.Errorf("OpenCode in ocjail.lock does not match binary_sha256")
	}
	path := filepath.Join(config.CacheDir(), "locked", lock.Archive+".tar")
	info, err = os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return lock, "", config.Errorf("locked archive not found: %s", path)
	}
	actual, err := FileSHA256(path)
	if err != nil || actual != lock.Archive {
		return lock, "", config.Errorf("SHA-256 mismatch for archive %s", path)
	}
	return lock, path, nil
}
