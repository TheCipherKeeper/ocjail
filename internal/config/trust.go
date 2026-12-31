package config

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"ocjail/internal/fsutil"
)

// Trust is recorded outside the repository and the TOML-controlled sessions dir.
func (c *Config) trustDigest() (string, error) {
	ca, err := c.CACertPEM()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(c.RawSHA256))
	h.Write([]byte(RuntimeFingerprint(c)))
	h.Write(ca)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (c *Config) trustFile() string {
	return filepath.Join(CacheDir(), "trust", c.ProjectID()+".sha256")
}

func (c *Config) Trust() error {
	digest, err := c.trustDigest()
	if err != nil {
		return err
	}
	if err := fsutil.EnsureSubdirectory(CacheDir(), 0o700, "trust"); err != nil {
		return err
	}
	return fsutil.WriteTextAtomic(c.trustFile(), []byte(digest+"\n"), 0o600)
}

func (c *Config) CheckTrust() error {
	digest, err := c.trustDigest()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(c.trustFile())
	if err != nil || strings.TrimSpace(string(raw)) != digest {
		return Errorf("проверьте ocjail.toml, CA, пути и mounts, затем выполните ocjail trust")
	}
	return nil
}
