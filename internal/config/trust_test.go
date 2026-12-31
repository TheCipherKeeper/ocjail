package config

import (
	"path/filepath"
	"testing"
)

func TestTrustBindsConfigAndPaths(t *testing.T) {
	t.Setenv("OCJAIL_CACHE_DIR", t.TempDir())
	c := &Config{Source: filepath.Join(t.TempDir(), "ocjail.toml"), RawSHA256: "one"}
	c.Endpoint.Scheme = "http"
	if c.CheckTrust() == nil {
		t.Fatal("new project already trusted")
	}
	if err := c.Trust(); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckTrust(); err != nil {
		t.Fatal(err)
	}
	c.RawSHA256 = "two"
	if c.CheckTrust() == nil {
		t.Fatal("changed configuration accepted")
	}
	c.RawSHA256 = "one"
	c.OpenCode.ConfigDir = t.TempDir()
	if c.CheckTrust() == nil {
		t.Fatal("changed paths accepted")
	}
}
