package app

import (
	"os"
	"path/filepath"
	"testing"

	"ocjail/internal/fsutil"
)

func TestPruneOnlyMarkedBuilds(t *testing.T) {
	root := t.TempDir()
	t.Setenv("OCJAIL_CACHE_DIR", root)
	candidate := filepath.Join(root, "tmp", "ocjail-image-42")
	other := filepath.Join(root, "tmp", "ocjail-image-43")
	for _, dir := range []string{candidate, other} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(candidate, ".ocjail-build"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := fsutil.TryLock(root, ".build.lock", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CacheReport(true, false); err == nil {
		t.Error("pruned during a live build")
	}
	lock.Close()
	if _, err := CacheReport(true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(candidate); err != nil {
		t.Fatal(err)
	}
	if _, err := CacheReport(true, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(candidate); !os.IsNotExist(err) {
		t.Fatal("abandoned build retained")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal(err)
	}
}
