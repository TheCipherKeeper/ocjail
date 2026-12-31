package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ocjail/internal/config"
)

func TestImageLockIntegrity(t *testing.T) {
	root := t.TempDir()
	t.Setenv("OCJAIL_CACHE_DIR", filepath.Join(root, "cache"))
	cfg := &config.Config{Source: filepath.Join(root, "ocjail.toml")}
	sum := strings.Repeat("a", 64)
	src := filepath.Join(root, "image.tar")
	if err := os.WriteFile(src, []byte("example archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeImageLock(cfg, src, sum, "spec"); err != nil {
		t.Fatal(err)
	}
	lock, archive, err := readImageLock(cfg, "spec")
	if err != nil || lock.Binary != sum {
		t.Fatalf("lock read: %v", err)
	}
	if _, _, err := readImageLock(cfg, "different"); err == nil {
		t.Fatal("spec mismatch accepted")
	}
	if err := os.WriteFile(archive, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readImageLock(cfg, "spec"); err == nil {
		t.Fatal("altered archive accepted")
	}
}

func TestCacheIsolation(t *testing.T) {
	if binaryCacheKey("one", "") == binaryCacheKey("two", "") || binaryCacheKey("one", "") == binaryCacheKey("one", "pin") {
		t.Fatal("cache key collision")
	}
	t.Setenv("OCJAIL_CACHE_DIR", t.TempDir())
	pull := func(_ context.Context, ref, dest string) error {
		return os.WriteFile(dest, []byte(ref), 0o600)
	}
	cfg := &config.Config{Docker: config.DockerConfig{Preload: []string{"redis:7"}}}
	entries, err := preparePreloadArchives(context.Background(), cfg, pull, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Docker.Preload = nil
	if _, err := preparePreloadArchives(context.Background(), cfg, pull, false); err != nil {
		t.Fatal(err)
	}
	if !validCachedTar(filepath.Join(config.CacheDir(), "preloads", filepath.Base(entries[0].File))) {
		t.Fatal("another project's tar was removed")
	}
}
