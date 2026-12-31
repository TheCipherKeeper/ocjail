package fsutil

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEnsureSubdirectoryCreatesNested(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	if err := EnsureSubdirectory(root, 0o700, "guest", "docker-images"); err != nil {
		t.Fatalf("EnsureSubdirectory: %v", err)
	}
	info, err := os.Lstat(filepath.Join(root, "guest", "docker-images"))
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("nested dir not created as real directory: %v", err)
	}
	if runtime.GOOS != "windows" {
		rootInfo, _ := os.Lstat(root)
		leafInfo, _ := os.Lstat(filepath.Join(root, "guest", "docker-images"))
		if rootInfo.Mode().Perm() != 0o700 || leafInfo.Mode().Perm() != 0o700 {
			t.Errorf("modes = root %o leaf %o, want 700", rootInfo.Mode().Perm(), leafInfo.Mode().Perm())
		}
	}
	// Idempotent call.
	if err := EnsureSubdirectory(root, 0o700, "guest", "docker-images"); err != nil {
		t.Fatalf("second EnsureSubdirectory: %v", err)
	}
}

func TestEnsureSubdirectoryRejectsBadComponents(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"", ".", "..", "a/b", `a\b`, "../escape"} {
		if err := EnsureSubdirectory(root, 0o700, name); err == nil {
			t.Errorf("component %q must be rejected", name)
		}
	}
	if err := EnsureSubdirectory("", 0o700, "x"); err == nil {
		t.Error("empty root must be rejected")
	}
}

func TestEnsureSubdirectoryRejectsSymlinksAndFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require extra privileges on Windows")
	}
	t.Run("root-symlink", func(t *testing.T) {
		base := t.TempDir()
		realRoot := filepath.Join(base, "real")
		if err := os.MkdirAll(realRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "link")
		if err := os.Symlink(realRoot, link); err != nil {
			t.Fatal(err)
		}
		if err := EnsureSubdirectory(link, 0o700, "guest"); err == nil || !strings.Contains(err.Error(), "regular directory") {
			t.Errorf("symlink root must be rejected, got %v", err)
		}
		if _, err := os.Stat(filepath.Join(realRoot, "guest")); !os.IsNotExist(err) {
			t.Error("must not create directories through a symlink root")
		}
	})
	t.Run("intermediate-symlink", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(t.TempDir(), "target")
		if err := os.MkdirAll(target, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, "guest")); err != nil {
			t.Fatal(err)
		}
		if err := EnsureSubdirectory(root, 0o700, "guest", "docker-images"); err == nil || !strings.Contains(err.Error(), "regular directory") {
			t.Errorf("symlink component must be rejected, got %v", err)
		}
		if _, err := os.Stat(filepath.Join(target, "docker-images")); !os.IsNotExist(err) {
			t.Error("must not create directories through a symlink component")
		}
	})
	t.Run("file-component", func(t *testing.T) {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "logs"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := EnsureSubdirectory(root, 0o700, "logs"); err == nil || !strings.Contains(err.Error(), "regular directory") {
			t.Errorf("file component must be rejected, got %v", err)
		}
	})
}
