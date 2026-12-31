package app

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRootfsLayerPaths(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("rootfs-001.tar.gz", "b")
	write("rootfs-000.tar.gz", "a")
	write("rootfs-002.tar.gz", "c")
	write("other.tar.gz", "x")
	if err := os.Mkdir(filepath.Join(dir, "rootfs-003.tar.gz"), 0o700); err != nil {
		t.Fatal(err)
	}
	layers, err := rootfsLayerPaths(dir)
	if err != nil {
		t.Fatalf("rootfsLayerPaths: %v", err)
	}
	want := []string{
		filepath.Join(dir, "rootfs-000.tar.gz"),
		filepath.Join(dir, "rootfs-001.tar.gz"),
		filepath.Join(dir, "rootfs-002.tar.gz"),
	}
	if !reflect.DeepEqual(layers, want) {
		t.Errorf("layers = %v, want %v", layers, want)
	}
	emptyDir := t.TempDir()
	if _, err := rootfsLayerPaths(emptyDir); err == nil {
		t.Error("expected error for directory without rootfs layers")
	}
}
