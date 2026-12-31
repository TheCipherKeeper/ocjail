package registry

import (
	"archive/tar"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// TestPullUbuntuRealRegistry is an opt-in network smoke test:
//
//	OCJAIL_TEST_NETWORK=1 go test ./internal/registry -run TestPullUbuntuRealRegistry -v
func TestPullUbuntuRealRegistry(t *testing.T) {
	if os.Getenv("OCJAIL_TEST_NETWORK") != "1" {
		t.Skip("set OCJAIL_TEST_NETWORK=1 to pull ubuntu:24.04 from Docker Hub")
	}
	archive := filepath.Join(t.TempDir(), "ubuntu-24.04.tar")
	if err := PullToDockerArchive(context.Background(), "ubuntu:24.04", archive, PullOptions{
		Platform: PlatformForArch("amd64"),
	}); err != nil {
		t.Fatalf("PullToDockerArchive: %v", err)
	}
	info, err := os.Stat(archive)
	if err != nil || info.Size() == 0 {
		t.Fatalf("archive missing or empty: %v", err)
	}
	img, err := tarball.ImageFromPath(archive, nil)
	if err != nil {
		t.Fatalf("read back archive: %v", err)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if cf.OS != "linux" || cf.Architecture != "amd64" {
		t.Errorf("platform = %s/%s, want linux/amd64", cf.OS, cf.Architecture)
	}
	layers, err := img.Layers()
	if err != nil || len(layers) == 0 {
		t.Errorf("layers = %d, err=%v", len(layers), err)
	}
	t.Logf("archive=%s size=%.1fMiB layers=%d", archive, float64(info.Size())/(1024*1024), len(layers))

	// The builder script relies on these base rootfs tools before installing packages.
	rc, err := layers[0].Uncompressed()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	tr := tar.NewReader(rc)
	found := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		switch name {
		case "bin/sh", "usr/bin/tar", "bin/tar", "usr/bin/gzip", "bin/gzip", "usr/bin/install", "usr/bin/apt-get":
			found[name] = true
		}
	}
	t.Logf("base tools: %v", found)
	for _, required := range []string{"usr/bin/tar", "usr/bin/gzip", "usr/bin/install", "usr/bin/apt-get"} {
		if !found[required] && !(required == "usr/bin/tar" && found["bin/tar"]) && !(required == "usr/bin/gzip" && found["bin/gzip"]) {
			t.Errorf("ubuntu:24.04 base is missing %s", required)
		}
	}
}
