package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ocjail/internal/config"
)

func TestWorkspaceIsIndependent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OCJAIL_CACHE_DIR", filepath.Join(dir, "cache"))
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(filepath.Join(src, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(src, "file")
	if err := os.WriteFile(original, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Source: filepath.Join(dir, "ocjail.toml"),
		Mounts: []config.MountConfig{{Source: src, Target: "/workspace", Readonly: true}},
	}
	cfg.Sandbox.SessionsDir = filepath.Join(dir, "sessions")
	cfg.Endpoint.Scheme = "http"
	s, err := startSession(cfg, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	launch, err := s.copyWorkspace(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Mounts[0].Readonly || launch.Mounts[0].Readonly || launch.Mounts[0].Source == src {
		t.Fatal("invalid workspace mapping")
	}
	if _, err := os.Stat(filepath.Join(s.model.Workspace, ".git")); !os.IsNotExist(err) {
		t.Fatal("git metadata copied")
	}
	if err := os.WriteFile(filepath.Join(s.model.Workspace, "file"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.finish(0, nil)
	var out bytes.Buffer
	if err := SessionCommand(cfg, "diff", s.ID, &out); err != nil || !strings.Contains(out.String(), `M "file"`) {
		t.Fatalf("diff: %v %s", err, out.String())
	}
	if data, err := os.ReadFile(original); err != nil || string(data) != "old" {
		t.Fatal("host changed")
	}
}
