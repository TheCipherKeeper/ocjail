package sandbox

import (
	"context"
	"io"
	"path/filepath"
	"testing"
	"time"

	"ocjail/internal/config"
)

func TestSessionControlScope(t *testing.T) {
	cfg := &config.Config{Source: filepath.Join(t.TempDir(), "ocjail.toml")}
	cfg.Endpoint.Scheme = "http"
	cfg.Sandbox.SessionsDir = t.TempDir()
	cfg.Sandbox.Image = cfg.ImageTag("initial")
	s, err := startSession(cfg, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	other := *cfg
	other.Source = "another"
	if SessionCommand(&other, "stop", s.ID, io.Discard) == nil {
		t.Fatal("foreign session accepted")
	}
	if SessionCommand(cfg, "logs", "../other", io.Discard) == nil {
		t.Fatal("invalid ID accepted")
	}
	ctx, cancel := s.watchStop(context.Background())
	defer cancel()
	if err := SessionCommand(cfg, "stop", s.ID, io.Discard); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("never observed the stop request")
	}
	if err := SessionCommand(cfg, "repair", "", io.Discard); err != nil {
		t.Fatal(err)
	}
	finished, err := readSession(cfg, s.ID)
	if err != nil || finished.model.EndedAt == "" || finished.model.ExitCode != nil {
		t.Fatalf("invalid recovery: %v", err)
	}
}
