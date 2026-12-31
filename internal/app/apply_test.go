package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"ocjail/internal/config"
)

func TestBuildReasons(t *testing.T) {
	meta := &config.AppliedMeta{
		OpencodeSHA256:  "open-sha",
		ImageSpecSHA256: "spec-sha",
		Image:           "ocjail:local",
	}

	if reasons := buildReasons(false, false, true, meta, "open-sha", "spec-sha", "ocjail:local"); len(reasons) != 0 {
		t.Errorf("up-to-date reasons = %v, want none", reasons)
	}
	reasons := buildReasons(true, false, true, meta, "open-sha", "spec-sha", "ocjail:local")
	if len(reasons) != 1 || reasons[0] != "--rebuild" {
		t.Errorf("rebuild reasons = %v", reasons)
	}
	reasons = buildReasons(false, true, true, meta, "open-sha", "spec-sha", "ocjail:local")
	if len(reasons) != 1 || reasons[0] != "--refresh-images" {
		t.Errorf("refresh reasons = %v", reasons)
	}
	reasons = buildReasons(false, false, false, nil, "open-sha", "spec-sha", "ocjail:local")
	if len(reasons) != 2 || !strings.Contains(strings.Join(reasons, "|"), "missing") || !strings.Contains(strings.Join(reasons, "|"), "not been applied") {
		t.Errorf("missing image+state reasons = %v", reasons)
	}
	reasons = buildReasons(false, false, true, meta, "other-open", "other-spec", "ocjail-go:local")
	joined := strings.Join(reasons, "|")
	for _, needle := range []string{"OpenCode", "image tag", "[image]"} {
		if !strings.Contains(joined, needle) {
			t.Errorf("reasons %q missing %q", joined, needle)
		}
	}
	if len(reasons) != 3 {
		t.Errorf("changed reasons = %v, want 3", reasons)
	}
	if reasons := buildReasons(false, false, true, meta, "open-sha", "spec-sha", "ocjail:local"); reasons != nil {
		t.Errorf("expected nil reasons, got %#v", reasons)
	}
}

func TestPrintSummary(t *testing.T) {
	cfg := &config.Config{
		Endpoint: config.EndpointConfig{URL: "https://192.168.77.2:8443/v1", CACert: "/certs/ca.pem"},
		Image: config.ImageConfig{
			AptPackages:  []string{"curl", "python3"},
			UVPackages:   []string{"poetry"},
			PNPMPackages: []string{"typescript"},
		},
		Sandbox: config.SandboxConfig{SessionsDir: "/var/lib/ocjail/sessions"},
		OpenCode: config.OpenCodeConfig{
			Binary:    "/opt/opencode",
			ConfigDir: "/home/user/.config/opencode",
		},
		Mounts: []config.MountConfig{
			{Source: "/home/user/project", Target: "/workspace", Readonly: false},
			{Source: "/home/user/data", Target: "/mnt/data", Readonly: true},
		},
		Proxy: config.ProxyConfig{
			Enabled:              true,
			AllowPaths:           []string{"/models", "/chat/completions"},
			MaxBodyBytes:         8 << 20,
			MaxRequestsPerMinute: 120,
			MaxRequestsTotal:     1000,
			MaxConcurrent:        4,
			UpstreamTimeoutSec:   300,
		},
		Limits: config.LimitsConfig{
			MaxDurationSec:    14400,
			MaxOutputBytes:    64 << 20,
			MaxTCPConnections: 64,
		},
	}
	var out bytes.Buffer
	printSummary(&out, cfg)
	text := out.String()
	for _, needle := range []string{
		"[sessions] /var/lib/ocjail/sessions",
		"[endpoint] CA: /certs/ca.pem",
		"[opencode] binary: /opt/opencode",
		"[opencode] config_dir: /home/user/.config/opencode -> /root/.config/opencode",
		"[mount] /home/user/project -> /workspace (rw)",
		"[mount] /home/user/data -> /mnt/data (ro)",
		"[image] base: ubuntu:24.04",
		"[image] apt packages: curl, python3",
		"[image] uv packages: poetry",
		"[image] pnpm packages: typescript",
		"[state] endpoint: https://192.168.77.2:8443/v1",
		"[proxy] enabled: allow_paths=/models,/chat/completions, body=8MiB, rpm=120, total=1000, concurrent=4, timeout=300s",
		"[limits] duration=4h, output=64MiB, tcp=64, network=unlimited",
	} {
		if !strings.Contains(text, needle) {
			t.Errorf("summary missing %q:\n%s", needle, text)
		}
	}

	// URL binary and empty uv/pnpm list formatting.
	cfg2 := &config.Config{
		Endpoint: config.EndpointConfig{URL: "https://192.168.77.2:8443/v1"},
		Image:    config.ImageConfig{AptPackages: []string{"curl"}},
		OpenCode: config.OpenCodeConfig{BinaryURL: "https://example.com/opencode.tgz", ConfigDir: "/cfg"},
	}
	out.Reset()
	printSummary(&out, cfg2)
	if !strings.Contains(out.String(), "[opencode] binary: https://example.com/opencode.tgz") ||
		!strings.Contains(out.String(), "[image] uv packages: (none)") ||
		!strings.Contains(out.String(), "[image] pnpm packages: (none)") ||
		!strings.Contains(out.String(), "[proxy] disabled (config_dir is copied into the VM unchanged)") ||
		!strings.Contains(out.String(), "[limits] duration=unlimited, output=unlimited, tcp=unlimited, network=unlimited") {
		t.Errorf("summary formatting:\n%s", out.String())
	}
}

func TestLimitFormatting(t *testing.T) {
	if got := formatLimitDuration(45); got != "45s" {
		t.Errorf("45s formatting = %q", got)
	}
	if got := formatLimitDuration(1800); got != "30m" {
		t.Errorf("1800s formatting = %q", got)
	}
	if got := formatLimitBytes(2 << 30); got != "2048MiB" {
		t.Errorf("2GiB formatting = %q", got)
	}
	if got := formatLimitBytes(1536); got != "1536B" {
		t.Errorf("1536B formatting = %q", got)
	}
	if got := formatLimitCount(0); got != "unlimited" {
		t.Errorf("zero count = %q", got)
	}
}

func TestFindOpenCodeBinaryFromPATHAndFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PATH executable name and HOME semantics differ on Windows")
	}
	elf := testELF()
	cfg := &config.Config{}

	pathDir := t.TempDir()
	pathBin := filepath.Join(pathDir, "opencode")
	if err := os.WriteFile(pathBin, elf, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", pathDir)
	found, cleanup, err := FindOpenCodeBinary(context.Background(), cfg)
	if err != nil {
		t.Fatalf("FindOpenCodeBinary via PATH: %v", err)
	}
	cleanup()
	want, _ := filepath.EvalSymlinks(pathBin)
	if found != want {
		t.Errorf("found = %q, want %q", found, want)
	}

	// No PATH match: fall back to ~/.opencode/bin/opencode.
	home := t.TempDir()
	fallbackDir := filepath.Join(home, ".opencode", "bin")
	if err := os.MkdirAll(fallbackDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fallback := filepath.Join(fallbackDir, "opencode")
	if err := os.WriteFile(fallback, elf, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", home)
	found, cleanup, err = FindOpenCodeBinary(context.Background(), cfg)
	if err != nil {
		t.Fatalf("FindOpenCodeBinary via fallback: %v", err)
	}
	cleanup()
	wantFallback, _ := filepath.EvalSymlinks(fallback)
	if found != wantFallback {
		t.Errorf("found = %q, want %q", found, wantFallback)
	}

	// Nothing available -> clear user-facing error.
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	if _, _, err := FindOpenCodeBinary(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "opencode not found") {
		t.Fatalf("expected not-found error, got %v", err)
	}
}
