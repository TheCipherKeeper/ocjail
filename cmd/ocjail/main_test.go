package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ocjail/internal/config"
)

func TestVersionFileMatchesDefault(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	if got := strings.TrimSpace(string(raw)); got != Version {
		t.Errorf("VERSION file = %q, main.Version = %q; keep them in sync", got, Version)
	}
}

func newTestRunner(t *testing.T) (*runner, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	cfg := &config.Config{}
	r := &runner{
		stdout:              stdout,
		stderr:              stderr,
		loadConfig:          func() (*config.Config, error) { return cfg, nil },
		checkVirtualization: func() error { return nil },
		applyConfig:         func(context.Context, *config.Config, bool, bool) error { return nil },
		runDoctor:           func(context.Context, *config.Config) (int, error) { return 0, nil },
		runOpenCode:         func(context.Context, *config.Config, []string) (int, error) { return 0, nil },
		uninstallConfig:     func(context.Context, *config.Config) error { return nil },
	}
	return r, stdout, stderr
}

func TestVersionAndHelp(t *testing.T) {
	for _, flag := range []string{"--version", "-V", "version"} {
		r, stdout, stderr := newTestRunner(t)
		if code := r.run([]string{flag}); code != 0 {
			t.Errorf("%s exit code = %d", flag, code)
		}
		if got, want := stdout.String(), "ocjail "+Version+"\n"; got != want {
			t.Errorf("%s stdout = %q, want %q", flag, got, want)
		}
		if stderr.Len() != 0 {
			t.Errorf("%s wrote stderr: %q", flag, stderr.String())
		}
	}
	for _, flag := range []string{"--help", "-h", "help"} {
		r, stdout, stderr := newTestRunner(t)
		if code := r.run([]string{flag}); code != 0 {
			t.Errorf("%s exit code = %d", flag, code)
		}
		help := stdout.String()
		for _, needle := range []string{"ocjail " + Version, "ocjail apply", "ocjail doctor", "No host Docker or Podman required", "[[mounts]]"} {
			if !strings.Contains(help, needle) {
				t.Errorf("%s help missing %q", flag, needle)
			}
		}
		if stderr.Len() != 0 {
			t.Errorf("%s wrote stderr: %q", flag, stderr.String())
		}
	}
}

func TestApplyFlagsAndArgs(t *testing.T) {
	r, _, _ := newTestRunner(t)
	var gotRebuild, gotRefresh bool
	r.applyConfig = func(_ context.Context, _ *config.Config, rebuild, refresh bool) error {
		gotRebuild, gotRefresh = rebuild, refresh
		return nil
	}
	if code := r.run([]string{"apply", "--rebuild", "--refresh-images"}); code != 0 {
		t.Fatalf("apply flags exit code = %d", code)
	}
	if !gotRebuild || !gotRefresh {
		t.Errorf("flags = rebuild:%v refresh:%v, want both true", gotRebuild, gotRefresh)
	}
	if code := r.run([]string{"apply"}); code != 0 {
		t.Fatalf("apply default exit code = %d", code)
	}
	if gotRebuild || gotRefresh {
		t.Errorf("default apply flags = rebuild:%v refresh:%v, want both false", gotRebuild, gotRefresh)
	}
	if code := r.run([]string{"apply", "--bad-flag"}); code != 2 {
		t.Errorf("apply --bad-flag exit code = %d, want 2", code)
	}
	if code := r.run([]string{"apply", "extra"}); code != 2 {
		t.Errorf("apply extra exit code = %d, want 2", code)
	}
	r2, _, _ := newTestRunner(t)
	if code := r2.run([]string{"apply", "--help"}); code != 0 {
		t.Errorf("apply --help exit code = %d, want 0", code)
	}
}

func TestApplyReportsErrors(t *testing.T) {
	r, _, stderr := newTestRunner(t)
	r.loadConfig = func() (*config.Config, error) { return nil, config.Errorf("configuration missing") }
	if code := r.run([]string{"apply"}); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "ocjail: configuration missing") {
		t.Errorf("stderr = %q", stderr.String())
	}

	r2, _, stderr2 := newTestRunner(t)
	r2.applyConfig = func(context.Context, *config.Config, bool, bool) error {
		return errors.New("boom")
	}
	if code := r2.run([]string{"apply"}); code != 1 {
		t.Errorf("unexpected error exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr2.String(), "unexpected error: boom") {
		t.Errorf("stderr = %q", stderr2.String())
	}

	r3, _, stderr3 := newTestRunner(t)
	r3.applyConfig = func(context.Context, *config.Config, bool, bool) error {
		return context.Canceled
	}
	if code := r3.run([]string{"apply"}); code != 130 {
		t.Errorf("canceled exit code = %d, want 130", code)
	}
	if stderr3.Len() != 0 {
		t.Errorf("canceled error must not print stderr: %q", stderr3.String())
	}
}

func TestDoctorAndUninstallDispatch(t *testing.T) {
	r, _, stderr := newTestRunner(t)
	checked := false
	doctorCalled := false
	r.checkVirtualization = func() error { checked = true; return nil }
	r.runDoctor = func(context.Context, *config.Config) (int, error) { doctorCalled = true; return 7, nil }
	if code := r.run([]string{"doctor"}); code != 7 {
		t.Errorf("doctor exit code = %d, want 7 (preserved)", code)
	}
	if !checked || !doctorCalled {
		t.Errorf("checked=%v doctorCalled=%v", checked, doctorCalled)
	}

	r2, _, _ := newTestRunner(t)
	r2.checkVirtualization = func() error { return config.Errorf("/dev/kvm missing") }
	r2.runDoctor = func(context.Context, *config.Config) (int, error) {
		t.Error("runDoctor must not be called when virtualization check fails")
		return 0, nil
	}
	if code := r2.run([]string{"doctor"}); code != 1 {
		t.Errorf("doctor virtualization failure exit code = %d, want 1", code)
	}

	if code := r.run([]string{"doctor", "extra"}); code != 2 {
		t.Errorf("doctor extra exit code = %d, want 2", code)
	}
	if code := r.run([]string{"doctor", "--help"}); code != 0 {
		t.Errorf("doctor --help exit code = %d, want 0", code)
	}

	uninstalled := false
	r3, _, _ := newTestRunner(t)
	r3.uninstallConfig = func(context.Context, *config.Config) error { uninstalled = true; return nil }
	if code := r3.run([]string{"uninstall"}); code != 0 {
		t.Errorf("uninstall exit code = %d", code)
	}
	if !uninstalled {
		t.Error("uninstallConfig was not called")
	}
	if code := r3.run([]string{"uninstall", "extra"}); code != 2 {
		t.Errorf("uninstall extra exit code = %d, want 2", code)
	}
	_ = stderr
}

func TestRunPassesArgumentsToOpenCode(t *testing.T) {
	r, _, _ := newTestRunner(t)
	var gotArgs []string
	calls := 0
	r.runOpenCode = func(_ context.Context, _ *config.Config, args []string) (int, error) {
		gotArgs = append([]string(nil), args...)
		calls++
		if calls == 1 {
			return 5, nil
		}
		return 0, nil
	}
	if code := r.run([]string{"run", "--help", "model"}); code != 5 {
		t.Errorf("exit code = %d, want 5", code)
	}
	if strings.Join(gotArgs, "|") != "run|--help|model" {
		t.Errorf("opencode args = %v", gotArgs)
	}
	if code := r.run([]string{"models"}); code != 0 {
		t.Errorf("models exit code = %d", code)
	}
	if strings.Join(gotArgs, "|") != "models" {
		t.Errorf("opencode args = %v", gotArgs)
	}
	if code := r.run(nil); code != 0 {
		t.Errorf("bare ocjail exit code = %d", code)
	}
	if len(gotArgs) != 0 {
		t.Errorf("bare ocjail args = %v, want empty", gotArgs)
	}

	r2, _, _ := newTestRunner(t)
	r2.checkVirtualization = func() error { return config.Errorf("kvm missing") }
	if code := r2.run([]string{"models"}); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
}
