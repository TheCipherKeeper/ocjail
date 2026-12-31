package main

import (
	"encoding/json"
	"errors"
	"testing"

	"ocjail/internal/config"
)

func TestHostChecksWithoutProject(t *testing.T) {
	r, stdout, _ := newTestRunner(t)
	r.loadConfig = func() (*config.Config, error) {
		t.Fatal("host check requires a project")
		return nil, nil
	}
	if code := r.run([]string{"doctor", "--host", "--json"}); code != 0 || !json.Valid(stdout.Bytes()) {
		t.Fatalf("code=%d report=%s", code, stdout)
	}
	r.checkVirtualization = func() error { return errors.New("missing") }
	if code := r.run([]string{"doctor", "--host"}); code == 0 {
		t.Fatal("missing hypervisor accepted")
	}
	if code := r.run([]string{"apply", "--locked", "--rebuild"}); code != 2 {
		t.Fatal("bad argument combination accepted")
	}
}
