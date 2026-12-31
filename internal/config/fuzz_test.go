package config

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzLoadConfig checks that arbitrary TOML input never panics the parser.
// Seed inputs also run during a normal `go test ./...`.
func FuzzLoadConfig(f *testing.F) {
	example, err := os.ReadFile(filepath.Join("..", "..", "ocjail.example.toml"))
	if err == nil {
		f.Add(example)
	}
	f.Add([]byte(""))
	f.Add([]byte("version = 1\n"))
	f.Add([]byte("[image]\napt_packages = []\n"))
	f.Add([]byte("[mounts]\nsource = '.'\ntarget = '/x'\n"))
	f.Add([]byte("[[mounts]]\nsource = '.'\ntarget = '/x'\nreadonly = 'no'\n"))
	f.Add([]byte("[endpoint]\nurl = 'https://192.168.77.2:8443/v1'\n[image]\napt_packages = ['docker.io','tcpdump','curl','ca-certificates','python3']\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		path := filepath.Join(dir, ConfigFilename)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(path)
		if err != nil {
			return
		}
		// Successful parses must produce usable derived values.
		if cfg.Endpoint.URL == "" || cfg.Endpoint.Port < 1 || cfg.Sandbox.CPUs < 1 {
			t.Fatalf("inconsistent parsed config: %+v", cfg)
		}
		if got := RuntimeFingerprint(cfg); len(got) != 64 {
			t.Fatalf("fingerprint = %q", got)
		}
	})
}
