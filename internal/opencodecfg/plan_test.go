package opencodecfg

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"ocjail/internal/config"
)

func proxyConfig(configDir string) *config.Config {
	return &config.Config{
		Endpoint: config.EndpointConfig{URL: "https://192.168.77.2:8443/v1"},
		OpenCode: config.OpenCodeConfig{ConfigDir: configDir},
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareAndMaterializeSanitizesSecrets(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "secrets", "key-a"), "  real-key-a\n")
	writeFile(t, filepath.Join(dir, "secrets", "unused"), "unused-secret\n")
	writeFile(t, filepath.Join(dir, "extra.key"), "real-key-deep\n")
	writeFile(t, filepath.Join(dir, "local-other.key"), "other-file-secret\n")
	writeFile(t, filepath.Join(dir, "service.json"), `{"password":"service-secret"}`)
	writeFile(t, filepath.Join(dir, "opencode.json.bak-2026"), `{"providers":{"old":{"settings":{"apiKey":"backup-secret"}}}}`)
	writeFile(t, filepath.Join(dir, "opencode.jsonc.bak-2026"), `{"providers":{"oldc":{"settings":{"apiKey":"backup-c-secret"}}}}`)
	writeFile(t, filepath.Join(dir, "AGENTS.md"), "agent rules\n")
	writeFile(t, filepath.Join(dir, "agents", "review.md"), "review agent\n")

	opencodeJSON := `{
  // JSONC comment
  "$schema": "https://opencode.ai/config.json",
  "model": "local-llm/qwen",
  "providers": {
    "local-llm": {
      "settings": {
        "baseURL": "https://192.168.77.2:8443/v1",
        "apiKey": "{file:secrets/key-a}",
      },
    },
    "local-q4": {
      "settings": {
        "baseURL": "https://192.168.77.2:8443/v1/",
        "apiKey": "{env:OCJAIL_TEST_REAL_KEY}",
      },
    },
    "local-deep": {
      "settings": {
        "baseURL": "https://192.168.77.2:8443/v1",
        "apiKey": "{file:./extra.key}",
      },
    },
    "other": {
      "settings": {
        "baseURL": "https://api.example.com/v1",
        "apiKey": "literal-other-secret",
      },
    },
    "other-file": {
      "settings": {
        "baseURL": "https://api.example.com/v1",
        "apiKey": "{file:local-other.key}",
      },
    },
  },
}
`
	configPath := filepath.Join(dir, "opencode.json")
	writeFile(t, configPath, opencodeJSON)
	t.Setenv("OCJAIL_TEST_REAL_KEY", "real-key-b")

	cfg := proxyConfig(dir)
	plan, err := Prepare(cfg)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	providers := plan.Providers()
	if len(providers) != 3 {
		t.Fatalf("providers = %+v, want 3", providers)
	}
	byID := map[string]Provider{}
	for _, p := range providers {
		byID[p.ID] = p
		if p.Token == "" || p.EnvName == "" {
			t.Errorf("provider %s has empty token/env", p.ID)
		}
	}
	if byID["local-llm"].APIKey != "real-key-a" || byID["local-q4"].APIKey != "real-key-b" || byID["local-deep"].APIKey != "real-key-deep" {
		t.Errorf("resolved API keys wrong: %+v", byID)
	}
	if byID["local-llm"].EnvName != "OCJAIL_PROXY_TOKEN_LOCAL_LLM" ||
		byID["local-q4"].EnvName != "OCJAIL_PROXY_TOKEN_LOCAL_Q4" ||
		byID["local-deep"].EnvName != "OCJAIL_PROXY_TOKEN_LOCAL_DEEP" {
		t.Errorf("env names = %s, %s, %s", byID["local-llm"].EnvName, byID["local-q4"].EnvName, byID["local-deep"].EnvName)
	}
	if byID["local-llm"].Token == byID["local-q4"].Token {
		t.Error("provider tokens must be unique")
	}

	proxyURL := "http://host.microsandbox.internal:45678/v1"
	outDir, env, cleanup, err := plan.Materialize(proxyURL)
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	defer cleanup()
	if env["OCJAIL_PROXY_URL"] != proxyURL {
		t.Errorf("env proxy URL = %q", env["OCJAIL_PROXY_URL"])
	}
	for _, p := range providers {
		if env[p.EnvName] != p.Token {
			t.Errorf("env[%s] = %q, want token", p.EnvName, env[p.EnvName])
		}
	}
	if len(env) != 1+len(providers) {
		t.Errorf("unexpected extra env vars: %v", env)
	}

	// Sanitized config must reference env vars only and blank non-proxied keys.
	raw, err := os.ReadFile(filepath.Join(outDir, "opencode.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "// JSONC comment") {
		t.Error("JSONC comments should be stripped in generated config")
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("generated config is not valid JSON: %v\n%s", err, raw)
	}
	providersDoc := doc["providers"].(map[string]any)
	for id, wantEnv := range map[string]string{
		"local-llm":  "OCJAIL_PROXY_TOKEN_LOCAL_LLM",
		"local-q4":   "OCJAIL_PROXY_TOKEN_LOCAL_Q4",
		"local-deep": "OCJAIL_PROXY_TOKEN_LOCAL_DEEP",
	} {
		settings := providersDoc[id].(map[string]any)["settings"].(map[string]any)
		if settings["baseURL"] != "{env:OCJAIL_PROXY_URL}" {
			t.Errorf("%s baseURL = %v", id, settings["baseURL"])
		}
		if settings["apiKey"] != "{env:"+wantEnv+"}" {
			t.Errorf("%s apiKey = %v", id, settings["apiKey"])
		}
	}
	for _, otherID := range []string{"other", "other-file"} {
		settings := providersDoc[otherID].(map[string]any)["settings"].(map[string]any)
		if settings["apiKey"] != "" {
			t.Errorf("%s apiKey must be blank, got %v", otherID, settings["apiKey"])
		}
		if settings["baseURL"] == "{env:OCJAIL_PROXY_URL}" {
			t.Errorf("%s must not be proxied", otherID)
		}
	}

	// Files that must not reach the guest.
	for _, absent := range []string{"secrets", "extra.key", "local-other.key", "service.json", "opencode.json.bak-2026", "opencode.jsonc.bak-2026"} {
		if _, err := os.Stat(filepath.Join(outDir, absent)); !os.IsNotExist(err) {
			t.Errorf("%s must not be copied to guest config", absent)
		}
	}
	for _, present := range []string{"AGENTS.md", "agents/review.md"} {
		if _, err := os.Stat(filepath.Join(outDir, present)); err != nil {
			t.Errorf("%s must be copied to guest config: %v", present, err)
		}
	}
	if err := filepath.WalkDir(outDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		content, _ := os.ReadFile(path)
		for _, secret := range []string{"real-key-a", "real-key-b", "real-key-deep", "unused-secret", "other-file-secret", "service-secret", "literal-other-secret", "backup-secret", "backup-c-secret"} {
			if strings.Contains(string(content), secret) {
				t.Errorf("secret %q leaked into %s", secret, path)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Original config/secret files stay untouched on the host.
	orig, _ := os.ReadFile(configPath)
	if string(orig) != opencodeJSON {
		t.Error("host opencode.json must not be modified")
	}
	if key, _ := os.ReadFile(filepath.Join(dir, "secrets", "key-a")); string(key) != "  real-key-a\n" {
		t.Error("host secret file must not be modified")
	}
	cleanup()
	if _, err := os.Stat(outDir); !os.IsNotExist(err) {
		t.Error("cleanup must remove generated config dir")
	}
	// Idempotent second cleanup.
	cleanup()
}

func TestPrepareTildeFileRef(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("HOME-based ~ expansion differs on Windows")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	configDir := filepath.Join(home, ".config", "opencode")
	writeFile(t, filepath.Join(configDir, "secrets", "qwen-secure-key"), "tilde-real-key\n")
	writeFile(t, filepath.Join(configDir, "opencode.json"),
		`{"providers":{"local-llm":{"settings":{"baseURL":"https://192.168.77.2:8443/v1","apiKey":"{file:~/.config/opencode/secrets/qwen-secure-key}"}}}}`)
	plan, err := Prepare(proxyConfig(configDir))
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	providers := plan.Providers()
	if len(providers) != 1 || providers[0].APIKey != "tilde-real-key" {
		t.Fatalf("providers = %+v", providers)
	}
	outDir, _, cleanup, err := plan.Materialize("http://host.microsandbox.internal:1/v1")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(filepath.Join(outDir, "secrets")); !os.IsNotExist(err) {
		t.Error("secrets must be omitted")
	}
	raw, _ := os.ReadFile(filepath.Join(outDir, "opencode.json"))
	if strings.Contains(string(raw), "tilde-real-key") || strings.Contains(string(raw), "qwen-secure-key") {
		t.Errorf("generated config leaked key reference/content: %s", raw)
	}
}

func TestPrepareSkipsSymlinkedSecretFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require extra privileges on Windows")
	}
	dir := t.TempDir()
	realKey := filepath.Join(dir, "secrets", "key")
	writeFile(t, realKey, "symlink-real-key\n")
	link := filepath.Join(dir, "linked.key")
	if err := os.Symlink(realKey, link); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "opencode.json"),
		`{"providers":{"x":{"settings":{"baseURL":"https://192.168.77.2:8443/v1","apiKey":"{file:linked.key}"}}}}`)
	plan, err := Prepare(proxyConfig(dir))
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if providers := plan.Providers(); len(providers) != 1 || providers[0].APIKey != "symlink-real-key" {
		t.Fatalf("providers = %+v", providers)
	}
	outDir, _, cleanup, err := plan.Materialize("http://host.microsandbox.internal:1/v1")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for _, absent := range []string{"secrets", "linked.key"} {
		if _, err := os.Stat(filepath.Join(outDir, absent)); !os.IsNotExist(err) {
			t.Errorf("%s must not be copied into guest config", absent)
		}
	}
}

func TestPrepareProviderOptions(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "opencode.jsonc"), `{
  // alternate schema
  "provider": {
    "alternate": {
      "options": {
        "baseURL": "https://192.168.77.2:8443/v1",
        "apiKey": "alternate-literal-key",
      },
    },
  },
}`)
	plan, err := Prepare(proxyConfig(dir))
	if err != nil {
		t.Fatalf("Prepare alternate: %v", err)
	}
	providers := plan.Providers()
	if len(providers) != 1 || providers[0].ID != "alternate" || providers[0].APIKey != "alternate-literal-key" {
		t.Fatalf("providers = %+v", providers)
	}
	outDir, env, cleanup, err := plan.Materialize("http://host.microsandbox.internal:1/v1")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, ok := env["OCJAIL_PROXY_TOKEN_ALTERNATE"]; !ok {
		t.Errorf("env = %v", env)
	}
	raw, _ := os.ReadFile(filepath.Join(outDir, "opencode.jsonc"))
	if strings.Contains(string(raw), "alternate-literal-key") {
		t.Error("literal key leaked into generated alternate config")
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	options := doc["provider"].(map[string]any)["alternate"].(map[string]any)["options"].(map[string]any)
	if options["baseURL"] != "{env:OCJAIL_PROXY_URL}" || options["apiKey"] != "{env:OCJAIL_PROXY_TOKEN_ALTERNATE}" {
		t.Errorf("alternate options = %v", options)
	}
}

func TestReadLimitedFileAndDecodeDocument(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := readLimitedFile(path, 5)
	if err != nil || string(raw) != "12345" {
		t.Errorf("exact limit read = %q, %v", raw, err)
	}
	if _, err := readLimitedFile(path, 4); !errors.Is(err, errFileTooLarge) {
		t.Errorf("over-limit read error = %v, want errFileTooLarge", err)
	}
	if _, err := readLimitedFile(filepath.Join(dir, "missing"), 5); err == nil {
		t.Error("missing file must fail")
	}

	doc, err := decodeDocument([]byte(`{"providers":{}}`))
	if err != nil || doc == nil {
		t.Errorf("decode valid = %v, %v", doc, err)
	}
	if _, err := decodeDocument([]byte(`{"a":1} {"b":2}`)); err == nil || !strings.Contains(err.Error(), "one JSON object") {
		t.Errorf("trailing JSON must fail, got %v", err)
	}
	if _, err := decodeDocument([]byte(`null`)); err == nil {
		t.Error("null document must fail")
	}
}

func TestPrepareEnvNameCollisions(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "opencode.json"), `{
  "providers": {
    "a-b": {"settings": {"baseURL": "https://192.168.77.2:8443/v1", "apiKey": "k1"}},
    "a_b": {"settings": {"baseURL": "https://192.168.77.2:8443/v1", "apiKey": "k2"}}
  }
}`)
	plan, err := Prepare(proxyConfig(dir))
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Provider{}
	for _, p := range plan.Providers() {
		byID[p.ID] = p
	}
	if byID["a-b"].EnvName != "OCJAIL_PROXY_TOKEN_A_B" || byID["a_b"].EnvName != "OCJAIL_PROXY_TOKEN_A_B_2" {
		t.Errorf("env names = %q, %q", byID["a-b"].EnvName, byID["a_b"].EnvName)
	}
}

func TestPrepareErrors(t *testing.T) {
	t.Run("missing-config-dir", func(t *testing.T) {
		if _, err := Prepare(proxyConfig(filepath.Join(t.TempDir(), "missing"))); err == nil {
			t.Error("expected error")
		}
	})
	t.Run("no-config-file", func(t *testing.T) {
		if _, err := Prepare(proxyConfig(t.TempDir())); err == nil || !strings.Contains(err.Error(), "opencode.json") {
			t.Errorf("expected no-config error, got %v", err)
		}
	})
	t.Run("both-config-files", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "opencode.json"), `{}`)
		writeFile(t, filepath.Join(dir, "opencode.jsonc"), `{}`)
		if _, err := Prepare(proxyConfig(dir)); err == nil || !strings.Contains(err.Error(), "contains both") {
			t.Errorf("expected both-files error, got %v", err)
		}
	})
	t.Run("no-matching-provider", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "opencode.json"), `{"providers":{"x":{"settings":{"baseURL":"https://example.com/v1","apiKey":"k"}}}}`)
		if _, err := Prepare(proxyConfig(dir)); err == nil || !strings.Contains(err.Error(), "no provider") {
			t.Errorf("expected no-provider error, got %v", err)
		}
	})
	t.Run("missing-key-file", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "opencode.json"), `{"providers":{"x":{"settings":{"baseURL":"https://192.168.77.2:8443/v1","apiKey":"{file:secrets/missing}"}}}}`)
		if _, err := Prepare(proxyConfig(dir)); err == nil || !strings.Contains(err.Error(), "provider x") {
			t.Errorf("expected key-file error naming provider only, got %v", err)
		}
	})
	t.Run("oversized-config-file", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "opencode.json"), strings.Repeat(" ", maxConfigBytes+1))
		if _, err := Prepare(proxyConfig(dir)); err == nil || !strings.Contains(err.Error(), "too large") {
			t.Errorf("expected oversized config error, got %v", err)
		}
	})
	t.Run("oversized-key-file", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "secrets", "huge"), strings.Repeat("k", maxKeyFileBytes+1))
		writeFile(t, filepath.Join(dir, "opencode.json"), `{"providers":{"x":{"settings":{"baseURL":"https://192.168.77.2:8443/v1","apiKey":"{file:secrets/huge}"}}}}`)
		if _, err := Prepare(proxyConfig(dir)); err == nil || !strings.Contains(err.Error(), "too large") {
			t.Errorf("expected oversized key error, got %v", err)
		}
	})
	t.Run("empty-key-file", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "secrets", "empty"), " \n")
		writeFile(t, filepath.Join(dir, "opencode.json"), `{"providers":{"x":{"settings":{"baseURL":"https://192.168.77.2:8443/v1","apiKey":"{file:secrets/empty}"}}}}`)
		if _, err := Prepare(proxyConfig(dir)); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Errorf("expected empty-key error, got %v", err)
		}
	})
	t.Run("missing-env", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "opencode.json"), `{"providers":{"x":{"settings":{"baseURL":"https://192.168.77.2:8443/v1","apiKey":"{env:OCJAIL_DEFINITELY_UNSET_VAR}"}}}}`)
		if _, err := Prepare(proxyConfig(dir)); err == nil || !strings.Contains(err.Error(), "OCJAIL_DEFINITELY_UNSET_VAR") {
			t.Errorf("expected missing-env error, got %v", err)
		}
	})
	t.Run("apiKey-not-string", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "opencode.json"), `{"providers":{"x":{"settings":{"baseURL":"https://192.168.77.2:8443/v1","apiKey":123}}}}`)
		if _, err := Prepare(proxyConfig(dir)); err == nil || !strings.Contains(err.Error(), "must be a string") {
			t.Errorf("expected apiKey type error, got %v", err)
		}
	})
	t.Run("apiKey-literal-control-chars", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "opencode.json"), `{"providers":{"x":{"settings":{"baseURL":"https://192.168.77.2:8443/v1","apiKey":"sk-bad\nInjected: yes"}}}}`)
		if _, err := Prepare(proxyConfig(dir)); err == nil || !strings.Contains(err.Error(), "control characters") {
			t.Errorf("expected control-char apiKey error, got %v", err)
		}
	})
	t.Run("apiKey-file-inner-newline", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "secrets", "bad"), "line1\nline2\n")
		writeFile(t, filepath.Join(dir, "opencode.json"), `{"providers":{"x":{"settings":{"baseURL":"https://192.168.77.2:8443/v1","apiKey":"{file:secrets/bad}"}}}}`)
		if _, err := Prepare(proxyConfig(dir)); err == nil || !strings.Contains(err.Error(), "control characters") {
			t.Errorf("expected control-char file key error, got %v", err)
		}
	})
	t.Run("bad-jsonc", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "opencode.json"), `{"providers": {`)
		if _, err := Prepare(proxyConfig(dir)); err == nil {
			t.Error("expected JSONC parse error")
		}
	})
	t.Run("empty-proxy-url", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "opencode.json"), `{"providers":{"x":{"settings":{"baseURL":"https://192.168.77.2:8443/v1","apiKey":"k"}}}}`)
		plan, err := Prepare(proxyConfig(dir))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := plan.Materialize("  "); err == nil {
			t.Error("expected empty proxy URL error")
		}
	})
}
