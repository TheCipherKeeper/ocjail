package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"

	"ocjail/internal/app"
	"ocjail/internal/config"
	"ocjail/internal/sandbox"
)

const initialConfig = `# Укажите URL сервера, сертификат CA и SHA-256 распакованного Linux ELF.
[security]
profile = "standard"
mount_quota = "4G"

[sessions]
sessions_dir = "~/ocjail-sessions"

[endpoint]
url = "https://model.example.org:443/v1"
ca_cert = "model-ca.pem"

[opencode]
config_dir = "~/.config/opencode"
binary = "https://opencode.ai/update/api/latest/cli/opencode/opencode-linux-%s.tar.gz"
binary_sha256 = "REPLACE_WITH_ELF_SHA256"

[image]
apt_packages = ["ca-certificates", "curl", "python3", "tcpdump", "git", "unzip", "xz-utils"]

[docker]
enabled = false

[network]
strict = true

[proxy]
max_requests_total = 1000
`

func (r *runner) cmdInit(args []string) int {
	if ok, code := r.noArgCommand("init", args); !ok {
		return code
	}
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	if arch == "" {
		return r.reportError(config.Errorf("неизвестная архитектура гостя"))
	}
	f, err := os.OpenFile(config.ConfigFilename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return r.reportError(config.Errorf("не удалось создать ocjail.toml: %v", err))
	}
	_, err = fmt.Fprintf(f, initialConfig, arch)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		fmt.Fprintln(r.stdout, "Создан ocjail.toml. Настройте endpoint, CA, config_dir и binary_sha256, затем выполните ocjail validate.")
	}
	return r.reportError(err)
}

func (r *runner) report(data map[string]any, jsonMode bool) int {
	if jsonMode {
		return r.reportError(json.NewEncoder(r.stdout).Encode(data))
	}
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		fmt.Fprintf(r.stdout, "%s = %v\n", key, data[key])
	}
	return 0
}

func (r *runner) cmdInspect(name string, args []string) int {
	jsonMode := len(args) == 1 && args[0] == "--json"
	if len(args) != 0 && !jsonMode {
		fmt.Fprintf(r.stderr, "usage: ocjail %s [--json]\n", name)
		return 2
	}
	if name == "doctor --host" {
		err := r.checkVirtualization()
		data := map[string]any{"os": runtime.GOOS, "arch": runtime.GOARCH, "virtualization": err == nil, "version": Version}
		if err != nil {
			data["error"] = err.Error()
		}
		if code := r.report(data, jsonMode); code != 0 || err != nil {
			return 1
		}
		return 0
	}
	cfg, err := r.loadConfig()
	if err != nil {
		return r.reportError(err)
	}
	if name == "status" {
		data := map[string]any{"project": cfg.ProjectID(), "applied": false, "trusted": cfg.CheckTrust() == nil, "runtime_checked": false}
		if meta := config.ReadAppliedMeta(cfg); meta != nil {
			data["applied"] = meta.ConfigSHA256 == cfg.RawSHA256 && meta.RuntimeFingerprint == config.RuntimeFingerprint(cfg)
			data["active_image"] = meta.Image
			data["rollback_available"] = meta.Previous != nil
		}
		return r.report(data, jsonMode)
	}
	data, err := app.Inspect(cfg)
	if err != nil {
		return r.reportError(err)
	}
	if name == "validate" {
		data = map[string]any{"valid": true, "profile": cfg.Security.Profile}
	}
	return r.report(data, jsonMode)
}

func (r *runner) cmdRollback(args []string) int {
	if ok, code := r.noArgCommand("rollback", args); !ok {
		return code
	}
	cfg, err := r.loadConfig()
	if err != nil {
		return r.reportError(err)
	}
	ctx, cancel := withSignals()
	defer cancel()
	return r.reportError(app.Rollback(ctx, cfg))
}

func (r *runner) cmdSession(name string, args []string) int {
	var id string
	if name == "logs" || name == "stop" || name == "diff" {
		if len(args) != 1 {
			fmt.Fprintf(r.stderr, "usage: ocjail %s ID\n", name)
			return 2
		}
		id = args[0]
	} else if ok, code := r.noArgCommand(name, args); !ok {
		return code
	}
	cfg, err := r.loadConfig()
	if err != nil {
		return r.reportError(err)
	}
	if err := cfg.CheckTrust(); err != nil {
		return r.reportError(err)
	}
	return r.reportError(sandbox.SessionCommand(cfg, name, id, r.stdout))
}

func (r *runner) cmdCache(args []string) int {
	if len(args) == 0 || (args[0] != "list" && args[0] != "prune") {
		fmt.Fprintln(r.stderr, "usage: ocjail cache list|prune [--json] [--dry-run]")
		return 2
	}
	var jsonMode, dry bool
	for _, arg := range args[1:] {
		switch arg {
		case "--json":
			jsonMode = true
		case "--dry-run":
			dry = true
		default:
			return 2
		}
	}
	data, err := app.CacheReport(args[0] == "prune", dry)
	if err != nil {
		return r.reportError(err)
	}
	return r.report(data, jsonMode)
}

func (r *runner) cmdUpdate(args []string) int {
	all := len(args) == 0
	opts := app.ApplyOptions{RefreshBinary: all, RefreshBase: all, RefreshImages: all}
	for _, arg := range args {
		switch arg {
		case "--base":
			opts.RefreshBase = true
		case "--images":
			opts.RefreshImages = true
		case "--opencode":
			opts.RefreshBinary = true
		default:
			fmt.Fprintln(r.stderr, "usage: ocjail update [--base] [--images] [--opencode]")
			return 2
		}
	}
	cfg, err := r.loadConfig()
	if err != nil {
		return r.reportError(err)
	}
	ctx, cancel := withSignals()
	defer cancel()
	return r.reportError(app.Apply(ctx, cfg, opts))
}
