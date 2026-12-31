package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"

	"ocjail/internal/fsutil"
)

// AppliedMeta is the persisted applied.json payload.
type AppliedMeta struct {
	ConfigSHA256       string `json:"config_sha256"`
	RuntimeFingerprint string `json:"runtime_fingerprint"`
	OpencodeSHA256     string `json:"opencode_sha256"`
	ImageSpecSHA256    string `json:"image_spec_sha256"`
	Image              string `json:"image"`
	ConfigPath         string `json:"config_path"`
}

// ReadAppliedMeta reads applied.json, returning nil when missing or unreadable.
func ReadAppliedMeta(cfg *Config) *AppliedMeta {
	raw, err := os.ReadFile(cfg.AppliedMetaPath())
	if err != nil {
		return nil
	}
	var meta AppliedMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil
	}
	return &meta
}

// RuntimeFingerprint binds applied state to the config file path and resolved host paths.
func RuntimeFingerprint(cfg *Config) string {
	type mountPayload struct {
		Source   string `json:"source"`
		Target   string `json:"target"`
		Readonly bool   `json:"readonly"`
	}
	sessionsDir := cfg.Sandbox.SessionsDir
	var binary any
	if cfg.OpenCode.Binary != "" {
		binary = cfg.OpenCode.Binary
	} else if cfg.OpenCode.BinaryURL != "" {
		binary = cfg.OpenCode.BinaryURL
	}
	var binarySHA any
	if cfg.OpenCode.BinarySHA256 != "" {
		binarySHA = cfg.OpenCode.BinarySHA256
	}
	mounts := make([]mountPayload, 0, len(cfg.Mounts))
	for _, m := range cfg.Mounts {
		mounts = append(mounts, mountPayload{Source: m.Source, Target: m.Target, Readonly: m.Readonly})
	}
	type proxyPayload struct {
		Enabled              bool     `json:"enabled"`
		AllowPaths           []string `json:"allow_paths"`
		MaxBodyBytes         int64    `json:"max_body_bytes"`
		MaxRequestsPerMinute int      `json:"max_requests_per_minute"`
		MaxRequestsTotal     int      `json:"max_requests_total"`
		MaxConcurrent        int      `json:"max_concurrent_requests"`
		UpstreamTimeoutSec   int      `json:"upstream_timeout"`
	}
	type limitsPayload struct {
		MaxDurationSec    int   `json:"max_duration_sec"`
		MaxOutputBytes    int64 `json:"max_output_bytes"`
		MaxTCPConnections int   `json:"max_tcp_connections"`
		MaxNetworkMbps    int   `json:"max_network_mbps"`
		MaxAuditLogs      int   `json:"max_audit_logs"`
	}
	payload := struct {
		ConfigPath         string         `json:"config_path"`
		Binary             any            `json:"binary"`
		BinarySHA256       any            `json:"binary_sha256"`
		ConfigDir          string         `json:"config_dir"`
		SessionsDir        string         `json:"sessions_dir"`
		EndpointScheme     string         `json:"endpoint_scheme"`
		InsecureSkipVerify bool           `json:"insecure_skip_verify"`
		CACert             string         `json:"ca_cert"`
		Proxy              proxyPayload   `json:"proxy"`
		Limits             limitsPayload  `json:"limits"`
		Mounts             []mountPayload `json:"mounts"`
	}{
		ConfigPath:         cfg.Source,
		Binary:             binary,
		BinarySHA256:       binarySHA,
		ConfigDir:          cfg.OpenCode.ConfigDir,
		SessionsDir:        sessionsDir,
		EndpointScheme:     cfg.Endpoint.SchemeName(),
		InsecureSkipVerify: cfg.Endpoint.InsecureSkipVerify,
		CACert:             cfg.Endpoint.CACert,
		Proxy: proxyPayload{
			Enabled:              cfg.Proxy.Enabled,
			AllowPaths:           append([]string(nil), cfg.Proxy.AllowPaths...),
			MaxBodyBytes:         cfg.Proxy.MaxBodyBytes,
			MaxRequestsPerMinute: cfg.Proxy.MaxRequestsPerMinute,
			MaxRequestsTotal:     cfg.Proxy.MaxRequestsTotal,
			MaxConcurrent:        cfg.Proxy.MaxConcurrent,
			UpstreamTimeoutSec:   cfg.Proxy.UpstreamTimeoutSec,
		},
		Limits: limitsPayload{
			MaxDurationSec:    cfg.Limits.MaxDurationSec,
			MaxOutputBytes:    cfg.Limits.MaxOutputBytes,
			MaxTCPConnections: cfg.Limits.MaxTCPConnections,
			MaxNetworkMbps:    cfg.Limits.MaxNetworkMbps,
			MaxAuditLogs:      cfg.Limits.MaxAuditLogs,
		},
		Mounts: mounts,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// WriteAppliedMeta atomically records applied state metadata.
func WriteAppliedMeta(cfg *Config, opencodeSHA256, imageSpecSHA256 string) error {
	payload := AppliedMeta{
		ConfigSHA256:       cfg.RawSHA256,
		RuntimeFingerprint: RuntimeFingerprint(cfg),
		OpencodeSHA256:     opencodeSHA256,
		ImageSpecSHA256:    imageSpecSHA256,
		Image:              cfg.Sandbox.Image,
		ConfigPath:         cfg.Source,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	path := cfg.AppliedMetaPath()
	if err := fsutil.WriteTextAtomic(path, raw, 0o600); err != nil {
		return Errorf("не удалось записать %s: %v", path, err)
	}
	return nil
}

// EnsureApplied checks that state was applied for this exact config and resolved paths.
func EnsureApplied(cfg *Config) error {
	meta := ReadAppliedMeta(cfg)
	if meta == nil {
		return Errorf("состояние ещё не применено. Выполни: ocjail apply")
	}
	if meta.ConfigSHA256 != cfg.RawSHA256 || meta.Image != cfg.Sandbox.Image {
		return Errorf("конфиг %s изменился после последнего apply. Выполни: ocjail apply", cfg.Source)
	}
	if meta.ConfigPath != cfg.Source || meta.RuntimeFingerprint != RuntimeFingerprint(cfg) {
		return Errorf(
			"состояние применено для другого проекта/путей (config_path, config_dir, mounts или CA). Выполни ocjail apply в этом каталоге.",
		)
	}
	if cfg.Endpoint.NeedsCA() {
		if err := ValidateCABundle(cfg.Endpoint.CACert); err != nil {
			return Errorf(
				"файл CA отсутствует или повреждён (%s). Выполни: ocjail apply",
				cfg.Endpoint.CACert,
			)
		}
	}
	if err := ValidateHostPaths(cfg); err != nil {
		return err
	}
	return nil
}
