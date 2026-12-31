package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"

	"ocjail/internal/fsutil"
)

// AppliedMeta is the persisted applied.json payload.
type AppliedMeta struct {
	Schema             int          `json:"schema"`
	Previous           *AppliedMeta `json:"previous,omitempty"`
	ConfigSHA256       string       `json:"config_sha256"`
	RuntimeFingerprint string       `json:"runtime_fingerprint"`
	OpencodeSHA256     string       `json:"opencode_sha256"`
	ImageSpecSHA256    string       `json:"image_spec_sha256"`
	Image              string       `json:"image"`
	ConfigPath         string       `json:"config_path"`
}

// ReadAppliedMeta reads applied.json, returning nil when missing or unreadable.
func ReadAppliedMeta(cfg *Config) *AppliedMeta {
	raw, err := os.ReadFile(cfg.AppliedMetaPath())
	if err != nil {
		return nil
	}
	var meta AppliedMeta
	if err := json.Unmarshal(raw, &meta); err != nil || meta.Schema != 1 || meta.ConfigPath != cfg.Source || !cfg.OwnsImage(meta.Image) {
		return nil
	}
	if meta.Previous != nil && (meta.Previous.Schema != 1 || meta.Previous.ConfigPath != cfg.Source ||
		!cfg.OwnsImage(meta.Previous.Image) || meta.Previous.Image == meta.Image) {
		meta.Previous = nil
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
		Schema:             1,
		ConfigSHA256:       cfg.RawSHA256,
		RuntimeFingerprint: RuntimeFingerprint(cfg),
		OpencodeSHA256:     opencodeSHA256,
		ImageSpecSHA256:    imageSpecSHA256,
		Image:              cfg.Sandbox.Image,
		ConfigPath:         cfg.Source,
	}
	if old := ReadAppliedMeta(cfg); old != nil {
		if old.Image == payload.Image {
			payload.Previous = old.Previous
		} else {
			old.Previous = nil
			payload.Previous = old
		}
	}
	return SaveAppliedMeta(cfg, &payload)
}

// SaveAppliedMeta publishes one generation and its rollback pointer together.
func SaveAppliedMeta(cfg *Config, payload *AppliedMeta) error {
	if !cfg.OwnsImage(payload.Image) || payload.ConfigPath != cfg.Source || payload.Schema != 1 {
		return Errorf("состояние принадлежит другому проекту")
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
	if meta.ConfigSHA256 != cfg.RawSHA256 {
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
	cfg.Sandbox.Image = meta.Image
	return nil
}

func projectID(source, sessions string) string {
	sum := sha256.Sum256([]byte(source + "\x00" + sessions))
	return hex.EncodeToString(sum[:16])
}

func (c *Config) Lock(shared bool) (*os.File, error) {
	return fsutil.TryLock(c.Sandbox.SessionsDir, ".project-"+c.ProjectID()+".lock", shared)
}

func (c *Config) ProjectID() string {
	return projectID(c.Source, c.Sandbox.SessionsDir)
}

func projectImagePrefix(source, sessions string) string {
	return "ocjail:p-" + projectID(source, sessions) + "-"
}

func (c *Config) ImageTag(generation string) string {
	return projectImagePrefix(c.Source, c.Sandbox.SessionsDir) + generation
}

// Never use an arbitrary registry reference from a state file for removal.
func (c *Config) OwnsImage(ref string) bool {
	generation, ok := strings.CutPrefix(ref, c.ImageTag(""))
	if !ok {
		return false
	}
	if generation == "initial" {
		return true
	}
	_, err := hex.DecodeString(generation)
	return len(generation) == 32 && err == nil
}
