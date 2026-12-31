package config

import (
	"os"
	"path/filepath"
	"strings"

	"ocjail/internal/errs"
)

const (
	AppName          = "ocjail"
	ConfigFilename   = "ocjail.toml"
	GuestHome        = "/root"
	GuestOCJailDir   = "/root/.config/ocjail"
	GuestCAPath      = GuestOCJailDir + "/model-ca.pem"
	GuestDockerMan   = GuestOCJailDir + "/docker-preload.json"
	GuestOpenCodeDir = "/root/.config/opencode"
	GuestProjectDir  = "/workspace"
	// Session guest text files (CA + preload manifest) are bind-mounted read-only here.
	GuestRootDir        = "/opt/ocjail"
	GuestStateDir       = GuestRootDir + "/state"
	GuestOpenCodeSrcDir = GuestRootDir + "/opencode-config"
	// Preload Docker images are baked into the microVM image at build time.
	GuestPreloadDir = GuestRootDir + "/preloads"
	// GuestBuilderMountDir is the bind-mounted host build directory inside the builder microVM.
	GuestBuilderMountDir = "/opt/ocjail-build"
	// Rootfs is exported as several tar.gz layers (rootfs-000.tar.gz, ...)
	// because microsandbox ingests at most 10 GiB of uncompressed data per layer.
	GuestBuilderLayerPrefix = "rootfs-"
	GuestBuilderLayerSuffix = ".tar.gz"
	BaseImage               = "ubuntu:24.04"

	DefaultProxyMaxBodyBytes       = int64(8 << 20)
	DefaultProxyMaxRequestsPerMin  = 120
	DefaultProxyMaxRequestsTotal   = 1000
	DefaultProxyMaxConcurrent      = 4
	DefaultProxyUpstreamTimeoutSec = 300

	DefaultLimitsMaxDurationSec = 4 * 3600
	DefaultLimitsMaxOutputBytes = int64(64 << 20)
	DefaultLimitsMaxTCPConns    = 64
	DefaultLimitsMaxAuditLogs   = 50
	MaxLimitsDurationSec        = 7 * 24 * 3600
	MaxLimitsOutputBytes        = int64(4 << 30)
	MaxLimitsNetworkMbps        = 100000
)

// DefaultProxyAllowPaths are endpoint-relative API paths allowed through the
// host-side auth proxy when [proxy].allow_paths is omitted.
var DefaultProxyAllowPaths = []string{
	"/models",
	"/chat/completions",
	"/responses",
	"/embeddings",
	"/completions",
}

// ProxyConfig configures the optional host-side auth proxy. A non-empty
// [proxy] section enables it automatically: real provider API keys stay on
// the host and the microVM receives only a proxy URL plus per-provider tokens.
type ProxyConfig struct {
	Enabled              bool
	AllowPaths           []string
	MaxBodyBytes         int64
	MaxRequestsPerMinute int
	MaxRequestsTotal     int // 0 = unlimited
	MaxConcurrent        int
	UpstreamTimeoutSec   int
}

// LimitsConfig configures session-level resource limits. Zero values mean
// "unlimited" for max_duration, max_output_bytes, max_tcp_connections and
// max_network_mbps; [limits] defaults are protective rather than unlimited.
type LimitsConfig struct {
	MaxDurationSec    int
	MaxOutputBytes    int64
	MaxTCPConnections int
	MaxNetworkMbps    int
	MaxAuditLogs      int // retained sessions/*/proxy.jsonl audit files; 0 = keep all
}

// RequiredAptPackages are needed by the builder script, the guest helper and the image tools.
var RequiredAptPackages = []string{
	"docker.io",
	"tcpdump",
	"curl",
	"ca-certificates",
	"python3",
}

// Error is an alias for errs.Error, kept so existing config callers compile.
type Error = errs.Error

// Errorf creates a user-facing error.
func Errorf(format string, args ...any) error {
	return errs.Errorf(format, args...)
}

// AsUserError reports whether err is a user-facing error.
func AsUserError(err error) bool {
	return errs.IsUser(err)
}

// OpenCodeConfig describes the OpenCode binary source and host config directory.
type OpenCodeConfig struct {
	Binary       string // resolved host path, empty if URL or PATH lookup
	BinaryURL    string // https:// URL, empty if local/binary lookup
	ConfigDir    string // resolved host directory copied into guest
	BinarySHA256 string // optional lowercase hex sha256
}

// MountConfig is one explicit host directory bind mount.
type MountConfig struct {
	Source   string
	Target   string
	Readonly bool
}

// ImageConfig is the declared package set for the microVM image.
type ImageConfig struct {
	AptPackages  []string
	UVPackages   []string
	PNPMPackages []string
}

// EndpointConfig is the model API endpoint.
type EndpointConfig struct {
	URL                string
	Scheme             string // "http" or "https"
	Host               string
	Port               int
	CACert             string // resolved host path to an explicit PEM CA bundle
	InsecureSkipVerify bool   // explicit opt-out of TLS certificate verification for https
}

// SchemeName returns the endpoint scheme; zero-value test configs default to https.
func (e EndpointConfig) SchemeName() string {
	if e.Scheme == "http" || e.Scheme == "https" {
		return e.Scheme
	}
	if strings.HasPrefix(strings.ToLower(e.URL), "http://") {
		return "http"
	}
	return "https"
}

// NeedsCA reports whether the endpoint requires certificate verification and
// therefore an explicit CA bundle.
func (e EndpointConfig) NeedsCA() bool {
	return e.SchemeName() == "https" && !e.InsecureSkipVerify
}

// HostPort is one extra_allow entry.
type HostPort struct {
	Host string
	Port int
}

// NetworkConfig is the default-deny egress policy plus explicit extras.
type NetworkConfig struct {
	ExtraAllow []HostPort
	Strict     bool
}

// AllowDNS reports whether extra_allow contains a domain or wildcard rule.
func (n NetworkConfig) AllowDNS() bool {
	for _, entry := range n.ExtraAllow {
		if !IsIPLiteral(entry.Host) {
			return true
		}
	}
	return false
}

// DockerConfig lists images preloaded into the ephemeral guest Docker.
type DockerConfig struct {
	Disabled bool
	Preload  []string
}

// SandboxConfig contains microVM resources and the host sessions directory.
type SandboxConfig struct {
	CPUs        int
	MemoryMiB   int
	RootDiskMiB int
	Image       string
	SessionsDir string
}

// Config is the fully validated ocjail.toml.
type Config struct {
	Security  SecurityConfig
	Source    string
	RawSHA256 string
	Endpoint  EndpointConfig
	Network   NetworkConfig
	Image     ImageConfig
	Docker    DockerConfig
	Sandbox   SandboxConfig
	OpenCode  OpenCodeConfig
	Proxy     ProxyConfig
	Limits    LimitsConfig
	Mounts    []MountConfig
}

// AppliedMetaPath returns the applied.json path in the sessions directory.
func (c *Config) AppliedMetaPath() string {
	return filepath.Join(c.Sandbox.SessionsDir, "applied-"+c.ProjectID()+".json")
}

// CACertPEM returns the configured explicit CA bundle bytes. For http:// or
// explicitly insecure https:// endpoints no CA is required and nil is returned.
func (c *Config) CACertPEM() ([]byte, error) {
	if !c.Endpoint.NeedsCA() {
		return nil, nil
	}
	if c.Endpoint.CACert == "" {
		return nil, Errorf("[endpoint].ca_cert не задан: укажи путь к PEM-файлу CA")
	}
	raw, err := os.ReadFile(c.Endpoint.CACert)
	if err != nil {
		return nil, Errorf("не удалось прочитать CA-сертификат %s: %v", c.Endpoint.CACert, err)
	}
	if err := validateCABytes(raw, c.Endpoint.CACert); err != nil {
		return nil, err
	}
	return raw, nil
}
