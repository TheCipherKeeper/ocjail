package sandbox

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"

	"ocjail/internal/config"
)

func testCAPath(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "..", "example-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func networkTestConfig() *config.Config {
	return &config.Config{
		Endpoint: config.EndpointConfig{URL: "https://192.168.77.2:8443/v1", Host: "192.168.77.2", Port: 8443},
		Network:  config.NetworkConfig{Strict: true},
	}
}

func TestBuildNetworkIPOnly(t *testing.T) {
	cfg := networkTestConfig()
	cfg.Network.ExtraAllow = []config.HostPort{{Host: "192.168.77.10", Port: 5000}}
	net := BuildNetwork(cfg)
	if net.DefaultEgress != microsandbox.PolicyActionDeny || net.DefaultIngress != microsandbox.PolicyActionDeny {
		t.Errorf("defaults must deny: egress=%q ingress=%q", net.DefaultEgress, net.DefaultIngress)
	}
	if net.DisableStrict {
		t.Error("strict=true must keep strict mode enabled")
	}
	if len(net.Rules) != 2 {
		t.Fatalf("rules = %+v, want endpoint + extra IP", net.Rules)
	}
	endpoint := net.Rules[0]
	if endpoint.Action != microsandbox.PolicyActionAllow ||
		endpoint.Direction != microsandbox.PolicyDirectionEgress ||
		endpoint.Destination != "192.168.77.2" ||
		endpoint.Protocol != microsandbox.PolicyProtocolTCP ||
		endpoint.Port != "8443" {
		t.Errorf("endpoint rule = %+v", endpoint)
	}
	extra := net.Rules[1]
	if extra.Destination != "192.168.77.10" || extra.Port != "5000" || extra.Protocol != microsandbox.PolicyProtocolTCP {
		t.Errorf("extra rule = %+v", extra)
	}
}

func TestBuildNetworkDomainRulesAddDNS(t *testing.T) {
	cfg := networkTestConfig()
	cfg.Network.Strict = false
	cfg.Network.ExtraAllow = []config.HostPort{
		{Host: "example.com", Port: 443},
		{Host: "*.example.org", Port: 80},
	}
	net := BuildNetwork(cfg)
	if !net.DisableStrict {
		t.Error("strict=false must disable strict hostname enforcement")
	}
	if len(net.Rules) != 4 {
		t.Fatalf("rules = %+v, want endpoint + 2 extras + DNS", net.Rules)
	}
	if net.Rules[1].Destination != "example.com" || net.Rules[2].Destination != ".example.org" {
		t.Errorf("domain destinations = %q, %q", net.Rules[1].Destination, net.Rules[2].Destination)
	}
	dns := net.Rules[3]
	if dns.Action != microsandbox.PolicyActionAllow || dns.Destination != "host" || dns.Port != "53" {
		t.Errorf("DNS rule = %+v", dns)
	}
	if len(dns.Protocols) != 2 {
		t.Errorf("DNS protocols = %+v", dns.Protocols)
	}
}

func TestBuilderNetworkIsRestricted(t *testing.T) {
	net := BuilderNetwork()
	if net.DefaultEgress != microsandbox.PolicyActionDeny || net.DefaultIngress != microsandbox.PolicyActionDeny {
		t.Errorf("builder defaults must deny: egress=%q ingress=%q", net.DefaultEgress, net.DefaultIngress)
	}
	if len(net.Rules) != 3 {
		t.Fatalf("builder rules = %+v, want DNS + 80 + 443", net.Rules)
	}
	dns := net.Rules[0]
	if dns.Destination != "host" || dns.Port != "53" || dns.Action != microsandbox.PolicyActionAllow {
		t.Errorf("DNS rule = %+v", dns)
	}
	for i, wantPort := range []string{"80", "443"} {
		rule := net.Rules[i+1]
		if rule.Action != microsandbox.PolicyActionAllow ||
			rule.Direction != microsandbox.PolicyDirectionEgress ||
			rule.Destination != "public" ||
			rule.Protocol != microsandbox.PolicyProtocolTCP ||
			rule.Port != wantPort {
			t.Errorf("rule[%d] = %+v, want public TCP %s", i+1, rule, wantPort)
		}
	}
}

func TestBuilderResources(t *testing.T) {
	low := &config.Config{Sandbox: config.SandboxConfig{CPUs: 1, MemoryMiB: 512, RootDiskMiB: 4096}}
	cpus, mem, disk := builderResources(low)
	if cpus != 2 || mem != 2048 || disk != 20480 {
		t.Errorf("clamped resources = %d/%d/%d, want 2/2048/20480", cpus, mem, disk)
	}
	high := &config.Config{Sandbox: config.SandboxConfig{CPUs: 8, MemoryMiB: 8192, RootDiskMiB: 40960}}
	cpus, mem, disk = builderResources(high)
	if cpus != 8 || mem != 8192 || disk != 40960 {
		t.Errorf("passed-through resources = %d/%d/%d", cpus, mem, disk)
	}
	huge := &config.Config{Sandbox: config.SandboxConfig{CPUs: 300, MemoryMiB: 8192, RootDiskMiB: 40960}}
	if cpus, _, _ := builderResources(huge); cpus != 255 {
		t.Errorf("cpus = %d, want cap 255", cpus)
	}
}

func TestDestination(t *testing.T) {
	cases := map[string]string{
		"192.168.77.2":   "192.168.77.2",
		"example.com":    "example.com",
		"*.example.com":  ".example.com",
		"*.sub.test.org": ".sub.test.org",
	}
	for in, want := range cases {
		if got := Destination(in); got != want {
			t.Errorf("Destination(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGuestEnv(t *testing.T) {
	t.Setenv("TERM", "screen-test")
	cfg := networkTestConfig()
	env := guestEnv(cfg)
	want := map[string]string{
		"HOME":                        config.GuestHome,
		"TERM":                        "screen-test",
		"NODE_EXTRA_CA_CERTS":         config.GuestCAPath,
		"OPENCODE_DISABLE_AUTOUPDATE": "1",
		"OCJAIL_MODEL_URL":            cfg.Endpoint.URL,
	}
	for key, value := range want {
		if env[key] != value {
			t.Errorf("env[%s] = %q, want %q", key, env[key], value)
		}
	}
	if !strings.Contains(env["PATH"], "/usr/local/bin") {
		t.Errorf("PATH = %q", env["PATH"])
	}

	t.Setenv("TERM", "")
	if got := guestEnv(cfg)["TERM"]; got != "xterm-256color" {
		t.Errorf("default TERM = %q", got)
	}
}

func TestBuildNetworkDomainEndpointAddsDNS(t *testing.T) {
	cfg := networkTestConfig()
	cfg.Endpoint.URL = "https://model.example.com:8443/v1"
	cfg.Endpoint.Host = "model.example.com"
	cfg.Network.Strict = false
	netCfg := BuildNetwork(cfg)
	if len(netCfg.Rules) != 2 {
		t.Fatalf("domain endpoint rules = %+v, want endpoint + DNS", netCfg.Rules)
	}
	if netCfg.Rules[0].Destination != "model.example.com" || netCfg.Rules[0].Port != "8443" {
		t.Errorf("endpoint rule = %+v", netCfg.Rules[0])
	}
	if netCfg.Rules[1].Destination != "host" || netCfg.Rules[1].Port != "53" {
		t.Errorf("DNS rule = %+v", netCfg.Rules[1])
	}
}

func TestBuildProxyNetwork(t *testing.T) {
	cfg := networkTestConfig()
	cfg.Network.ExtraAllow = []config.HostPort{
		{Host: "192.168.77.10", Port: 5000},
		{Host: "example.com", Port: 443},
	}
	netCfg := BuildProxyNetwork(cfg, 45678)
	if netCfg.DefaultEgress != microsandbox.PolicyActionDeny || netCfg.DefaultIngress != microsandbox.PolicyActionDeny {
		t.Errorf("proxy network defaults must deny: egress=%q ingress=%q", netCfg.DefaultEgress, netCfg.DefaultIngress)
	}
	if len(netCfg.Rules) != 4 {
		t.Fatalf("proxy rules = %+v, want DNS + host proxy + 2 extra", netCfg.Rules)
	}
	dns := netCfg.Rules[0]
	if dns.Destination != "host" || dns.Port != "53" || dns.Action != microsandbox.PolicyActionAllow {
		t.Errorf("DNS rule = %+v", dns)
	}
	proxyRule := netCfg.Rules[1]
	if proxyRule.Destination != "host" || proxyRule.Port != "45678" ||
		proxyRule.Protocol != microsandbox.PolicyProtocolTCP ||
		proxyRule.Direction != microsandbox.PolicyDirectionEgress ||
		proxyRule.Action != microsandbox.PolicyActionAllow {
		t.Errorf("proxy rule = %+v", proxyRule)
	}
	// The direct endpoint rule must be absent in proxy mode.
	for _, rule := range netCfg.Rules {
		if rule.Destination == "192.168.77.2" && rule.Port == "8443" {
			t.Errorf("direct endpoint rule must not exist in proxy mode: %+v", rule)
		}
	}
	if netCfg.Rules[2].Destination != "192.168.77.10" || netCfg.Rules[3].Destination != "example.com" {
		t.Errorf("extra rules = %+v", netCfg.Rules[2:])
	}
	if netCfg.DisableStrict {
		t.Error("strict=true must keep strict enabled")
	}
	cfg.Network.Strict = false
	if !BuildProxyNetwork(cfg, 1).DisableStrict {
		t.Error("strict=false must disable strict")
	}
}

func TestNetworkLimitsAndRuntimeDuration(t *testing.T) {
	plain := networkTestConfig()
	plainNet := BuildNetwork(plain)
	if plainNet.MaxTCPConnections != nil || plainNet.RateLimiter != nil {
		t.Errorf("zero limits must leave network unlimited: %+v", plainNet)
	}
	if got := runtimeMaxDuration(plain); got != 0 {
		t.Errorf("zero max_duration = %s, want 0", got)
	}

	cfg := networkTestConfig()
	cfg.Limits = config.LimitsConfig{
		MaxDurationSec:    3600,
		MaxTCPConnections: 16,
		MaxNetworkMbps:    100,
	}
	for name, netCfg := range map[string]*microsandbox.NetworkConfig{
		"direct": BuildNetwork(cfg),
		"proxy":  BuildProxyNetwork(cfg, 4321),
	} {
		if netCfg.MaxTCPConnections == nil || *netCfg.MaxTCPConnections != 16 {
			t.Errorf("%s MaxTCPConnections = %v, want 16", name, netCfg.MaxTCPConnections)
		}
		if netCfg.RateLimiter == nil || netCfg.RateLimiter.Egress == nil || netCfg.RateLimiter.Ingress == nil ||
			netCfg.RateLimiter.Egress.Bandwidth == nil || netCfg.RateLimiter.Ingress.Bandwidth == nil {
			t.Fatalf("%s RateLimiter not configured: %+v", name, netCfg.RateLimiter)
		}
		for _, dir := range []*microsandbox.RateLimiterConfig{netCfg.RateLimiter.Egress, netCfg.RateLimiter.Ingress} {
			if dir.Bandwidth.Size != 100*125000 || dir.Bandwidth.RefillTime != time.Second {
				t.Errorf("%s bandwidth bucket = %+v, want 12500000 bytes/s", name, dir.Bandwidth)
			}
		}
	}
	if got := runtimeMaxDuration(cfg); got != time.Hour {
		t.Errorf("max_duration 3600s = %s, want 1h", got)
	}
}

func TestPruneProxyLogs(t *testing.T) {
	dir := t.TempDir()
	base := time.Now().Add(-time.Hour)
	for i, id := range []string{"s1", "s2", "s3", "s4", "s5"} {
		sessionDir := filepath.Join(dir, id)
		if err := os.MkdirAll(sessionDir, 0o700); err != nil {
			t.Fatal(err)
		}
		logPath := filepath.Join(sessionDir, "proxy.jsonl")
		if err := os.WriteFile(logPath, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sessionDir, "session.json"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		mod := base.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(logPath, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	unrelated := filepath.Join(dir, "other.txt")
	if err := os.WriteFile(unrelated, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	pruneProxyLogs(dir, 3)
	for _, removed := range []string{"s1", "s2", "s3"} {
		if _, err := os.Stat(filepath.Join(dir, removed, "proxy.jsonl")); !os.IsNotExist(err) {
			t.Errorf("%s/proxy.jsonl must be pruned", removed)
		}
		if _, err := os.Stat(filepath.Join(dir, removed, "session.json")); err != nil {
			t.Errorf("%s/session.json must be kept: %v", removed, err)
		}
	}
	for _, kept := range []string{"s4", "s5"} {
		if _, err := os.Stat(filepath.Join(dir, kept, "proxy.jsonl")); err != nil {
			t.Errorf("%s/proxy.jsonl must be kept: %v", kept, err)
		}
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Error("unrelated files must never be pruned")
	}

	pruneProxyLogs(dir, 1)
	for _, removed := range []string{"s4", "s5"} {
		if _, err := os.Stat(filepath.Join(dir, removed, "proxy.jsonl")); !os.IsNotExist(err) {
			t.Errorf("%s/proxy.jsonl must be pruned for keep=1", removed)
		}
	}
	pruneProxyLogs(dir, 0) // disabled, no panic
}

func TestOutputBudget(t *testing.T) {
	if got := (&outputBudget{}).take(123); got != 123 {
		t.Errorf("unlimited budget = %d, want 123", got)
	}
	unlimited := &outputBudget{}
	_ = unlimited.take(100)
	if got := unlimited.take(50); got != 50 || unlimited.exceeded {
		t.Errorf("unlimited second take = %d exceeded=%v", got, unlimited.exceeded)
	}

	budget := &outputBudget{limit: 5}
	if got := budget.take(0); got != 0 || budget.exceeded {
		t.Errorf("zero-size take = %d exceeded=%v", got, budget.exceeded)
	}
	if got := budget.take(3); got != 3 || budget.exceeded {
		t.Errorf("take(3) = %d exceeded=%v", got, budget.exceeded)
	}
	if got := budget.take(4); got != 2 || !budget.exceeded {
		t.Errorf("take(4) over limit = %d exceeded=%v, want 2,true", got, budget.exceeded)
	}
	if got := budget.take(1); got != 0 {
		t.Errorf("take after exceed = %d, want 0", got)
	}

	exact := &outputBudget{limit: 5}
	if got := exact.take(5); got != 5 || exact.exceeded {
		t.Errorf("exact limit take = %d exceeded=%v", got, exact.exceeded)
	}
	if got := exact.take(1); got != 0 || !exact.exceeded {
		t.Errorf("over exact limit take = %d exceeded=%v", got, exact.exceeded)
	}
}

func TestStartSessionTextOnly(t *testing.T) {
	root := t.TempDir()
	cfg := networkTestConfig()
	cfg.Endpoint.CACert = testCAPath(t)
	cfg.OpenCode.ConfigDir = filepath.Join(root, "opencode")
	cfg.Sandbox.SessionsDir = filepath.Join(root, "sessions")
	cfg.Docker.Preload = []string{"postgres:17-alpine"}
	if err := os.MkdirAll(cfg.OpenCode.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	session, err := startSession(cfg, "opencode")
	if err != nil {
		t.Fatalf("startSession: %v", err)
	}
	if session.ID == "" || !strings.HasPrefix(session.Dir, cfg.Sandbox.SessionsDir) {
		t.Fatalf("bad session: %+v", session)
	}
	// Every file in the session directory must be valid UTF-8 text without NUL.
	err = filepath.WalkDir(session.Dir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
			t.Errorf("non-text file in sessions dir: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"session.json", "guest/model-ca.pem", "guest/docker-preload.json"} {
		if _, err := os.Stat(filepath.Join(session.Dir, filepath.FromSlash(rel))); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}
	manifest, _ := os.ReadFile(filepath.Join(session.Dir, "guest", "docker-preload.json"))
	if !strings.Contains(string(manifest), config.GuestPreloadDir+"/") {
		t.Errorf("manifest = %s", manifest)
	}
	session.finish(0, nil)
	raw, _ := os.ReadFile(filepath.Join(session.Dir, "session.json"))
	var record map[string]any
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatalf("session.json invalid: %v", err)
	}
	if record["id"] != session.ID || record["kind"] != "opencode" || record["ended_at"] == nil || record["exit_code"] != float64(0) {
		t.Errorf("session.json = %s", raw)
	}
}

func TestStartSessionRejectsSymlinkSessionsDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require extra privileges on Windows")
	}
	root := t.TempDir()
	cfg := networkTestConfig()
	cfg.Endpoint.CACert = testCAPath(t)
	cfg.OpenCode.ConfigDir = root
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.Sandbox.SessionsDir = filepath.Join(root, "sessions")
	if err := os.Symlink(outside, cfg.Sandbox.SessionsDir); err != nil {
		t.Fatal(err)
	}
	if _, err := startSession(cfg, "doctor"); err == nil || !strings.Contains(err.Error(), "regular directory") {
		t.Fatalf("symlinked sessions dir must be rejected, got %v", err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("files written through symlinked sessions dir: %v", entries)
	}
}

func TestPrepareSessionDirect(t *testing.T) {
	root := t.TempDir()
	cfg := networkTestConfig()
	cfg.Endpoint.CACert = testCAPath(t)
	cfg.OpenCode.ConfigDir = filepath.Join(root, "opencode")
	cfg.Sandbox.SessionsDir = filepath.Join(root, "sessions")
	if err := os.MkdirAll(cfg.OpenCode.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hostSession, err := startSession(cfg, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	session, err := prepareSession(cfg, hostSession)
	if err != nil {
		t.Fatalf("prepareSession direct: %v", err)
	}
	defer session.cleanup()
	if session.guestConfigDir != cfg.OpenCode.ConfigDir {
		t.Errorf("direct guestConfigDir = %q", session.guestConfigDir)
	}
	if session.env["OCJAIL_MODEL_URL"] != cfg.Endpoint.URL {
		t.Errorf("model URL = %q", session.env["OCJAIL_MODEL_URL"])
	}
	if _, exists := session.env["OCJAIL_MODEL_PROXY"]; exists {
		t.Error("direct mode must not set OCJAIL_MODEL_PROXY")
	}
	if session.network == nil || len(session.network.Rules) != 1 {
		t.Errorf("direct network = %+v", session.network)
	}
	if _, err := os.Stat(filepath.Join(hostSession.Dir, "proxy.jsonl")); !os.IsNotExist(err) {
		t.Error("direct session must not create proxy.jsonl")
	}
}

func TestPrepareSessionProxy(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "opencode")
	if err := os.MkdirAll(filepath.Join(configDir, "secrets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets", "p1-key"), []byte("real-secret-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opencodeJSON := `{"providers":{"p1":{"settings":{"baseURL":"https://192.168.77.2:8443/v1","apiKey":"{file:secrets/p1-key}"}}}}`
	if err := os.WriteFile(filepath.Join(configDir, "opencode.json"), []byte(opencodeJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := networkTestConfig()
	cfg.Endpoint.CACert = testCAPath(t)
	cfg.OpenCode.ConfigDir = configDir
	cfg.Sandbox.SessionsDir = filepath.Join(root, "sessions")
	cfg.Proxy = config.ProxyConfig{
		Enabled:              true,
		AllowPaths:           append([]string(nil), config.DefaultProxyAllowPaths...),
		MaxBodyBytes:         config.DefaultProxyMaxBodyBytes,
		MaxRequestsPerMinute: 60,
		UpstreamTimeoutSec:   30,
	}
	hostSession, err := startSession(cfg, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	session, err := prepareSession(cfg, hostSession)
	if err != nil {
		t.Fatalf("prepareSession proxy: %v", err)
	}
	proxyURL := session.env["OCJAIL_PROXY_URL"]
	if !strings.HasPrefix(proxyURL, "http://host.microsandbox.internal:") || !strings.HasSuffix(proxyURL, "/v1") {
		t.Fatalf("OCJAIL_PROXY_URL = %q", proxyURL)
	}
	if session.env["OCJAIL_MODEL_URL"] != proxyURL || session.env["OCJAIL_MODEL_PROXY"] != "1" {
		t.Errorf("model env = %q / %q", session.env["OCJAIL_MODEL_URL"], session.env["OCJAIL_MODEL_PROXY"])
	}
	token := session.env["OCJAIL_PROXY_TOKEN_P1"]
	if token == "" || session.env["OCJAIL_MODEL_TOKEN"] != token {
		t.Errorf("token env = %q, model token = %q", token, session.env["OCJAIL_MODEL_TOKEN"])
	}
	if session.guestConfigDir == configDir {
		t.Error("proxy mode must use a generated config dir")
	}
	generated, err := os.ReadFile(filepath.Join(session.guestConfigDir, "opencode.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(generated), `{env:OCJAIL_PROXY_URL}`) || strings.Contains(string(generated), "real-secret-key") {
		t.Errorf("generated config = %s", generated)
	}
	if _, err := os.Stat(filepath.Join(session.guestConfigDir, "secrets")); !os.IsNotExist(err) {
		t.Error("secrets must not be copied into generated config dir")
	}

	parsedURL, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	port := parsedURL.Port()
	if session.network == nil || len(session.network.Rules) < 2 {
		t.Fatalf("proxy network = %+v", session.network)
	}
	proxyRule := session.network.Rules[1]
	if proxyRule.Destination != "host" || proxyRule.Port != port {
		t.Errorf("proxy network rule = %+v, want host:%s", proxyRule, port)
	}

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/v1/models")
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("missing token status = %d, want 401", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/v1/admin", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("disallowed path status = %d, want 403", resp.StatusCode)
	}

	auditPath := filepath.Join(hostSession.Dir, "proxy.jsonl")
	deadline := time.Now().Add(2 * time.Second)
	var auditRaw []byte
	for {
		auditRaw, _ = os.ReadFile(auditPath)
		if strings.Contains(string(auditRaw), `"status":403`) || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(string(auditRaw), `"provider":"p1"`) || strings.Contains(string(auditRaw), "real-secret-key") {
		t.Errorf("audit log = %s", auditRaw)
	}
	sessionMeta, _ := os.ReadFile(filepath.Join(hostSession.Dir, "session.json"))
	if !strings.Contains(string(sessionMeta), `"providers"`) || !strings.Contains(string(sessionMeta), `"p1"`) {
		t.Errorf("session.json missing provider info: %s", sessionMeta)
	}

	session.cleanup()
	if _, err := os.Stat(session.guestConfigDir); !os.IsNotExist(err) {
		t.Error("cleanup must remove generated config dir")
	}
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 300*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Error("proxy listener must be closed after cleanup")
	}
	session.cleanup()
	if _, err := os.Stat(hostSession.Dir); err != nil {
		t.Error("textual session directory must be preserved after cleanup")
	}
}

func TestPrepareSessionProxyForwardsToUpstream(t *testing.T) {
	var gotAuth, gotPath string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer upstream.Close()
	root := t.TempDir()
	caPath := filepath.Join(root, "upstream-ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	endpointURL := upstream.URL + "/v1"
	configDir := filepath.Join(root, "opencode")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	opencodeJSON := `{"providers":{"p1":{"settings":{"baseURL":"` + endpointURL + `","apiKey":"real-key-123"}}}}`
	if err := os.WriteFile(filepath.Join(configDir, "opencode.json"), []byte(opencodeJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	port, _ := url.Parse(upstream.URL)
	cfg := &config.Config{
		Endpoint: config.EndpointConfig{
			URL: endpointURL, Host: "127.0.0.1", Port: mustAtoi(t, port.Port()),
			CACert: caPath,
		},
		Network:  config.NetworkConfig{Strict: true},
		OpenCode: config.OpenCodeConfig{ConfigDir: configDir},
		Sandbox:  config.SandboxConfig{SessionsDir: filepath.Join(root, "sessions")},
		Proxy: config.ProxyConfig{
			Enabled:              true,
			AllowPaths:           append([]string(nil), config.DefaultProxyAllowPaths...),
			MaxBodyBytes:         config.DefaultProxyMaxBodyBytes,
			MaxRequestsPerMinute: 60,
			UpstreamTimeoutSec:   10,
		},
	}
	hostSession, err := startSession(cfg, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	session, err := prepareSession(cfg, hostSession)
	if err != nil {
		t.Fatalf("prepareSession: %v", err)
	}
	defer session.cleanup()
	proxyURL, _ := url.Parse(session.env["OCJAIL_PROXY_URL"])
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+proxyURL.Port()+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+session.env["OCJAIL_PROXY_TOKEN_P1"])
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxy status = %d, want 200", resp.StatusCode)
	}
	if gotAuth != "Bearer real-key-123" || gotPath != "/v1/models" {
		t.Errorf("upstream got auth=%q path=%q", gotAuth, gotPath)
	}
	auditPath := filepath.Join(hostSession.Dir, "proxy.jsonl")
	var auditRaw []byte
	deadline := time.Now().Add(2 * time.Second)
	for {
		auditRaw, _ = os.ReadFile(auditPath)
		text := string(auditRaw)
		if strings.Contains(text, `"provider":"p1"`) && strings.Contains(text, `"status":200`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit log = %q", auditRaw)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(string(auditRaw), "real-key-123") || strings.Contains(string(auditRaw), session.env["OCJAIL_PROXY_TOKEN_P1"]) {
		t.Errorf("audit log leaked secret/token: %s", auditRaw)
	}
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	n := 0
	if s == "" {
		t.Fatal("empty port")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			t.Fatalf("invalid port %q", s)
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func TestRandomName(t *testing.T) {
	name, err := randomName()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(name, "ocjail-") || len(name) != len("ocjail-")+8 {
		t.Errorf("name = %q", name)
	}
	other, _ := randomName()
	if name == other {
		t.Error("random names must differ")
	}
}
