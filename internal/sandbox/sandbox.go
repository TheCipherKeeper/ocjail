// Package sandbox orchestrates microsandbox microVMs for ocjail.
package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"

	"ocjail/internal/assets"
	"ocjail/internal/config"
	"ocjail/internal/image"
)

// RuntimeReady reports whether the msb/libkrunfw runtime pair is installed.
func RuntimeReady() bool {
	return microsandbox.IsRuntimeInstalled(microsandbox.RuntimeConfig{})
}

// SetupRuntime ensures the pinned microsandbox runtime is installed.
func SetupRuntime(ctx context.Context) error {
	if _, err := microsandbox.EnsureRuntime(ctx, microsandbox.RuntimeConfig{}, microsandbox.InstallOptions{}); err != nil {
		return config.Errorf("не удалось подготовить runtime microsandbox: %v", err)
	}
	return nil
}

// Destination converts a config host pattern to a microsandbox policy destination.
func Destination(host string) string {
	if strings.HasPrefix(host, "*.") {
		return "." + host[2:]
	}
	// IP literals and plain domains use the same literal spelling in PolicyRule.Destination.
	return host
}

// BuildNetwork builds a default-deny network with one TCP rule for the model,
// optional extra_allow rules, and DNS only when a domain/wildcard rule exists.
func BuildNetwork(cfg *config.Config) *microsandbox.NetworkConfig {
	rules := []microsandbox.PolicyRule{
		{
			Action:      microsandbox.PolicyActionAllow,
			Direction:   microsandbox.PolicyDirectionEgress,
			Destination: Destination(cfg.Endpoint.Host),
			Protocol:    microsandbox.PolicyProtocolTCP,
			Port:        strconv.Itoa(cfg.Endpoint.Port),
		},
	}
	for _, extra := range cfg.Network.ExtraAllow {
		rules = append(rules, microsandbox.PolicyRule{
			Action:      microsandbox.PolicyActionAllow,
			Direction:   microsandbox.PolicyDirectionEgress,
			Destination: Destination(extra.Host),
			Protocol:    microsandbox.PolicyProtocolTCP,
			Port:        strconv.Itoa(extra.Port),
		})
	}
	if cfg.Network.AllowDNS() || !config.IsIPLiteral(cfg.Endpoint.Host) {
		rules = append(rules, microsandbox.Rule.AllowDNS())
	}
	return applyNetworkLimits(cfg, &microsandbox.NetworkConfig{
		Rules:          rules,
		DefaultEgress:  microsandbox.PolicyActionDeny,
		DefaultIngress: microsandbox.PolicyActionDeny,
		DisableStrict:  !cfg.Network.Strict,
	})
}

// applyNetworkLimits adds optional TCP connection and bandwidth caps from
// [limits] to a runtime VM network policy (not used for the trusted builder).
func applyNetworkLimits(cfg *config.Config, netCfg *microsandbox.NetworkConfig) *microsandbox.NetworkConfig {
	if netCfg == nil {
		return nil
	}
	if cfg.Limits.MaxTCPConnections > 0 {
		limit := uint(cfg.Limits.MaxTCPConnections)
		netCfg.MaxTCPConnections = &limit
	}
	if cfg.Limits.MaxNetworkMbps > 0 {
		// 1 Mbit/s = 125000 bytes/s. Token bucket size = one second of traffic.
		bytesPerSecond := uint64(cfg.Limits.MaxNetworkMbps) * 125000
		bucket := func() *microsandbox.RateLimiterConfig {
			return &microsandbox.RateLimiterConfig{
				Bandwidth: &microsandbox.TokenBucketConfig{
					Size:       bytesPerSecond,
					RefillTime: time.Second,
				},
			}
		}
		netCfg.RateLimiter = &microsandbox.NetworkRateLimiterConfig{
			Egress:  bucket(),
			Ingress: bucket(),
		}
	}
	return netCfg
}

// runtimeMaxDuration returns [limits].max_duration as a Duration (0 = unlimited).
func runtimeMaxDuration(cfg *config.Config) time.Duration {
	if cfg.Limits.MaxDurationSec <= 0 {
		return 0
	}
	return time.Duration(cfg.Limits.MaxDurationSec) * time.Second
}

// BuildProxyNetwork builds the runtime VM policy when the host auth proxy is
// enabled: no direct endpoint rule, only DNS (for host.microsandbox.internal and
// optional extra_allow domains), the host proxy port, and explicit extra_allow.
func BuildProxyNetwork(cfg *config.Config, proxyPort int) *microsandbox.NetworkConfig {
	rules := []microsandbox.PolicyRule{
		microsandbox.Rule.AllowDNS(),
		{
			Action:      microsandbox.PolicyActionAllow,
			Direction:   microsandbox.PolicyDirectionEgress,
			Destination: "host",
			Protocol:    microsandbox.PolicyProtocolTCP,
			Port:        strconv.Itoa(proxyPort),
		},
	}
	for _, extra := range cfg.Network.ExtraAllow {
		rules = append(rules, microsandbox.PolicyRule{
			Action:      microsandbox.PolicyActionAllow,
			Direction:   microsandbox.PolicyDirectionEgress,
			Destination: Destination(extra.Host),
			Protocol:    microsandbox.PolicyProtocolTCP,
			Port:        strconv.Itoa(extra.Port),
		})
	}
	return applyNetworkLimits(cfg, &microsandbox.NetworkConfig{
		Rules:          rules,
		DefaultEgress:  microsandbox.PolicyActionDeny,
		DefaultIngress: microsandbox.PolicyActionDeny,
		DisableStrict:  !cfg.Network.Strict,
	})
}

func guestEnv(cfg *config.Config) map[string]string {
	term := os.Getenv("TERM")
	if term == "" {
		term = "xterm-256color"
	}
	env := map[string]string{
		"HOME":                        config.GuestHome,
		"PATH":                        "/usr/local/share/pnpm/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"PNPM_HOME":                   "/usr/local/share/pnpm",
		"LANG":                        "C.UTF-8",
		"TERM":                        term,
		"OPENCODE_DISABLE_AUTOUPDATE": "1",
		"OCJAIL_MODEL_URL":            cfg.Endpoint.URL,
	}
	if cfg.Docker.Disabled {
		env["OCJAIL_DISABLE_DOCKER"] = "1"
	}
	if cfg.Endpoint.NeedsCA() {
		env["NODE_EXTRA_CA_CERTS"] = config.GuestCAPath
	}
	return env
}

func randomNameWithPrefix(prefix string) (string, error) {
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

func randomName() (string, error) {
	return randomNameWithPrefix("ocjail-")
}

func setQuota[T ~uint32 | ~uint64 | ~uint | ~int | ~int64](dst *T, value uint32) {
	*dst = T(value)
}

func createVM(
	ctx context.Context,
	cfg *config.Config,
	env map[string]string,
	guestConfigDir, guestStateDir string,
	network *microsandbox.NetworkConfig,
) (*microsandbox.Sandbox, error) {
	if guestConfigDir == "" {
		guestConfigDir = cfg.OpenCode.ConfigDir
	}
	if guestStateDir == "" {
		return nil, config.Errorf("не задан каталог текстовых данных сессии")
	}
	if network == nil {
		network = BuildNetwork(cfg)
	}
	name, err := randomName()
	if err != nil {
		return nil, config.Errorf("не удалось сгенерировать имя microVM: %v", err)
	}
	mounts := map[string]microsandbox.MountConfig{
		config.GuestStateDir: microsandbox.Mount.Bind(guestStateDir, microsandbox.MountOptions{Readonly: true}),
		config.GuestOpenCodeSrcDir: microsandbox.Mount.Bind(guestConfigDir, microsandbox.MountOptions{
			Readonly: true,
		}),
	}
	var patches []microsandbox.PatchConfig
	mode := uint32(0o755)
	for _, mount := range cfg.Mounts {
		opts := microsandbox.MountOptions{Readonly: mount.Readonly}
		if !mount.Readonly {
			setQuota(&opts.QuotaMiB, cfg.Security.MountQuotaMiB)
		}
		mounts[mount.Target] = microsandbox.Mount.Bind(mount.Source, opts)
		// Make sure the guest mountpoint exists even if the image has no such directory.
		patches = append(patches, microsandbox.Patch.Mkdir(mount.Target, microsandbox.PatchOptions{Mode: &mode}))
	}
	opts := []microsandbox.SandboxOption{
		microsandbox.WithImage(cfg.Sandbox.Image),
		microsandbox.WithRootDisk(microsandbox.RootDisk.Managed(uint32(cfg.Sandbox.RootDiskMiB))),
		microsandbox.WithCPUs(uint8(cfg.Sandbox.CPUs)),
		microsandbox.WithMemory(uint32(cfg.Sandbox.MemoryMiB)),
		microsandbox.WithMounts(mounts),
		microsandbox.WithNetwork(network),
		microsandbox.WithPullPolicy(microsandbox.PullPolicyNever),
		microsandbox.WithEnv(env),
		microsandbox.WithWorkdir(config.GuestProjectDir),
		microsandbox.WithEphemeral(true),
	}
	if len(patches) > 0 {
		opts = append(opts, microsandbox.WithPatches(patches...))
	}
	if maxDuration := runtimeMaxDuration(cfg); maxDuration > 0 {
		opts = append(opts, microsandbox.WithMaxDuration(maxDuration))
	}
	sb, err := microsandbox.CreateSandbox(ctx, name, opts...)
	if err != nil {
		return nil, config.Errorf(
			"не удалось создать microVM (образ %q; если его нет — выполни ocjail apply --rebuild): %v",
			cfg.Sandbox.Image, err,
		)
	}
	return sb, nil
}

func cleanupVM(sb *microsandbox.Sandbox) {
	stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := sb.Stop(stopCtx); err != nil {
		killCtx, killCancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = sb.Kill(killCtx)
		killCancel()
	}
	_ = sb.Close()
}

func prepareTimeout(cfg *config.Config) time.Duration {
	// Guest waits for dockerd and then allows 30 minutes per archive.
	return 10*time.Minute + time.Duration(len(cfg.Docker.Preload))*30*time.Minute
}

func prepareVM(ctx context.Context, cfg *config.Config, sb *microsandbox.Sandbox) error {
	if len(cfg.Docker.Preload) > 0 {
		fmt.Printf(
			"[vm] подготовка microVM: dockerd + загрузка preload-образов (%d)...\n",
			len(cfg.Docker.Preload),
		)
	}
	out, err := sb.Exec(ctx, "/usr/local/bin/ocjail-prepare", nil, microsandbox.WithExecTimeout(prepareTimeout(cfg)))
	if err != nil {
		return config.Errorf("подготовка microVM (dockerd) не удалась: %v", err)
	}
	if !out.Success() {
		detail := strings.TrimSpace(out.Stderr())
		if detail == "" {
			detail = strings.TrimSpace(out.Stdout())
		}
		if detail == "" {
			detail = fmt.Sprintf("exit code %d", out.ExitCode())
		}
		return config.Errorf("подготовка microVM (dockerd) не удалась: %s", detail)
	}
	return nil
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func checkGeneration(cfg *config.Config) error {
	if err := config.EnsureApplied(cfg); err != nil {
		return err
	}
	guest, err := assets.GuestBinary(runtime.GOARCH)
	if err != nil {
		return err
	}
	spec, err := image.ImageSpecSHA256(cfg, guest)
	if err != nil {
		return err
	}
	if current := config.ReadAppliedMeta(cfg); current == nil || current.ImageSpecSHA256 != spec {
		return config.Errorf("изменился формат образа или гостевой helper, выполните ocjail apply")
	}
	return nil
}

// RunOpenCode starts an ephemeral microVM and runs OpenCode attached or collected.
func RunOpenCode(ctx context.Context, cfg *config.Config, opencodeArgs []string) (code int, err error) {
	if !RuntimeReady() {
		return 1, config.Errorf("runtime microsandbox не установлен. Выполни: ocjail apply")
	}
	if err := cfg.CheckTrust(); err != nil {
		return 1, err
	}
	lock, err := cfg.Lock(true)
	if err != nil {
		return 1, err
	}
	defer lock.Close()
	if err := checkGeneration(cfg); err != nil {
		return 1, err
	}
	hostSession, err := startSession(cfg, "opencode")
	if err != nil {
		return 1, err
	}
	defer func() { hostSession.finish(code, err) }()
	ctx, stopWatching := hostSession.watchStop(ctx)
	defer stopWatching()
	if cfg.Security.WorkspaceCopy {
		cfg, err = hostSession.copyWorkspace(ctx)
		if err != nil {
			return 1, err
		}
		fmt.Fprintf(os.Stderr, "[workspace] %s (ocjail diff %s)\n", hostSession.model.Workspace, hostSession.ID)
	}
	session, err := prepareSession(cfg, hostSession)
	if err != nil {
		return 1, err
	}
	defer session.cleanup()
	env := session.env
	sb, err := createVM(ctx, cfg, env, session.guestConfigDir, hostSession.guestDir(), session.network)
	if err != nil {
		return 1, err
	}
	defer cleanupVM(sb)
	if err := prepareVM(ctx, cfg, sb); err != nil {
		return 1, err
	}
	if isTerminal(os.Stdin) && isTerminal(os.Stdout) {
		code, err := sb.AttachWith(
			ctx,
			"/usr/local/bin/opencode",
			opencodeArgs,
			microsandbox.WithAttachCwd(config.GuestProjectDir),
			microsandbox.WithAttachEnv(env),
		)
		if err != nil {
			return 1, config.Errorf("не удалось запустить OpenCode в microVM: %v", err)
		}
		return code, nil
	}
	code, err = streamExec(
		ctx, sb, "/usr/local/bin/opencode", opencodeArgs, os.Stdout, os.Stderr,
		cfg.Limits.MaxOutputBytes,
		microsandbox.WithExecCwd(config.GuestProjectDir),
		microsandbox.WithExecEnv(env),
	)
	if err != nil {
		if errors.Is(err, ErrOutputLimit) {
			return 1, config.Errorf(
				"вывод OpenCode превысил лимит [limits].max_output_bytes (%d байт); процесс остановлен",
				cfg.Limits.MaxOutputBytes,
			)
		}
		return 1, config.Errorf("не удалось запустить OpenCode в microVM: %v", err)
	}
	return code, nil
}

// RunDoctor starts an ephemeral microVM and runs the guest doctor helper.
func RunDoctor(ctx context.Context, cfg *config.Config) (code int, err error) {
	if !RuntimeReady() {
		return 1, config.Errorf("runtime microsandbox не установлен. Выполни: ocjail apply")
	}
	if err := cfg.CheckTrust(); err != nil {
		return 1, err
	}
	lock, err := cfg.Lock(true)
	if err != nil {
		return 1, err
	}
	defer lock.Close()
	if err := checkGeneration(cfg); err != nil {
		return 1, err
	}
	hostSession, err := startSession(cfg, "doctor")
	if err != nil {
		return 1, err
	}
	defer func() { hostSession.finish(code, err) }()
	ctx, stopWatching := hostSession.watchStop(ctx)
	defer stopWatching()
	session, err := prepareSession(cfg, hostSession)
	if err != nil {
		return 1, err
	}
	defer session.cleanup()
	env := session.env
	hostHome, _ := os.UserHomeDir()
	env["OCJAIL_HOST_HOME"] = hostHome
	for _, mount := range cfg.Mounts {
		if mount.Target == config.GuestProjectDir && mount.Readonly {
			env["OCJAIL_WORKSPACE_READONLY"] = "1"
		}
	}
	if cfg.Proxy.Enabled || cfg.Network.AllowDNS() || !config.IsIPLiteral(cfg.Endpoint.Host) {
		env["OCJAIL_ALLOW_DNS"] = "1"
	} else {
		env["OCJAIL_ALLOW_DNS"] = "0"
	}
	if !cfg.Endpoint.NeedsCA() {
		env["OCJAIL_TLS_INSECURE"] = "1"
	}
	sb, err := createVM(ctx, cfg, env, session.guestConfigDir, hostSession.guestDir(), session.network)
	if err != nil {
		return 1, err
	}
	defer cleanupVM(sb)
	if err := prepareVM(ctx, cfg, sb); err != nil {
		return 1, err
	}
	code, err = streamExec(
		ctx, sb, "/usr/local/bin/ocjail-doctor", nil, os.Stdout, os.Stderr, 0,
		// Doctor runs several sequential network probes; 180s avoids cutting it
		// off when many blocked destinations hit their individual timeouts.
		microsandbox.WithExecTimeout(180*time.Second),
		microsandbox.WithExecCwd(config.GuestProjectDir),
		microsandbox.WithExecEnv(env),
	)
	if err != nil {
		return 1, config.Errorf("не удалось выполнить диагностику в microVM: %v", err)
	}
	return code, nil
}
