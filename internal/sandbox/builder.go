package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"

	"ocjail/internal/config"
	"ocjail/internal/fsutil"
)

const (
	// BuilderMountDir is where the host build directory is bind-mounted in the builder VM.
	BuilderMountDir = config.GuestBuilderMountDir
	// BuilderCacheDir is the persistent host cache for apt/uv/pnpm/npm/NuGet/tool archives.
	BuilderCacheDir = "/opt/ocjail-cache"
	// BuilderPreloadCacheDir is the read-only bind mount of cached preload Docker tarballs.
	BuilderPreloadCacheDir = "/opt/ocjail-preloads-cache"
	// mountWriteQuotaMiB overrides microsandbox's protective 4 GiB default
	// write quota for writable bind mounts. Large rootfs exports and package
	// caches exceed 4 GiB and would otherwise fail with ENOSPC ("Wrote only
	// N of 10240 bytes") even when the host filesystem has plenty of space.
	mountWriteQuotaMiB = 1024 * 1024 // 1 TiB, effectively unlimited
)

const (
	builderMinCPUs        = 2
	builderMinMemoryMiB   = 2048
	builderMinRootDiskMiB = 20480
	builderScriptTimeout  = time.Hour
)

// builderResources clamps the builder VM resources to safe minimums so package
// installation succeeds even if [sandbox] requests a tiny runtime VM.
func builderResources(cfg *config.Config) (cpus, memoryMiB, rootDiskMiB int) {
	cpus = cfg.Sandbox.CPUs
	if cpus < builderMinCPUs {
		cpus = builderMinCPUs
	}
	if cpus > 255 {
		cpus = 255
	}
	memoryMiB = cfg.Sandbox.MemoryMiB
	if memoryMiB < builderMinMemoryMiB {
		memoryMiB = builderMinMemoryMiB
	}
	rootDiskMiB = cfg.Sandbox.RootDiskMiB
	if rootDiskMiB < builderMinRootDiskMiB {
		rootDiskMiB = builderMinRootDiskMiB
	}
	return cpus, memoryMiB, rootDiskMiB
}

// BuilderNetwork returns the egress policy for the throwaway builder VM: DNS
// plus public HTTP/HTTPS only. The builder cannot reach localhost, the host,
// private LAN segments or arbitrary ports; ingress is denied.
func BuilderNetwork() *microsandbox.NetworkConfig {
	return &microsandbox.NetworkConfig{
		Rules: []microsandbox.PolicyRule{
			microsandbox.Rule.AllowDNS(),
			{
				Action:      microsandbox.PolicyActionAllow,
				Direction:   microsandbox.PolicyDirectionEgress,
				Destination: "public",
				Protocol:    microsandbox.PolicyProtocolTCP,
				Port:        "80",
			},
			{
				Action:      microsandbox.PolicyActionAllow,
				Direction:   microsandbox.PolicyDirectionEgress,
				Destination: "public",
				Protocol:    microsandbox.PolicyProtocolTCP,
				Port:        "443",
			},
		},
		DefaultEgress:  microsandbox.PolicyActionDeny,
		DefaultIngress: microsandbox.PolicyActionDeny,
	}
}

type builderExecResult struct {
	code int
	err  error
}

func builderExecError(result builderExecResult) error {
	if result.err != nil {
		return config.Errorf("сборка образа в builder microVM не удалась: %v", result.err)
	}
	if result.code != 0 {
		return config.Errorf(
			"сборка образа в builder microVM завершилась с кодом %d; если в логе «No space left on device» — не хватает места на хосте (кэш/сборка: %s, перенести кэш: OCJAIL_CACHE_DIR)",
			result.code, config.CacheDir(),
		)
	}
	return nil
}

// RunImageBuilder boots a throwaway microVM from baseImageRef, executes script
// (which installs packages/tools and writes /opt/ocjail-build/rootfs.tar.gz),
// then stops it. preparePreloads is called on the host only after the builder
// script has signalled successful apt/tool setup via .setup-ok; its downloaded
// files are picked up by the still-running builder after .preloads-ready, so
// apt/tool failures happen before large preload image downloads.
func RunImageBuilder(
	ctx context.Context,
	cfg *config.Config,
	baseImageRef, hostBuildDir, script, hostPreloadCacheDir string,
	preparePreloads func(context.Context) error,
) error {
	name, err := randomNameWithPrefix("ocjail-build-")
	if err != nil {
		return config.Errorf("не удалось сгенерировать имя builder microVM: %v", err)
	}
	if err := fsutil.EnsureSubdirectory(config.CacheDir(), 0o700, "builder"); err != nil {
		return config.Errorf("не удалось подготовить кэш builder %s: %v", config.CacheDir(), err)
	}
	builderCacheDir := filepath.Join(config.CacheDir(), "builder")
	if hostPreloadCacheDir == "" {
		hostPreloadCacheDir = filepath.Join(config.CacheDir(), "preloads")
		if err := fsutil.EnsureSubdirectory(config.CacheDir(), 0o700, "preloads"); err != nil {
			return config.Errorf("не удалось подготовить кэш preload-образов %s: %v", config.CacheDir(), err)
		}
	}
	cpus, memory, disk := builderResources(cfg)
	mode := uint32(0o755)
	mounts := map[string]microsandbox.MountConfig{
		BuilderMountDir: microsandbox.Mount.Bind(hostBuildDir, microsandbox.MountOptions{
			Readonly: false,
			QuotaMiB: mountWriteQuotaMiB,
		}),
		BuilderCacheDir: microsandbox.Mount.Bind(builderCacheDir, microsandbox.MountOptions{
			Readonly: false,
			QuotaMiB: mountWriteQuotaMiB,
		}),
		BuilderPreloadCacheDir: microsandbox.Mount.Bind(hostPreloadCacheDir, microsandbox.MountOptions{Readonly: true}),
	}
	env := map[string]string{
		"HOME":            config.GuestHome,
		"PATH":            "/usr/local/share/pnpm/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"PNPM_HOME":       "/usr/local/share/pnpm",
		"LANG":            "C.UTF-8",
		"DEBIAN_FRONTEND": "noninteractive",
	}
	// The builder needs public HTTP/HTTPS + DNS for apt/pip, but nothing else:
	// no host/private network, no arbitrary ports, ingress denied.
	network := BuilderNetwork()
	opts := []microsandbox.SandboxOption{
		microsandbox.WithImage(baseImageRef),
		microsandbox.WithRootDisk(microsandbox.RootDisk.Managed(uint32(disk))),
		microsandbox.WithCPUs(uint8(cpus)),
		microsandbox.WithMemory(uint32(memory)),
		microsandbox.WithMounts(mounts),
		microsandbox.WithPatches(
			microsandbox.Patch.Mkdir(BuilderMountDir, microsandbox.PatchOptions{Mode: &mode}),
			microsandbox.Patch.Mkdir(BuilderCacheDir, microsandbox.PatchOptions{Mode: &mode}),
			microsandbox.Patch.Mkdir(BuilderPreloadCacheDir, microsandbox.PatchOptions{Mode: &mode}),
		),
		microsandbox.WithNetwork(network),
		microsandbox.WithPullPolicy(microsandbox.PullPolicyNever),
		microsandbox.WithEnv(env),
		microsandbox.WithWorkdir("/"),
		microsandbox.WithEphemeral(true),
	}
	setupMarker := filepath.Join(hostBuildDir, ".setup-ok")
	readyMarker := filepath.Join(hostBuildDir, ".preloads-ready")
	_ = os.Remove(setupMarker)
	_ = os.Remove(readyMarker)
	sb, err := microsandbox.CreateSandbox(ctx, name, opts...)
	if err != nil {
		return config.Errorf("не удалось создать builder microVM для сборки образа: %v", err)
	}
	defer cleanupVM(sb)

	execDone := make(chan builderExecResult, 1)
	go func() {
		code, runErr := streamExec(
			ctx, sb, "/bin/sh", []string{"-ec", script}, os.Stdout, os.Stderr, 0,
			microsandbox.WithExecTimeout(builderScriptTimeout),
			microsandbox.WithExecCwd("/"),
			microsandbox.WithExecEnv(env),
		)
		execDone <- builderExecResult{code: code, err: runErr}
	}()

	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case result := <-execDone:
			return builderExecError(result)
		case <-ctx.Done():
			return config.Errorf("сборка образа в builder microVM прервана: %v", ctx.Err())
		case <-ticker.C:
			if _, statErr := os.Stat(setupMarker); statErr != nil {
				continue
			}
			if preparePreloads != nil {
				if preloadErr := preparePreloads(ctx); preloadErr != nil {
					return preloadErr
				}
			}
			if writeErr := os.WriteFile(readyMarker, []byte("ready\n"), 0o600); writeErr != nil {
				return config.Errorf("не удалось сообщить builder microVM о готовности preload-архивов: %v", writeErr)
			}
			select {
			case result := <-execDone:
				return builderExecError(result)
			case <-ctx.Done():
				return config.Errorf("сборка образа в builder microVM прервана: %v", ctx.Err())
			}
		}
	}
}
