// Package app implements apply, uninstall, OpenCode download and image/preload operations.
package app

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"

	"ocjail/internal/config"
	"ocjail/internal/image"
	"ocjail/internal/opencodecfg"
	"ocjail/internal/sandbox"
)

func formatLimitDuration(seconds int) string {
	if seconds <= 0 {
		return "unlimited"
	}
	switch {
	case seconds%3600 == 0:
		return fmt.Sprintf("%dh", seconds/3600)
	case seconds%60 == 0:
		return fmt.Sprintf("%dm", seconds/60)
	default:
		return fmt.Sprintf("%ds", seconds)
	}
}

func formatLimitBytes(bytes int64) string {
	if bytes <= 0 {
		return "unlimited"
	}
	switch {
	case bytes%(1<<20) == 0:
		return fmt.Sprintf("%dMiB", bytes/(1<<20))
	case bytes%(1<<10) == 0:
		return fmt.Sprintf("%dKiB", bytes/(1<<10))
	default:
		return fmt.Sprintf("%dB", bytes)
	}
}

func formatLimitCount(n int) string {
	if n <= 0 {
		return "unlimited"
	}
	return fmt.Sprintf("%d", n)
}

func printSummary(w io.Writer, cfg *config.Config) {
	fmt.Fprintf(w, "[sessions] %s\n", cfg.Sandbox.SessionsDir)
	fmt.Fprintf(w, "[endpoint] CA: %s\n", cfg.Endpoint.CACert)
	binaryDisplay := "(поиск в PATH / ~/.opencode/bin)"
	if cfg.OpenCode.BinaryURL != "" {
		binaryDisplay = cfg.OpenCode.BinaryURL
	} else if cfg.OpenCode.Binary != "" {
		binaryDisplay = cfg.OpenCode.Binary
	}
	fmt.Fprintf(w, "[opencode] binary: %s\n", binaryDisplay)
	fmt.Fprintf(w, "[opencode] config_dir: %s -> /root/.config/opencode\n", cfg.OpenCode.ConfigDir)
	for _, mount := range cfg.Mounts {
		attrs := "ro"
		if !mount.Readonly {
			attrs = "rw"
		}
		fmt.Fprintf(w, "[mount] %s -> %s (%s)\n", mount.Source, mount.Target, attrs)
	}
	fmt.Fprintf(w, "[image] base: %s\n", config.BaseImage)
	fmt.Fprintf(w, "[image] apt-пакеты: %s\n", strings.Join(cfg.Image.AptPackages, ", "))
	uvDisplay := "(нет)"
	if len(cfg.Image.UVPackages) > 0 {
		uvDisplay = strings.Join(cfg.Image.UVPackages, ", ")
	}
	fmt.Fprintf(w, "[image] uv-пакеты: %s\n", uvDisplay)
	pnpmDisplay := "(нет)"
	if len(cfg.Image.PNPMPackages) > 0 {
		pnpmDisplay = strings.Join(cfg.Image.PNPMPackages, ", ")
	}
	fmt.Fprintf(w, "[image] pnpm-пакеты: %s\n", pnpmDisplay)
	fmt.Fprintf(w, "[state] endpoint: %s\n", cfg.Endpoint.URL)
	if cfg.Proxy.Enabled {
		fmt.Fprintf(
			w, "[proxy] включён: allow_paths=%s, body=%s, rpm=%d, total=%s, concurrent=%d, timeout=%ds\n",
			strings.Join(cfg.Proxy.AllowPaths, ","),
			formatLimitBytes(cfg.Proxy.MaxBodyBytes),
			cfg.Proxy.MaxRequestsPerMinute,
			formatLimitCount(cfg.Proxy.MaxRequestsTotal),
			cfg.Proxy.MaxConcurrent,
			cfg.Proxy.UpstreamTimeoutSec,
		)
	} else {
		fmt.Fprintln(w, "[proxy] выключен (config_dir копируется в VM как есть)")
	}
	networkDisplay := "unlimited"
	if cfg.Limits.MaxNetworkMbps > 0 {
		networkDisplay = fmt.Sprintf("%dMbps", cfg.Limits.MaxNetworkMbps)
	}
	fmt.Fprintf(
		w, "[limits] duration=%s, output=%s, tcp=%s, network=%s\n",
		formatLimitDuration(cfg.Limits.MaxDurationSec),
		formatLimitBytes(cfg.Limits.MaxOutputBytes),
		formatLimitCount(cfg.Limits.MaxTCPConnections),
		networkDisplay,
	)
}

// buildReasons explains why the microVM image must be (re)built.
func buildReasons(
	rebuild, refreshImages, imageExists bool,
	meta *config.AppliedMeta,
	opencodeSHA, imageSpecSHA, imageTag string,
) []string {
	var reasons []string
	if rebuild {
		reasons = append(reasons, "--rebuild")
	}
	if refreshImages {
		reasons = append(reasons, "--refresh-images")
	}
	if !imageExists {
		reasons = append(reasons, "образ отсутствует в microsandbox")
	}
	if meta == nil {
		reasons = append(reasons, "состояние ещё не применялось")
		return reasons
	}
	if meta.OpencodeSHA256 != opencodeSHA {
		reasons = append(reasons, "бинарь OpenCode изменился")
	}
	if meta.Image != imageTag {
		reasons = append(reasons, "изменился тег образа")
	}
	if meta.ImageSpecSHA256 != imageSpecSHA {
		reasons = append(reasons, "изменились [image] apt_packages/uv_packages/pnpm_packages или builder/guest helper")
	}
	return reasons
}

// ApplyConfig applies ocjail.toml: state, OpenCode, image build if needed, preload images.
func ApplyConfig(ctx context.Context, cfg *config.Config, rebuild, refreshImages bool) error {
	if err := CheckVirtualization(); err != nil {
		return err
	}
	if err := config.ValidateHostPaths(cfg); err != nil {
		return err
	}
	if cfg.Proxy.Enabled {
		// Fail before any heavy work if OpenCode config/key resolution for the
		// auth proxy is broken. Prepare has no side effects on host files.
		if _, err := opencodecfg.Prepare(cfg); err != nil {
			return config.Errorf("проверка auth-прокси не пройдена: %v", err)
		}
	}
	if err := sandbox.SetupRuntime(ctx); err != nil {
		return err
	}
	if err := EnsureSessionsDir(cfg); err != nil {
		return err
	}
	opencodeBin, cleanupOpenCode, err := FindOpenCodeBinary(ctx, cfg)
	if err != nil {
		return err
	}
	defer cleanupOpenCode()

	guestBin, err := guestBinaryForHost()
	if err != nil {
		return err
	}
	buildScript, err := image.RenderBuildScript(cfg)
	if err != nil {
		return config.Errorf("не удалось сгенерировать скрипт сборки образа: %v", err)
	}
	imageSpecSHA, err := image.ImageSpecSHA256(cfg, guestBin)
	if err != nil {
		return config.Errorf("не удалось вычислить хэш спецификации образа: %v", err)
	}
	opencodeSHA, err := FileSHA256(opencodeBin)
	if err != nil {
		return config.Errorf("не удалось вычислить SHA-256 OpenCode: %v", err)
	}
	meta := config.ReadAppliedMeta(cfg)
	imageExists := false
	if _, getErr := microsandbox.Image.Get(ctx, cfg.Sandbox.Image); getErr == nil {
		imageExists = true
	}

	if reasons := buildReasons(rebuild, refreshImages, imageExists, meta, opencodeSHA, imageSpecSHA, cfg.Sandbox.Image); len(reasons) > 0 {
		fmt.Printf("[image] сборка нужна: %s\n", strings.Join(reasons, ", "))
		if err := BuildImage(ctx, cfg, opencodeBin, guestBin, buildScript, refreshImages); err != nil {
			return err
		}
	} else {
		fmt.Printf("[image] %s уже актуален (OpenCode и [image] не менялись)\n", cfg.Sandbox.Image)
	}

	if err := config.WriteAppliedMeta(cfg, opencodeSHA, imageSpecSHA); err != nil {
		return err
	}
	printSummary(os.Stdout, cfg)
	fmt.Println("[done] применено. Проверка: ocjail doctor; запуск: ocjail")
	return nil
}

// UninstallConfig removes the local microsandbox image. The sessions directory
// contains only textual history and is intentionally preserved.
func UninstallConfig(ctx context.Context, cfg *config.Config) error {
	if sandbox.RuntimeReady() {
		if err := microsandbox.Image.Remove(ctx, cfg.Sandbox.Image, true); err != nil {
			fmt.Printf("Предупреждение: не удалось удалить образ %s: %v\n", cfg.Sandbox.Image, err)
		} else {
			fmt.Printf("Локальный образ %s удалён из microsandbox\n", cfg.Sandbox.Image)
		}
	}
	fmt.Printf("Сессии сохранены: %s\n", cfg.Sandbox.SessionsDir)
	fmt.Printf("Файл конфига %s не удалялся.\n", cfg.Source)
	fmt.Println("Бинарник ocjail не удалялся.")
	return nil
}
