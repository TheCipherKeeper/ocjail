// Command ocjail runs OpenCode inside an ephemeral microsandbox microVM.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"ocjail/internal/app"
	"ocjail/internal/config"
	"ocjail/internal/errs"
	"ocjail/internal/sandbox"
)

// Version is the ocjail-go release version (overridable with -ldflags "-X main.Version=...").
var Version = "0.17.4"

func helpText(version string) string {
	return fmt.Sprintf(`ocjail %s (Go) — OpenCode в microVM (microsandbox), декларативно через ./%s

Запуск OpenCode (аргументы передаются в opencode):
  ocjail                      TUI в микроVM
  ocjail run "..."            opencode run "..."
  ocjail models               opencode models

Управление конфигурацией:
  ocjail apply [--rebuild] [--refresh-images]
                                 применить ./%s: собрать образ из [image]
                                 (apt_packages/uv_packages/pnpm_packages; uv,
                                 Node.js LTS, pnpm, glab и preload-образы запекаются в образ)
  ocjail doctor               проверки внутри microVM (Docker, preload, tcpdump, сеть, модель)
  ocjail uninstall            удалить локальный образ и состояние

Конфиг ищется только как ./%s в текущем рабочем каталоге.
Docker/Podman на хосте не нужны: образ собирается во временной builder microVM,
preload-образы тянутся через go-containerregistry.
Auth-прокси (ключи на хосте, сессионные токены в VM) включается любой настройкой
в секции [proxy]; отсутствующая или пустая [proxy] = прямой режим.
Лимиты: [limits] (max_duration, max_output_bytes, max_tcp_connections, max_network_mbps,
max_audit_logs) и лимиты [proxy].
Каталоги хоста монтируются только явными [[mounts]]; OpenCode config_dir из [opencode]
копируется в /root/.config/opencode внутри microVM. OpenCode стартует в /workspace.
`, version, config.ConfigFilename, config.ConfigFilename, config.ConfigFilename)
}

func withSignals() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func loadConfigFromCWD() (*config.Config, error) {
	path, err := config.FindConfig()
	if err != nil {
		return nil, err
	}
	return config.LoadConfig(path)
}

// runner holds CLI dependencies so command dispatch can be tested without KVM,
// a real microVM runtime or filesystem side effects.
type runner struct {
	stdout              io.Writer
	stderr              io.Writer
	loadConfig          func() (*config.Config, error)
	checkVirtualization func() error
	applyConfig         func(ctx context.Context, cfg *config.Config, rebuild, refreshImages bool) error
	runDoctor           func(ctx context.Context, cfg *config.Config) (int, error)
	runOpenCode         func(ctx context.Context, cfg *config.Config, args []string) (int, error)
	uninstallConfig     func(ctx context.Context, cfg *config.Config) error
}

func newDefaultRunner() *runner {
	return &runner{
		stdout:              os.Stdout,
		stderr:              os.Stderr,
		loadConfig:          loadConfigFromCWD,
		checkVirtualization: app.CheckVirtualization,
		applyConfig:         app.ApplyConfig,
		runDoctor:           sandbox.RunDoctor,
		runOpenCode:         sandbox.RunOpenCode,
		uninstallConfig:     app.UninstallConfig,
	}
}

func (r *runner) reportError(err error) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, context.Canceled) {
		return 130
	}
	if errs.IsUser(err) {
		fmt.Fprintf(r.stderr, "ocjail: %v\n", err)
		return 1
	}
	fmt.Fprintf(r.stderr, "ocjail: неожиданная ошибка: %v\n", err)
	return 1
}

func (r *runner) cmdApply(args []string) int {
	fs := flag.NewFlagSet("ocjail apply", flag.ContinueOnError)
	fs.SetOutput(r.stderr)
	rebuild := fs.Bool("rebuild", false, "пересобрать OCI-образ принудительно")
	refreshImages := fs.Bool("refresh-images", false, "заново скачать на хост и сохранить образы из [docker].preload")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: ocjail apply [--rebuild] [--refresh-images]\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(r.stderr, "ocjail apply: лишние аргументы: %v\n", fs.Args())
		return 2
	}
	cfg, err := r.loadConfig()
	if err != nil {
		return r.reportError(err)
	}
	ctx, cancel := withSignals()
	defer cancel()
	return r.reportError(r.applyConfig(ctx, cfg, *rebuild, *refreshImages))
}

func (r *runner) noArgCommand(name string, args []string) (bool, int) {
	fs := flag.NewFlagSet("ocjail "+name, flag.ContinueOnError)
	fs.SetOutput(r.stderr)
	fs.Usage = func() { fmt.Fprintf(fs.Output(), "usage: ocjail %s\n", name) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return false, 0
		}
		return false, 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(r.stderr, "ocjail %s: лишние аргументы: %v\n", name, fs.Args())
		return false, 2
	}
	return true, 0
}

func (r *runner) cmdDoctor(args []string) int {
	if ok, code := r.noArgCommand("doctor", args); !ok {
		return code
	}
	cfg, err := r.loadConfig()
	if err != nil {
		return r.reportError(err)
	}
	if err := r.checkVirtualization(); err != nil {
		return r.reportError(err)
	}
	ctx, cancel := withSignals()
	defer cancel()
	code, err := r.runDoctor(ctx, cfg)
	if err != nil {
		return r.reportError(err)
	}
	return code
}

func (r *runner) cmdUninstall(args []string) int {
	if ok, code := r.noArgCommand("uninstall", args); !ok {
		return code
	}
	cfg, err := r.loadConfig()
	if err != nil {
		return r.reportError(err)
	}
	ctx, cancel := withSignals()
	defer cancel()
	return r.reportError(r.uninstallConfig(ctx, cfg))
}

func (r *runner) cmdRun(args []string) int {
	cfg, err := r.loadConfig()
	if err != nil {
		return r.reportError(err)
	}
	if err := r.checkVirtualization(); err != nil {
		return r.reportError(err)
	}
	ctx, cancel := withSignals()
	defer cancel()
	code, err := r.runOpenCode(ctx, cfg, args)
	if err != nil {
		return r.reportError(err)
	}
	return code
}

func (r *runner) run(raw []string) int {
	if len(raw) > 0 {
		switch raw[0] {
		case "-h", "--help", "help":
			fmt.Fprint(r.stdout, helpText(Version))
			return 0
		case "-V", "--version", "version":
			fmt.Fprintf(r.stdout, "ocjail %s\n", Version)
			return 0
		case "apply":
			return r.cmdApply(raw[1:])
		case "doctor":
			return r.cmdDoctor(raw[1:])
		case "uninstall":
			return r.cmdUninstall(raw[1:])
		}
	}
	return r.cmdRun(raw)
}

func main() {
	os.Exit(newDefaultRunner().run(os.Args[1:]))
}
