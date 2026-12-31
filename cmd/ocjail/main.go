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

// Version is the ocjail release version (overridable with -ldflags "-X main.Version=...").
var Version = "1.0.0-alpha.2"

func helpText(version string) string {
	return fmt.Sprintf(`ocjail %s — Run OpenCode in an ephemeral microVM using ./%s

  ocjail                         Start the interactive terminal
  ocjail run "..."               Run a prompt
  ocjail models                  List available models
  ocjail -- ARG...               Pass arguments directly to OpenCode

Project setup
  ocjail init                    Create a starter config without overwriting files
  ocjail validate [--json]       Check configuration and local dependencies
  ocjail plan [--json]           Show local changes without starting a VM
  ocjail trust                   Approve the reviewed configuration, paths and CA
  ocjail apply [--rebuild] [--refresh-images] [--write-lock | --locked]
  ocjail apply --dry-run         Preview local changes
  ocjail status [--json]         Show local project state
  ocjail doctor --host [--json]  Check virtualization without a project
  ocjail doctor                  Run checks inside the guest

Maintenance
  ocjail update [--base] [--images] [--opencode]
  ocjail rollback                Restore the previous image
  ocjail cache list [--json] | cache prune [--dry-run]
  ocjail sessions | logs ID | stop ID | repair | diff ID
  ocjail uninstall               Remove project images and applied state

No host Docker or Podman required. OpenCode starts in /workspace.
Only explicit [[mounts]] share host directories. The standard and strict
profiles keep provider keys on the host using the authentication proxy.
`, version, config.ConfigFilename)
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
	fmt.Fprintf(r.stderr, "ocjail: unexpected error: %v\n", err)
	return 1
}

func (r *runner) cmdApply(args []string) int {
	fs := flag.NewFlagSet("ocjail apply", flag.ContinueOnError)
	fs.SetOutput(r.stderr)
	rebuild := fs.Bool("rebuild", false, "force an OCI image rebuild")
	locked := fs.Bool("locked", false, "import the verified archive listed in ocjail.lock")
	writeLock := fs.Bool("write-lock", false, "save the image archive and write ocjail.lock")
	dryRun := fs.Bool("dry-run", false, "show the local plan without making changes")
	refreshImages := fs.Bool("refresh-images", false, "download the images in [docker].preload again")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: ocjail apply [--rebuild] [--refresh-images] [--locked | --write-lock] [--dry-run]\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(r.stderr, "ocjail apply: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *locked && (*writeLock || *rebuild || *refreshImages) {
		fmt.Fprintln(r.stderr, "--locked cannot be combined with a rebuild or refresh")
		return 2
	}
	cfg, err := r.loadConfig()
	if err != nil {
		return r.reportError(err)
	}
	if *dryRun {
		if *locked || *writeLock || *rebuild || *refreshImages {
			fmt.Fprintln(r.stderr, "use --dry-run on its own")
			return 2
		}
		data, err := app.Inspect(cfg)
		if err != nil {
			return r.reportError(err)
		}
		return r.report(data, false)
	}
	ctx, cancel := withSignals()
	defer cancel()
	if *locked || *writeLock {
		return r.reportError(app.Apply(ctx, cfg, app.ApplyOptions{
			Locked: *locked, WriteLock: *writeLock, Rebuild: *rebuild, RefreshImages: *refreshImages,
		}))
	}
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
		fmt.Fprintf(r.stderr, "ocjail %s: unexpected arguments: %v\n", name, fs.Args())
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
		case "--":
			return r.cmdRun(raw[1:])
		case "sessions", "logs", "stop", "repair", "diff":
			return r.cmdSession(raw[0], raw[1:])
		case "cache":
			return r.cmdCache(raw[1:])
		case "update":
			return r.cmdUpdate(raw[1:])
		case "trust":
			if ok, code := r.noArgCommand("trust", raw[1:]); !ok {
				return code
			}
			cfg, err := r.loadConfig()
			if err != nil {
				return r.reportError(err)
			}
			if err := cfg.Trust(); err != nil {
				return r.reportError(err)
			}
			fmt.Fprintln(r.stdout, "Trusted configuration", cfg.Source, cfg.RawSHA256)
			return 0
		case "init":
			return r.cmdInit(raw[1:])
		case "validate", "plan", "status":
			return r.cmdInspect(raw[0], raw[1:])
		case "rollback":
			return r.cmdRollback(raw[1:])
		case "apply":
			return r.cmdApply(raw[1:])
		case "doctor":
			if len(raw) > 1 && raw[1] == "--host" {
				return r.cmdInspect("doctor --host", raw[2:])
			}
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
