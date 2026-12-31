package image

import (
	"strings"
	"testing"

	"ocjail/internal/assets"
	"ocjail/internal/config"
)

func testConfig() *config.Config {
	return &config.Config{
		Image: config.ImageConfig{
			AptPackages:  []string{"docker.io", "tcpdump", "curl", "ca-certificates", "python3"},
			UVPackages:   []string{"poetry", "requests==2.32.3"},
			PNPMPackages: []string{"typescript", "@scope/tool@1.2.3"},
		},
	}
}

func TestRenderBuildScript(t *testing.T) {
	rendered, err := RenderBuildScript(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rendered, "{{") || strings.Contains(rendered, "}}") {
		t.Errorf("unresolved placeholders:\n%s", rendered)
	}
	if !strings.HasPrefix(rendered, "#!/bin/sh\nset -eu\n") {
		t.Errorf("script must be strict sh:\n%s", rendered)
	}
	if !strings.Contains(rendered, "apt-get -o Dir::State::lists=\"$CACHE_DIR/apt/lists\" install -y --no-install-recommends \\\n      'docker.io' \\\n") {
		t.Errorf("apt install block missing:\n%s", rendered)
	}
	// The last apt package line must NOT end with a backslash, otherwise the comment becomes an apt argument.
	if !strings.Contains(rendered, "      'python3'\n# Runtime shared libraries required by the official Node.js Linux binary.\napt-get -o Dir::State::lists=\"$CACHE_DIR/apt/lists\" install -y --no-install-recommends libatomic1 libstdc++6\n") {
		t.Errorf("last apt package line/baseline libs block must be clean:\n%s", rendered)
	}
	for _, needle := range []string{
		"installing uv (latest)",
		"UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh",
		"installing glab (latest release)",
		"releases/permalink/latest",
		"checksums.txt",
		"installing Node.js LTS (latest)",
		"https://nodejs.org/dist/index.json",
		"SHASUMS256.txt",
		"tar -xzf \"$NODE_ARCHIVE\" --strip-components=1 -C /usr/local",
		"installing pnpm (latest)",
		"npm install -g --no-audit --no-fund pnpm@latest",
		"rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx",
		"if command -v dotnet >/dev/null 2>&1; then",
		"DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet tool install --global PowerShell --version 7.4.22",
		"ln -sf /root/.dotnet/tools/pwsh /usr/local/bin/pwsh",
		"if command -v java >/dev/null 2>&1; then",
		"ghidra_11.4.2_PUBLIC_20250826.zip",
		"python3 -m zipfile -e \"$GHIDRA_ZIP\"",
		"exec /opt/ghidra/support/analyzeHeadless \"$@\"",
		"rm -f /etc/apt/apt.conf.d/docker-clean",
		"Dir::State::lists=\"$CACHE_DIR/apt/lists\"",
		"UV_LINK_MODE=copy",
		"/root/.config/pnpm/rc",
		"uv pip install --system --break-system-packages 'poetry' 'requests==2.32.3'",
		"pnpm add -g 'typescript' '@scope/tool@1.2.3'",
		"install -m 0755 /opt/ocjail-build/opencode /usr/local/bin/opencode",
		"install -m 0755 /opt/ocjail-build/ocjail-guest /usr/local/bin/ocjail-guest",
		"ln -sf /usr/local/bin/ocjail-guest /usr/local/bin/ocjail-prepare",
		"ln -sf /usr/local/bin/ocjail-guest /usr/local/bin/ocjail-doctor",
		"touch /opt/ocjail-build/.setup-ok",
		"/opt/ocjail-build/.preloads-ready",
		"CACHE_DIR=/opt/ocjail-cache",
		"/opt/ocjail-preloads-cache",
		"mkdir -p /root/.config/ocjail /workspace /var/log/ocjail /run/ocjail /opt/ocjail/state /opt/ocjail/opencode-config",
		"python3 - <<'PY'",
		"TARGET = 6 * 1024 * 1024 * 1024",
		"\"rootfs-%03d.tar.gz\" % index",
		"\"opt/ocjail-build\", \"opt/ocjail-cache\", \"opt/ocjail-preloads-cache\"",
		"\"etc/hosts\", \"etc/hostname\", \"etc/resolv.conf\", \"etc/mtab\", \"root/.cache\"",
		"\"--one-file-system\", \"--numeric-owner\"",
		"\"--xattrs\", \"--xattrs-include=*\"",
		"excludes = [\"--exclude=\" + p for p in sorted(EXCLUDED) if \"/\" in p]",
		"\"-czf\", out, \"-C\", \"/\"",
	} {
		if !strings.Contains(rendered, needle) {
			t.Errorf("build script missing %q", needle)
		}
	}
	if strings.Contains(rendered, "python3 -m pip") || strings.Contains(rendered, "pip_packages") {
		t.Errorf("build script must not use stand-alone pip:\n%s", rendered)
	}
	if strings.Contains(rendered, "--no-cache") {
		t.Errorf("build script must use the persistent uv cache:\n%s", rendered)
	}
	if !strings.Contains(rendered, "BUILD_DIR = \"/opt/ocjail-build\"") {
		t.Errorf("rootfs splitter must get substituted BUILD_DIR:\n%s", rendered)
	}
	if !strings.HasSuffix(rendered, "\n") {
		t.Error("script must end with newline")
	}
}

func TestRenderBuildScriptWithoutPythonOrNodePackages(t *testing.T) {
	cfg := testConfig()
	cfg.Image.UVPackages = nil
	cfg.Image.PNPMPackages = nil
	rendered, err := RenderBuildScript(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rendered, "uv pip install") || strings.Contains(rendered, "pnpm add -g") {
		t.Errorf("unexpected package install line:\n%s", rendered)
	}
	if !strings.Contains(rendered, "installing uv (latest)") ||
		!strings.Contains(rendered, "installing pnpm (latest)") ||
		!strings.Contains(rendered, "installing glab (latest release)") {
		t.Errorf("package managers/tools must always be installed:\n%s", rendered)
	}
	if strings.Contains(rendered, "{{") || strings.Contains(rendered, "}}") {
		t.Errorf("unresolved placeholders:\n%s", rendered)
	}
}

func TestRenderBuildScriptDetectsLeftoverPlaceholder(t *testing.T) {
	original := assets.BuilderScriptTemplate
	t.Cleanup(func() { assets.BuilderScriptTemplate = original })
	assets.BuilderScriptTemplate = original + "\nUNKNOWN {{LEFTOVER}}\n"
	if _, err := RenderBuildScript(testConfig()); err == nil {
		t.Error("expected leftover placeholder error")
	}
}

func TestImageSpecSHA256ChangesWithInputs(t *testing.T) {
	cfg := testConfig()
	guest := []byte("guest-v1")
	base, err := ImageSpecSHA256(cfg, guest)
	if err != nil {
		t.Fatal(err)
	}
	same, err := ImageSpecSHA256(cfg, guest)
	if err != nil {
		t.Fatal(err)
	}
	if base != same || len(base) != 64 {
		t.Fatalf("hash not deterministic: %s vs %s", base, same)
	}
	changedGuest, _ := ImageSpecSHA256(cfg, []byte("guest-v2"))
	if changedGuest == base {
		t.Error("hash must change with guest helper")
	}
	cfgUV := testConfig()
	cfgUV.Image.UVPackages = []string{"ruff"}
	if changed, _ := ImageSpecSHA256(cfgUV, guest); changed == base {
		t.Error("hash must change with [image] uv_packages")
	}
	cfgPNPM := testConfig()
	cfgPNPM.Image.PNPMPackages = []string{"eslint"}
	if changed, _ := ImageSpecSHA256(cfgPNPM, guest); changed == base {
		t.Error("hash must change with [image] pnpm_packages")
	}
	cfgApt := testConfig()
	cfgApt.Image.AptPackages = append(cfgApt.Image.AptPackages, "git")
	if changed, _ := ImageSpecSHA256(cfgApt, guest); changed == base {
		t.Error("hash must change with [image] apt packages")
	}
}
