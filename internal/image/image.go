// Package image renders the builder-VM setup script and hashes image inputs.
package image

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"ocjail/internal/assets"
	"ocjail/internal/config"
)

// BuilderFormatVersion is mixed into ImageSpecSHA256 so changes to the
// Dockerless image assembly flow invalidate previously built images.
const BuilderFormatVersion = "builder-vm-rootfs-v3"

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

// RenderBuildScript renders the shell script executed inside a throwaway
// builder microVM. It installs declared packages and exports the full rootfs
// as a tar.gz into the bind-mounted /opt/ocjail-build directory.
func RenderBuildScript(cfg *config.Config) (string, error) {
	aptArgs := make([]string, 0, len(cfg.Image.AptPackages))
	for _, pkg := range cfg.Image.AptPackages {
		aptArgs = append(aptArgs, "      "+shellQuote(pkg))
	}
	aptBlock := strings.Join(aptArgs, " \\\n")

	uvRun := renderPackageInstall(
		"[builder] uv pip install",
		"uv pip install --system --break-system-packages",
		cfg.Image.UVPackages,
	)
	pnpmRun := renderPackageInstall(
		"[builder] pnpm add -g",
		"pnpm add -g",
		cfg.Image.PNPMPackages,
	)

	rendered := strings.ReplaceAll(assets.BuilderScriptTemplate, "{{APT_ARGS}}", aptBlock)
	rendered = strings.ReplaceAll(rendered, "{{UV_RUN}}", uvRun)
	rendered = strings.ReplaceAll(rendered, "{{PNPM_RUN}}", pnpmRun)
	rendered = strings.ReplaceAll(rendered, "{{BUILD_DIR}}", config.GuestBuilderMountDir)
	if strings.Contains(rendered, "{{") || strings.Contains(rendered, "}}") {
		return "", fmt.Errorf("во встроенном шаблоне builder.sh остались необработанные placeholder'ы")
	}
	if !strings.HasSuffix(rendered, "\n") {
		rendered += "\n"
	}
	return rendered, nil
}

func renderPackageInstall(header, command string, packages []string) string {
	if len(packages) == 0 {
		return ""
	}
	quoted := make([]string, 0, len(packages))
	for _, pkg := range packages {
		quoted = append(quoted, shellQuote(pkg))
	}
	return "echo " + shellQuote(header) + "\n" + command + " " + strings.Join(quoted, " ")
}

// ImageSpecSHA256 hashes everything baked into the image: builder flow version,
// generated build script and the embedded guest helper.
func ImageSpecSHA256(cfg *config.Config, guestBinary []byte) (string, error) {
	script, err := RenderBuildScript(cfg)
	if err != nil {
		return "", err
	}
	digest := sha256.New()
	digest.Write([]byte(BuilderFormatVersion))
	digest.Write([]byte{0})
	digest.Write([]byte(config.BaseImage))
	digest.Write([]byte{0})
	digest.Write([]byte(script))
	digest.Write([]byte{0})
	for _, ref := range cfg.Docker.Preload {
		digest.Write([]byte(ref))
		digest.Write([]byte{0})
	}
	digest.Write([]byte("ocjail-guest"))
	digest.Write([]byte{0})
	digest.Write(guestBinary)
	return hex.EncodeToString(digest.Sum(nil)), nil
}
