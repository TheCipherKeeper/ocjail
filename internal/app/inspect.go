package app

import (
	"os"
	"path/filepath"
	"runtime"

	"ocjail/internal/config"
	"ocjail/internal/image"
	"ocjail/internal/opencodecfg"
)

// Inspect is local only. It never fetches an image or starts the runtime.
func Inspect(cfg *config.Config) (map[string]any, error) {
	if err := config.ValidateHostPaths(cfg); err != nil {
		return nil, err
	}
	if cfg.Proxy.Enabled {
		if _, err := opencodecfg.Prepare(cfg); err != nil {
			return nil, err
		}
	}
	guest, err := guestBinaryForHost()
	if err != nil {
		return nil, err
	}
	spec, err := image.ImageSpecSHA256(cfg, guest)
	if err != nil {
		return nil, err
	}
	meta := config.ReadAppliedMeta(cfg)
	var active, previous string
	reasons := []string{}
	if meta == nil {
		reasons = append(reasons, "нет применённого состояния")
	} else {
		active = meta.Image
		if meta.Previous != nil {
			previous = meta.Previous.Image
		}
		if meta.ConfigSHA256 != cfg.RawSHA256 || meta.RuntimeFingerprint != config.RuntimeFingerprint(cfg) {
			reasons = append(reasons, "изменена конфигурация или пути")
		}
		if spec != meta.ImageSpecSHA256 {
			reasons = append(reasons, "изменена спецификация образа")
		}
	}
	bin := cfg.OpenCode.Binary
	if cfg.OpenCode.BinaryURL != "" {
		bin = filepath.Join(config.CacheDir(), "opencode", binaryCacheKey(cfg.OpenCode.BinaryURL, cfg.OpenCode.BinarySHA256), "opencode")
	}
	if bin != "" {
		if _, err := os.Stat(bin); os.IsNotExist(err) && cfg.OpenCode.BinaryURL != "" {
			reasons = append(reasons, "потребуется загрузка OpenCode")
		} else if err := validateOpenCodeELF(bin); err != nil {
			return nil, err
		} else if digest, err := FileSHA256(bin); err != nil {
			return nil, err
		} else if cfg.OpenCode.BinarySHA256 != "" && cfg.OpenCode.BinarySHA256 != digest {
			if cfg.OpenCode.BinaryURL == "" {
				return nil, config.Errorf("SHA-256 локального OpenCode не совпадает")
			}
			reasons = append(reasons, "повреждён кэш OpenCode")
		} else if meta != nil && meta.OpencodeSHA256 != digest {
			reasons = append(reasons, "изменён OpenCode")
		}
	} else {
		reasons = append(reasons, "поиск OpenCode в PATH выполняется при apply")
	}
	return map[string]any{
		"host":              runtime.GOOS + "/" + runtime.GOARCH,
		"project":           cfg.ProjectID(),
		"profile":           cfg.Security.Profile,
		"proxy":             cfg.Proxy.Enabled,
		"docker":            !cfg.Docker.Disabled,
		"active_image":      active,
		"previous_image":    previous,
		"image_spec_sha256": spec,
		"local_changes":     reasons,
		"runtime_checked":   false,
	}, nil
}
