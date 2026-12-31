package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	microsandbox "github.com/superradcompany/microsandbox/sdk/go"

	"ocjail/internal/assets"
	"ocjail/internal/config"
	"ocjail/internal/fsutil"
	"ocjail/internal/registry"
	"ocjail/internal/sandbox"
)

func guestBinaryForHost() ([]byte, error) {
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return nil, config.Errorf("неподдерживаемая архитектура хоста: %s", arch)
	}
	bin, err := assets.GuestBinary(arch)
	if err != nil {
		return nil, config.Errorf("%v", err)
	}
	return bin, nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}

// newBuilderBaseTag returns a per-build cache tag for the builder base image.
// Uniqueness prevents concurrent apply runs from removing each other's cached
// builder base image.
func newBuilderBaseTag() (string, error) {
	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "ocjail-builder-base-" + hex.EncodeToString(raw[:]) + ":local", nil
}

// rootfsLayerPaths returns the builder-exported rootfs layers in layer order.
func rootfsLayerPaths(buildDir string) ([]string, error) {
	entries, err := os.ReadDir(buildDir)
	if err != nil {
		return nil, config.Errorf("не удалось прочитать каталог сборки %s: %v", buildDir, err)
	}
	layers := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, config.GuestBuilderLayerPrefix) ||
			!strings.HasSuffix(name, config.GuestBuilderLayerSuffix) {
			continue
		}
		layers = append(layers, filepath.Join(buildDir, name))
	}
	sort.Strings(layers)
	if len(layers) == 0 {
		return nil, config.Errorf(
			"builder microVM не создал rootfs-слои (%s*%s) в %s",
			config.GuestBuilderLayerPrefix, config.GuestBuilderLayerSuffix, buildDir,
		)
	}
	return layers, nil
}

// BuildImage builds the microVM image without host Docker/Podman:
//  1. pulls the base image via go-containerregistry;
//  2. boots a throwaway builder microVM from that base image;
//  3. installs declared apt/pip packages and exports the rootfs as tar.gz;
//  4. appends the rootfs layer to the base image with go-containerregistry and
//     loads the resulting docker-archive into microsandbox via Image.Load.
func BuildImage(ctx context.Context, cfg *config.Config, opencodeBin, binarySHA string, guestBin []byte, script string, refreshPreloads, refreshBase bool, archive func(string) error) error {
	platform := registry.DefaultPlatform()
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return config.Errorf("неподдерживаемая архитектура для сборки образа: %s", runtime.GOARCH)
	}
	// Keep build temporaries in the cache filesystem (not os.TempDir(), which
	// is often a small tmpfs): the exported rootfs and final archive are many
	// gigabytes and would otherwise fill /tmp even when the cache disk has room.
	if err := fsutil.EnsureSubdirectory(config.CacheDir(), 0o700, "tmp"); err != nil {
		return config.Errorf("не удалось подготовить временный каталог сборки в кэше %s: %v", config.CacheDir(), err)
	}
	tmp, err := os.MkdirTemp(filepath.Join(config.CacheDir(), "tmp"), "ocjail-image-*")
	if err != nil {
		return config.Errorf("не удалось создать временный каталог сборки: %v", err)
	}
	defer os.RemoveAll(tmp)
	if err := os.WriteFile(filepath.Join(tmp, ".ocjail-build"), []byte("1\n"), 0o600); err != nil {
		return err
	}
	if free, freeErr := fsutil.FreeBytes(tmp); freeErr == nil {
		if free < 512<<20 {
			return config.Errorf("для начала сборки в %s требуется минимум 512 MiB свободного места", tmp)
		}
		fmt.Printf("[image] временный каталог сборки: %s (свободно %.1f GiB)\n", tmp, float64(free)/(1<<30))
	}

	buildDir := filepath.Join(tmp, "build")
	if err := os.MkdirAll(buildDir, 0o700); err != nil {
		return config.Errorf("не удалось создать каталог сборки %s: %v", buildDir, err)
	}
	if err := copyFile(opencodeBin, filepath.Join(buildDir, "opencode"), 0o755); err != nil {
		return config.Errorf("не удалось скопировать OpenCode в контекст сборки: %v", err)
	}
	if copied, err := FileSHA256(filepath.Join(buildDir, "opencode")); err != nil || copied != binarySHA {
		return config.Errorf("OpenCode изменился во время копирования")
	}
	guestPath := filepath.Join(buildDir, "ocjail-guest")
	if err := os.WriteFile(guestPath, guestBin, 0o755); err != nil {
		return config.Errorf("не удалось записать гостевой helper: %v", err)
	}
	_ = os.Chmod(guestPath, 0o755)

	if err := fsutil.EnsureSubdirectory(config.CacheDir(), 0o700, "images"); err != nil {
		return config.Errorf("не удалось подготовить кэш образов %s: %v", config.CacheDir(), err)
	}
	baseArchive := filepath.Join(config.CacheDir(), "images", "base-"+platform.Architecture+".tar")
	var localBase v1.Image
	if info, statErr := os.Lstat(baseArchive); !refreshBase && statErr == nil && info.Mode().IsRegular() &&
		info.Mode()&os.ModeSymlink == 0 && info.Size() > 0 {
		if cached, loadErr := registry.LoadDockerArchive(baseArchive); loadErr == nil {
			if cf, cfErr := cached.ConfigFile(); cfErr == nil && cf.OS == platform.OS && cf.Architecture == platform.Architecture {
				localBase = cached
				fmt.Printf("[image] базовый образ из кэша: %s\n", baseArchive)
			}
		}
	}
	if localBase == nil {
		fmt.Printf("[image] pull base %s (%s)\n", config.BaseImage, platform.String())
		baseRefForArchive, baseImg, pullErr := registry.PullImage(ctx, config.BaseImage, registry.PullOptions{Platform: platform})
		if pullErr != nil {
			return config.Errorf("не удалось скачать базовый образ: %v", pullErr)
		}
		fmt.Println("[image] сохранение базового образа в кэш")
		if err := registry.WriteDockerArchiveWithProgress(
			baseRefForArchive, baseImg, baseArchive,
			newProgressPrinter(os.Stdout, "image", "base "+config.BaseImage).Update,
		); err != nil {
			return config.Errorf("не удалось подготовить базовый образ: %v", err)
		}
		localBase, err = registry.LoadDockerArchive(baseArchive)
		if err != nil {
			return config.Errorf("не удалось прочитать базовый образ из архива: %v", err)
		}
	}

	builderBaseTag, err := newBuilderBaseTag()
	if err != nil {
		return config.Errorf("не удалось сгенерировать временный тег базового образа: %v", err)
	}
	handles, err := microsandbox.Image.Load(ctx, baseArchive, builderBaseTag)
	if err != nil {
		return config.Errorf("Image.load базового образа не удался: %v", err)
	}
	if len(handles) == 0 {
		return config.Errorf("Image.load базового образа не вернул ссылку")
	}
	baseRef := handles[0].Reference()
	if baseRef == "" {
		baseRef = builderBaseTag
	}
	removeBuilderBase := func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = microsandbox.Image.Remove(cleanCtx, baseRef, true)
		if baseRef != builderBaseTag {
			_ = microsandbox.Image.Remove(cleanCtx, builderBaseTag, true)
		}
	}
	defer removeBuilderBase()

	if err := fsutil.EnsureSubdirectory(config.CacheDir(), 0o700, "preloads"); err != nil {
		return config.Errorf("не удалось подготовить кэш preload-образов %s: %v", config.CacheDir(), err)
	}
	// Mount only this build's selection. Never prune or expose another project's cache.
	preloadCacheDir := filepath.Join(tmp, "preloads")
	if err := os.Mkdir(preloadCacheDir, 0o700); err != nil {
		return err
	}
	fmt.Println("[image] сборка в builder microVM (пакеты, инструменты, preload + экспорт rootfs)...")
	if err := sandbox.RunImageBuilder(ctx, cfg, baseRef, buildDir, script, preloadCacheDir, func(ctx context.Context) error {
		if len(cfg.Docker.Preload) > 0 {
			fmt.Printf("[image] preload Docker-образов: %d\n", len(cfg.Docker.Preload))
		}
		entries, err := preparePreloadArchives(ctx, cfg, nil, refreshPreloads)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := filepath.Base(entry.File)
			src := filepath.Join(config.CacheDir(), "preloads", name)
			dst := filepath.Join(preloadCacheDir, name)
			if err := os.Link(src, dst); err != nil {
				if err := copyFile(src, dst, 0o600); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	layerPaths, err := rootfsLayerPaths(buildDir)
	if err != nil {
		return err
	}
	var rootfsTotal uint64
	for _, layerPath := range layerPaths {
		info, statErr := os.Stat(layerPath)
		if statErr != nil || info.IsDir() || info.Size() == 0 {
			return config.Errorf("builder microVM создал пустой rootfs-слой: %s", layerPath)
		}
		rootfsTotal += uint64(info.Size())
	}
	fmt.Printf("[image] rootfs: %d слоёв, %.1f MiB\n", len(layerPaths), float64(rootfsTotal)/(1024*1024))
	if free, freeErr := fsutil.FreeBytes(tmp); freeErr == nil {
		need := rootfsTotal + 128<<20
		if free < need {
			return config.Errorf(
				"недостаточно места для сборки образа в %s: свободно %.1f GiB, нужно минимум %.1f GiB (rootfs %.1f GiB + запас). Освободи место или задай OCJAIL_CACHE_DIR на диск побольше",
				tmp, float64(free)/(1<<30), float64(need)/(1<<30), float64(rootfsTotal)/(1<<30),
			)
		}
	}

	fmt.Println("[image] сборка OCI-образа из rootfs...")
	guestEnv := []string{
		"NODE_EXTRA_CA_CERTS=" + config.GuestCAPath,
		"OPENCODE_DISABLE_AUTOUPDATE=1",
		"HOME=" + config.GuestHome,
	}
	finalImg, err := registry.AssembleImageLayers(localBase, layerPaths, guestEnv, config.GuestProjectDir)
	if err != nil {
		return config.Errorf("не удалось собрать образ: %v", err)
	}
	tagRef, err := registry.ParseRef(cfg.Sandbox.Image)
	if err != nil {
		return config.Errorf("%v", err)
	}
	finalArchive := filepath.Join(tmp, "ocjail-image.tar")
	fmt.Println("[image] запись docker-archive tar...")
	if err := registry.WriteDockerArchiveWithProgress(
		tagRef, finalImg, finalArchive, newProgressPrinter(os.Stdout, "image", "image "+cfg.Sandbox.Image).Update,
	); err != nil {
		return config.Errorf("не удалось записать архив образа: %v", err)
	}

	// Free the temporary rootfs archives before importing the final image:
	// microsandbox needs space for its own copy while the archive still exists.
	for _, layerPath := range layerPaths {
		_ = os.Remove(layerPath)
	}

	// The final archive is self-contained (base layers + rootfs). Drop the
	// cached builder base image before importing, so the final image does not
	// depend on any cache entry created for the builder.
	removeBuilderBase()

	fmt.Println("[image] Image.load в microsandbox")
	handles, err = microsandbox.Image.Load(ctx, finalArchive, cfg.Sandbox.Image)
	if err != nil {
		return config.Errorf("Image.load не смог импортировать образ: %v", err)
	}
	refs := make([]string, 0, len(handles))
	for _, handle := range handles {
		refs = append(refs, handle.Reference())
	}
	display := strings.Join(refs, ", ")
	if display == "" {
		display = cfg.Sandbox.Image
	}
	if archive != nil {
		if err := archive(finalArchive); err != nil {
			return err
		}
	}
	fmt.Printf("[image] загружено: %s\n", display)
	return nil
}
