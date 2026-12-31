package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"ocjail/internal/config"
	"ocjail/internal/fsutil"
	"ocjail/internal/preload"
	"ocjail/internal/registry"
)

// ImagePuller downloads rawRef and stores a docker-archive tar at archivePath.
// It is injectable for tests; nil uses go-containerregistry against the real registry.
type ImagePuller func(ctx context.Context, rawRef, archivePath string) error

func validCachedTar(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 && info.Size() > 0
}

// preparePreloadArchives ensures [docker].preload images are present in the
// persistent host cache (config.CacheDir()/preloads). Existing non-empty regular
// tar files are reused without registry access; refresh forces re-pull. Pulls
// are atomic, so a failed refresh keeps the previous cached archive intact.
func preparePreloadArchives(ctx context.Context, cfg *config.Config, pull ImagePuller, refresh bool) ([]preload.Entry, error) {
	cacheRoot := config.CacheDir()
	if err := fsutil.EnsureSubdirectory(cacheRoot, 0o700, "preloads"); err != nil {
		return nil, config.Errorf("не удалось подготовить кэш preload-образов %s: %v", cacheRoot, err)
	}
	preloadCacheDir := filepath.Join(cacheRoot, "preloads")
	if pull == nil {
		platform := registry.DefaultPlatform()
		pull = func(ctx context.Context, rawRef, archivePath string) error {
			printer := newProgressPrinter(os.Stdout, "images", rawRef)
			return registry.PullToDockerArchiveWithProgress(
				ctx, rawRef, archivePath, registry.PullOptions{Platform: platform}, printer.Update,
			)
		}
	}
	entries, err := preload.Entries(cfg.Docker.Preload)
	if err != nil {
		return nil, config.Errorf("некорректная ссылка preload-образа: %v", err)
	}
	for index, entry := range entries {
		filename := filepath.Base(entry.File)
		tarPath := filepath.Join(preloadCacheDir, filename)
		if !refresh && validCachedTar(tarPath) {
			fmt.Printf("[images] из кэша: %s\n", entry.Ref)
			continue
		}
		fmt.Printf("[images] pull %s\n", entry.Ref)
		if err := pull(ctx, entry.Ref, tarPath); err != nil {
			return nil, config.Errorf("не удалось скачать preload-образ %s: %v", entry.Ref, err)
		}
		if !validCachedTar(tarPath) {
			return nil, config.Errorf("preload-образ [%d] %s не был сохранён в %s", index, entry.Ref, tarPath)
		}
		fmt.Printf("[images] сохранён в кэш: %s\n", tarPath)
	}
	expected := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		expected[filepath.Base(entry.File)] = struct{}{}
	}
	if dirEntries, readErr := os.ReadDir(preloadCacheDir); readErr == nil {
		for _, dirEntry := range dirEntries {
			name := dirEntry.Name()
			if dirEntry.IsDir() {
				continue
			}
			if strings.Contains(name, ".part") {
				_ = os.Remove(filepath.Join(preloadCacheDir, name))
				continue
			}
			if strings.HasSuffix(name, ".tar") {
				if _, needed := expected[name]; !needed {
					_ = os.Remove(filepath.Join(preloadCacheDir, name))
				}
			}
		}
	}
	manifest, err := preload.ManifestJSON(entries)
	if err != nil {
		return nil, err
	}
	manifestPath := filepath.Join(preloadCacheDir, "docker-preload.json")
	if err := fsutil.WriteTextAtomic(manifestPath, manifest, 0o600); err != nil {
		return nil, config.Errorf("не удалось записать манифест preload %s: %v", manifestPath, err)
	}
	return entries, nil
}
