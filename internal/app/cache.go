package app

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"ocjail/internal/config"
	"ocjail/internal/fsutil"
)

var buildTempName = regexp.MustCompile("^ocjail-image-[0-9]+$")

// CacheReport never deletes pinned images, preloads or builder package stores.
// Only abandoned, marked build directories are eligible for pruning.
func CacheReport(prune, dry bool) (map[string]any, error) {
	root := config.CacheDir()
	lock, err := fsutil.TryLock(root, ".build.lock", !prune)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	report := map[string]any{"path": root}
	var candidates []string
	for _, name := range []string{"tmp", "locked", "workspaces", "opencode", "builder", "preloads", "images"} {
		dir := filepath.Join(root, name)
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, config.Errorf("некорректный каталог кэша %s", dir)
		}
		var size int64
		err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if name == "tmp" && entry.IsDir() && filepath.Dir(path) == dir && buildTempName.MatchString(entry.Name()) {
				marker, err := os.Lstat(filepath.Join(path, ".ocjail-build"))
				if err == nil && marker.Mode().IsRegular() {
					candidates = append(candidates, path)
				}
			}
			if entry.Type().IsRegular() {
				info, err := entry.Info()
				if err != nil {
					return err
				}
				size += info.Size()
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		report[name+"_bytes"] = size
	}
	report["abandoned_builds"] = len(candidates)
	if prune && !dry {
		for _, dir := range candidates {
			if err := os.RemoveAll(dir); err != nil {
				return nil, err
			}
		}
		report["removed_builds"] = len(candidates)
	}
	return report, nil
}
