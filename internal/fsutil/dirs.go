package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// EnsureSubdirectory verifies that root is a real directory (not a symlink),
// creating it if missing, and ensures each named component below root exists
// as a real directory without following symlinks. Component names must be
// single path elements (no separators, "." or "..").
//
// It is intended for state subdirectories whose root has already been checked
// by the caller (for example sessions_dir). Rejecting symlinks here keeps files
// writes inside the intended directory.
func EnsureSubdirectory(root string, perm os.FileMode, names ...string) error {
	if root == "" {
		return errors.New("пустой корневой каталог")
	}
	if err := os.MkdirAll(root, perm); err != nil {
		return err
	}
	if err := ensureRealDir(root, perm); err != nil {
		return err
	}
	current := root
	for _, name := range names {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) ||
			filepath.Base(name) != name {
			return fmt.Errorf("некорректный компонент пути %q", name)
		}
		current = filepath.Join(current, name)
		if err := os.Mkdir(current, perm); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := ensureRealDir(current, perm); err != nil {
			return err
		}
	}
	return nil
}

func ensureRealDir(path string, perm os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%s не является обычным каталогом (симлинк запрещён)", path)
	}
	_ = os.Chmod(path, perm)
	return nil
}
