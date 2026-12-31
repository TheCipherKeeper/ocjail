package fsutil

import (
	"fmt"
	"os"
	"path/filepath"
)

// TryLock uses an OS lock released on close or process exit. Never unlink the
// lock file: an existing reader may still have its inode open.
func TryLock(root, name string, shared bool) (*os.File, error) {
	if err := EnsureSubdirectory(root, 0o700); err != nil {
		return nil, err
	}
	if name == "" || filepath.Base(name) != name || name == "." || name == ".." {
		return nil, fmt.Errorf("invalid lock name")
	}
	path := filepath.Join(root, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	info, statErr := f.Stat()
	entry, linkErr := os.Lstat(path)
	if statErr != nil || linkErr != nil || !entry.Mode().IsRegular() || !os.SameFile(info, entry) {
		f.Close()
		return nil, fmt.Errorf("invalid lock file %s", path)
	}
	if err := lockFile(f, shared); err != nil {
		f.Close()
		return nil, fmt.Errorf("не удалось получить блокировку %s (проверьте другие процессы ocjail): %w", path, err)
	}
	return f, nil
}
