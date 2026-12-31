package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"ocjail/internal/config"
	"ocjail/internal/fsutil"
)

// copyWorkspace only changes a private copy of the launch configuration.
func (s *Session) copyWorkspace(ctx context.Context) (*config.Config, error) {
	cfg := *s.cfg
	cfg.Mounts = append([]config.MountConfig(nil), cfg.Mounts...)
	for i, m := range cfg.Mounts {
		if m.Target != config.GuestProjectDir {
			continue
		}
		if err := fsutil.EnsureSubdirectory(config.CacheDir(), 0o700, "workspaces", cfg.ProjectID()); err != nil {
			return nil, err
		}
		dst := filepath.Join(config.CacheDir(), "workspaces", cfg.ProjectID(), s.ID)
		if err := os.Mkdir(dst, 0o700); err != nil {
			return nil, err
		}
		index, err := workspaceIndex(ctx, m.Source, dst)
		if err != nil {
			_ = os.RemoveAll(dst)
			return nil, err
		}
		raw, err := json.Marshal(index)
		if err != nil {
			return nil, err
		}
		if err := fsutil.WriteTextAtomic(filepath.Join(s.Dir, "baseline.json"), raw, 0o600); err != nil {
			return nil, err
		}
		s.model.Workspace = dst
		if err := s.persist(); err != nil {
			return nil, err
		}
		cfg.Mounts[i].Source = dst
		cfg.Mounts[i].Readonly = false
		return &cfg, nil
	}
	return nil, config.Errorf("no /workspace mount to copy")
}

func workspaceIndex(ctx context.Context, root, dst string) (map[string]string, error) {
	index := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == root {
			if !d.IsDir() {
				return config.Errorf("expected a directory at %s", root)
			}
			return nil
		}
		if strings.EqualFold(d.Name(), ".git") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			if dst != "" {
				return os.Mkdir(target, 0o700)
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return config.Errorf("workspace_copy: unsupported file type %s", rel)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		h := sha256.New()
		var out io.Writer = h
		var f *os.File
		if dst != "" {
			f, err = os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600|info.Mode().Perm()&0o111)
			if err != nil {
				return err
			}
			out = io.MultiWriter(f, h)
		}
		_, err = io.Copy(out, in)
		if f != nil {
			if closeErr := f.Close(); err == nil {
				err = closeErr
			}
		}
		if err == nil {
			index[filepath.ToSlash(rel)] = hex.EncodeToString(h.Sum(nil))
		}
		return err
	})
	return index, err
}

// Compare with the immutable baseline, not the potentially changed host tree.
func (s *Session) workspaceDiff(w io.Writer) error {
	expected := filepath.Join(config.CacheDir(), "workspaces", s.cfg.ProjectID(), s.ID)
	if s.model.EndedAt == "" || s.model.Workspace != expected {
		return config.Errorf("expected a completed workspace_copy session with the same cache directory")
	}
	raw, err := os.ReadFile(filepath.Join(s.Dir, "baseline.json"))
	if err != nil {
		return err
	}
	var before map[string]string
	if err := json.Unmarshal(raw, &before); err != nil {
		return err
	}
	after, err := workspaceIndex(context.Background(), expected, "")
	if err != nil {
		return err
	}
	var changes []string
	for path, sum := range after {
		if old, exists := before[path]; !exists {
			changes = append(changes, fmt.Sprintf("A %q", path))
		} else if old != sum {
			changes = append(changes, fmt.Sprintf("M %q", path))
		}
		delete(before, path)
	}
	for path := range before {
		changes = append(changes, fmt.Sprintf("D %q", path))
	}
	sort.Strings(changes)
	fmt.Fprintf(w, "workspace = %q\n", expected)
	for _, line := range changes {
		fmt.Fprintln(w, line)
	}
	return nil
}
