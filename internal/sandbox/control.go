package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"ocjail/internal/config"
	"ocjail/internal/fsutil"
)

var sessionName = regexp.MustCompile("^[0-9]{8}-[0-9]{6}-[0-9a-f]{8}$")

func readSession(cfg *config.Config, id string) (*Session, error) {
	if !sessionName.MatchString(id) {
		return nil, config.Errorf("неверный ID сессии")
	}
	dir := filepath.Join(cfg.Sandbox.SessionsDir, id)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, config.Errorf("нет каталога сессии %s", id)
	}
	path := filepath.Join(dir, "session.json")
	info, err = os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, config.Errorf("нет корректной записи сессии %s", id)
	}
	raw, err := os.ReadFile(path)
	s := &Session{ID: id, Dir: dir, cfg: cfg}
	if err != nil || json.Unmarshal(raw, &s.model) != nil || s.model.ConfigPath != cfg.Source || s.model.ID != id {
		return nil, config.Errorf("не найдена сессия %s в этом проекте", id)
	}
	return s, nil
}

// SessionCommand uses the same project lock as VM launch. Exclusive acquisition
// proves no running host command for this project owns an unfinished record.
func SessionCommand(cfg *config.Config, name, id string, w io.Writer) error {
	lock, err := cfg.Lock(name != "repair")
	if err != nil {
		return err
	}
	defer lock.Close()
	if name == "sessions" || name == "repair" {
		entries, err := os.ReadDir(cfg.Sandbox.SessionsDir)
		if err != nil {
			return err
		}
		out := json.NewEncoder(w)
		for _, entry := range entries {
			if !entry.IsDir() || !sessionName.MatchString(entry.Name()) {
				continue
			}
			s, err := readSession(cfg, entry.Name())
			if err != nil {
				continue
			}
			if name == "repair" {
				if s.model.EndedAt != "" || !cfg.OwnsImage(s.model.Image) {
					continue
				}
				s.model.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
				s.model.Error = "запись восстановлена после прерывания, результат неизвестен"
				if err := s.persist(); err != nil {
					return err
				}
			}
			if err := out.Encode(s.model); err != nil {
				return err
			}
		}
		return nil
	}
	s, err := readSession(cfg, id)
	if err != nil {
		return err
	}
	switch name {
	case "diff":
		return s.workspaceDiff(w)
	case "stop":
		if s.model.EndedAt != "" {
			return config.Errorf("сессия уже завершена")
		}
		if err := fsutil.WriteTextAtomic(filepath.Join(s.Dir, "stop"), []byte("stop\n"), 0o600); err != nil {
			return err
		}
		fmt.Fprintln(w, "Запрос на остановку отправлен", id)
		return nil
	case "logs":
		path := filepath.Join(s.Dir, "proxy.jsonl")
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return config.Errorf("нет журнала прокси для %s", id)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(w, f)
		return err
	default:
		return config.Errorf("неизвестная команда сессии")
	}
}

func (s *Session) watchStop(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if info, err := os.Lstat(filepath.Join(s.Dir, "stop")); err == nil && info.Mode().IsRegular() {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}
