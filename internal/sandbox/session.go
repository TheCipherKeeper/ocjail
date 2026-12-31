package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"

	"ocjail/internal/authproxy"
	"ocjail/internal/config"
	"ocjail/internal/fsutil"
	"ocjail/internal/opencodecfg"
	"ocjail/internal/preload"
)

// Session is one host-side textual session record under sessions_dir.
type Session struct {
	ID    string
	Dir   string
	cfg   *config.Config
	model sessionRecord
}

type sessionRecord struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	ConfigPath string   `json:"config_path"`
	Image      string   `json:"image"`
	StartedAt  string   `json:"started_at"`
	EndedAt    string   `json:"ended_at,omitempty"`
	ExitCode   *int     `json:"exit_code,omitempty"`
	Error      string   `json:"error,omitempty"`
	Workspace  string   `json:"workspace,omitempty"`
	Proxy      bool     `json:"proxy"`
	Providers  []string `json:"providers,omitempty"`
}

// startSession creates sessions_dir/<id>/ containing only text files:
// session.json, guest/model-ca.pem and guest/docker-preload.json.
func startSession(cfg *config.Config, kind string) (*Session, error) {
	if err := fsutil.EnsureSubdirectory(cfg.Sandbox.SessionsDir, 0o700); err != nil {
		return nil, config.Errorf("не удалось подготовить каталог сессий %s: %v", cfg.Sandbox.SessionsDir, err)
	}
	var sessionDir, id string
	for attempt := 0; attempt < 5; attempt++ {
		suffix, err := randomNameWithPrefix("")
		if err != nil {
			return nil, config.Errorf("не удалось сгенерировать id сессии: %v", err)
		}
		id = time.Now().UTC().Format("20060102-150405") + "-" + suffix
		sessionDir = filepath.Join(cfg.Sandbox.SessionsDir, id)
		err = os.Mkdir(sessionDir, 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, config.Errorf("не удалось создать каталог сессии %s: %v", sessionDir, err)
		}
		sessionDir = ""
	}
	if sessionDir == "" {
		return nil, config.Errorf("не удалось создать уникальный каталог сессии в %s", cfg.Sandbox.SessionsDir)
	}
	if err := fsutil.EnsureSubdirectory(sessionDir, 0o700, "guest"); err != nil {
		return nil, config.Errorf("не удалось подготовить каталог сессии %s: %v", sessionDir, err)
	}
	caPEM, err := cfg.CACertPEM()
	if err != nil {
		return nil, err
	}
	guestDir := filepath.Join(sessionDir, "guest")
	if len(caPEM) > 0 {
		if err := fsutil.WriteTextAtomic(filepath.Join(guestDir, "model-ca.pem"), caPEM, 0o644); err != nil {
			return nil, config.Errorf("не удалось записать CA в сессию: %v", err)
		}
	}
	entries, err := preload.Entries(cfg.Docker.Preload)
	if err != nil {
		return nil, config.Errorf("некорректная ссылка preload-образа: %v", err)
	}
	manifest, err := preload.ManifestJSON(entries)
	if err != nil {
		return nil, err
	}
	if err := fsutil.WriteTextAtomic(filepath.Join(guestDir, "docker-preload.json"), manifest, 0o600); err != nil {
		return nil, config.Errorf("не удалось записать preload-манифест в сессию: %v", err)
	}
	s := &Session{
		ID:  id,
		Dir: sessionDir,
		cfg: cfg,
		model: sessionRecord{
			ID:         id,
			Kind:       kind,
			ConfigPath: cfg.Source,
			Image:      cfg.Sandbox.Image,
			StartedAt:  time.Now().UTC().Format(time.RFC3339Nano),
			Proxy:      cfg.Proxy.Enabled,
		},
	}
	if err := s.persist(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Session) guestDir() string { return filepath.Join(s.Dir, "guest") }

func (s *Session) persist() error {
	raw, err := json.MarshalIndent(s.model, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := fsutil.WriteTextAtomic(filepath.Join(s.Dir, "session.json"), raw, 0o600); err != nil {
		return config.Errorf("не удалось записать session.json: %v", err)
	}
	return nil
}

func (s *Session) setProviders(ids []string) {
	s.model.Proxy = true
	s.model.Providers = append([]string(nil), ids...)
	if err := s.persist(); err != nil {
		fmt.Fprintln(os.Stderr, "[session]", err)
	}
}

// finish updates session.json with the final status; only text is written.
func (s *Session) finish(code int, runErr error) {
	s.model.EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
	exit := code
	s.model.ExitCode = &exit
	if runErr != nil {
		s.model.Error = runErr.Error()
	}
	if err := s.persist(); err != nil {
		fmt.Fprintln(os.Stderr, "[session]", err)
	}
}

// sessionSetup bundles everything that differs between a direct session and a
// session using the host-side auth proxy.
type sessionSetup struct {
	env            map[string]string
	guestConfigDir string
	network        *microsandbox.NetworkConfig
	cleanup        func()
}

// endpointBasePath returns the normalized path component of the model endpoint
// URL ("/v1"), or "" when the endpoint lives at the origin root.
func endpointBasePath(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	p := strings.TrimRight(u.Path, "/")
	if p == "/" {
		return ""
	}
	return p
}

// pruneProxyLogs keeps at most keep-1 existing session proxy.jsonl files so
// that after the new session log is created, at most keep logs remain
// (0 = keep all). Session directories and session.json are never deleted.
func pruneProxyLogs(sessionsDir string, keep int) {
	pruneProjectLogs(sessionsDir, keep, "")
}

func pruneProjectLogs(sessionsDir string, keep int, source string) {
	if keep <= 0 {
		return
	}
	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		return
	}
	type logFile struct {
		path    string
		modTime time.Time
	}
	files := make([]logFile, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		logPath := filepath.Join(sessionsDir, entry.Name(), "proxy.jsonl")
		info, err := os.Lstat(logPath)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if source != "" {
			raw, err := os.ReadFile(filepath.Join(sessionsDir, entry.Name(), "session.json"))
			var record sessionRecord
			if err != nil || json.Unmarshal(raw, &record) != nil || record.ConfigPath != source || record.EndedAt == "" {
				continue
			}
		}
		files = append(files, logFile{path: logPath, modTime: info.ModTime()})
	}
	if len(files) < keep {
		return
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].modTime.Equal(files[j].modTime) {
			return files[i].path < files[j].path
		}
		return files[i].modTime.Before(files[j].modTime)
	})
	removeCount := len(files) - (keep - 1)
	for i := 0; i < removeCount; i++ {
		_ = os.Remove(files[i].path)
	}
}

// prepareSession creates the per-session environment. In direct mode no extra
// resources are started. With a non-empty [proxy] section (cfg.Proxy.Enabled)
// it starts the loopback auth proxy, writes its audit log into the session
// directory, materializes a secret-free OpenCode config directory, and
// switches the VM network policy to "host proxy port only".
func prepareSession(cfg *config.Config, session *Session) (*sessionSetup, error) {
	if !cfg.Proxy.Enabled {
		env := guestEnv(cfg)
		if cfg.Endpoint.SchemeName() == "https" && cfg.Endpoint.InsecureSkipVerify {
			// Explicit [endpoint].insecure_skip_verify for direct HTTPS access.
			env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"
		}
		return &sessionSetup{
			env:            env,
			guestConfigDir: cfg.OpenCode.ConfigDir,
			network:        BuildNetwork(cfg),
			cleanup:        func() {},
		}, nil
	}

	plan, err := opencodecfg.Prepare(cfg)
	if err != nil {
		return nil, err
	}
	planProviders := plan.Providers()
	if len(planProviders) == 0 {
		return nil, config.Errorf("auth-прокси: нет провайдеров для проксирования")
	}
	providerIDs := make([]string, 0, len(planProviders))
	providers := make([]authproxy.Provider, 0, len(planProviders))
	for _, p := range planProviders {
		providerIDs = append(providerIDs, p.ID)
		providers = append(providers, authproxy.Provider{ID: p.ID, Token: p.Token, APIKey: p.APIKey})
	}
	caPEM, err := cfg.CACertPEM()
	if err != nil {
		return nil, err
	}

	pruneProjectLogs(cfg.Sandbox.SessionsDir, cfg.Limits.MaxAuditLogs, cfg.Source)
	auditPath := filepath.Join(session.Dir, "proxy.jsonl")
	auditFile, err := os.OpenFile(auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, config.Errorf("auth-прокси: не удалось создать журнал %s: %v", auditPath, err)
	}
	_ = auditFile.Chmod(0o600)

	upstreamOrigin := cfg.Endpoint.SchemeName() + "://" + net.JoinHostPort(cfg.Endpoint.Host, strconv.Itoa(cfg.Endpoint.Port))
	basePath := endpointBasePath(cfg.Endpoint.URL)
	proxy, err := authproxy.Start(authproxy.Options{
		UpstreamURL:          upstreamOrigin,
		BasePath:             basePath,
		AllowPaths:           cfg.Proxy.AllowPaths,
		MaxBodyBytes:         cfg.Proxy.MaxBodyBytes,
		MaxRequestsPerMinute: cfg.Proxy.MaxRequestsPerMinute,
		MaxRequestsTotal:     cfg.Proxy.MaxRequestsTotal,
		MaxConcurrent:        cfg.Proxy.MaxConcurrent,
		UpstreamTimeout:      time.Duration(cfg.Proxy.UpstreamTimeoutSec) * time.Second,
		RootCAsPEM:           caPEM,
		InsecureSkipVerify:   cfg.Endpoint.InsecureSkipVerify,
		Providers:            providers,
		AuditWriter:          auditFile,
	})
	if err != nil {
		_ = auditFile.Close()
		return nil, config.Errorf("не удалось запустить auth-прокси: %v", err)
	}
	closeProxy := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = proxy.Close(shutdownCtx)
		_ = auditFile.Close()
	}

	proxyURL := "http://host.microsandbox.internal:" + strconv.Itoa(proxy.Port()) + basePath
	guestConfigDir, proxyEnv, removeGuestConfig, err := plan.Materialize(proxyURL)
	if err != nil {
		closeProxy()
		return nil, err
	}
	session.setProviders(providerIDs)
	env := guestEnv(cfg)
	for key, value := range proxyEnv {
		env[key] = value
	}
	// Doctor probes the same proxied path OpenCode uses.
	env["OCJAIL_MODEL_URL"] = proxyURL
	env["OCJAIL_MODEL_TOKEN"] = planProviders[0].Token
	env["OCJAIL_MODEL_PROXY"] = "1"

	fmt.Printf(
		"[proxy] 127.0.0.1:%d -> %s%s; провайдеров: %d; журнал: %s\n",
		proxy.Port(), upstreamOrigin, basePath, len(providers), auditPath,
	)
	cleanup := func() {
		closeProxy()
		removeGuestConfig()
	}
	return &sessionSetup{
		env:            env,
		guestConfigDir: guestConfigDir,
		network:        BuildProxyNetwork(cfg, proxy.Port()),
		cleanup:        cleanup,
	}, nil
}
