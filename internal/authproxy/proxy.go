// Package authproxy implements the host-side HTTP auth proxy used by ocjail
// sessions: session tokens from the microVM are mapped to real provider API
// keys, requests are restricted to allowlisted API paths, bodies/rates are
// limited, responses (including SSE) are streamed, and an audit trail records
// request metadata without bodies, tokens or keys.
package authproxy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultMaxBodyBytes         = int64(8 << 20)
	defaultMaxRequestsPerMinute = 120
	defaultUpstreamTimeout      = 300 * time.Second
	maxAuditPathBytes           = 512
)

// Provider binds a guest session token to a real upstream API key.
type Provider struct {
	ID     string
	Token  string
	APIKey string
}

// Options configures a session proxy. Zero limits use safe defaults.
type Options struct {
	// UpstreamURL is the upstream origin, e.g. "https://192.168.77.2:8443".
	UpstreamURL string
	// BasePath is the endpoint base path, e.g. "/v1" (may be empty).
	BasePath             string
	AllowPaths           []string // endpoint-relative exact paths, e.g. "/models"
	MaxBodyBytes         int64
	MaxRequestsPerMinute int
	MaxRequestsTotal     int           // 0 = unlimited
	MaxConcurrent        int           // 0 = unlimited
	UpstreamTimeout      time.Duration // response-header timeout
	RootCAsPEM           []byte
	InsecureSkipVerify   bool // explicit opt-out of upstream TLS verification (https only)
	Providers            []Provider
	AuditWriter          io.Writer
}

type providerContextKey struct{}

// Server is a running loopback-only auth proxy.
type Server struct {
	listener      net.Listener
	httpServer    *http.Server
	port          int
	basePath      string
	allowed       map[string]struct{}
	maxBodyBytes  int64
	limiter       *rateLimiter
	maxTotal      int
	totalMu       sync.Mutex
	total         int
	sem           chan struct{}
	maxConcurrent int
	providers     map[[32]byte]Provider
	reverseProxy  *httputil.ReverseProxy
	transport     *http.Transport
	auditMu       sync.Mutex
	audit         io.Writer
}

// Start validates opts, binds 127.0.0.1:0 and starts serving in a goroutine.
func Start(opts Options) (*Server, error) {
	s, err := newServer(opts)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("auth-прокси: не удалось занять loopback-порт: %w", err)
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		return nil, errors.New("auth-прокси: не удалось определить локальный порт")
	}
	s.listener = listener
	s.port = tcpAddr.Port
	s.httpServer = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		IdleTimeout:       90 * time.Second,
	}
	go func() {
		_ = s.httpServer.Serve(listener)
	}()
	return s, nil
}

// Port returns the loopback TCP port the proxy is listening on.
func (s *Server) Port() int {
	if s == nil {
		return 0
	}
	return s.port
}

// Close gracefully shuts down the proxy; if ctx expires it force-closes it.
// Idle upstream keep-alive connections are closed as well, so a finished
// session does not leave sockets to the model endpoint open.
func (s *Server) Close(ctx context.Context) error {
	if s == nil || s.httpServer == nil {
		return nil
	}
	err := s.httpServer.Shutdown(ctx)
	if err != nil {
		_ = s.httpServer.Close()
	}
	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}
	return err
}

func newServer(opts Options) (*Server, error) {
	target, err := url.Parse(strings.TrimSpace(opts.UpstreamURL))
	if err != nil || (target.Scheme != "https" && target.Scheme != "http") || target.Host == "" || target.User != nil ||
		(target.Path != "" && target.Path != "/") || target.RawQuery != "" || target.Fragment != "" {
		return nil, fmt.Errorf("auth-прокси: upstream URL должен быть http:// или https://host:port без пути: %q", opts.UpstreamURL)
	}
	target.Path = ""
	basePath := strings.TrimRight(strings.TrimSpace(opts.BasePath), "/")
	if basePath != "" {
		if !strings.HasPrefix(basePath, "/") || path.Clean(basePath) != basePath || strings.Contains(basePath, "..") {
			return nil, fmt.Errorf("auth-прокси: некорректный base path %q", opts.BasePath)
		}
	}
	if len(opts.AllowPaths) == 0 {
		return nil, errors.New("auth-прокси: allow_paths не должен быть пустым")
	}
	allowed := make(map[string]struct{}, len(opts.AllowPaths))
	for _, rel := range opts.AllowPaths {
		if !strings.HasPrefix(rel, "/") || rel == "/" || path.Clean(rel) != rel || strings.Contains(rel, "..") {
			return nil, fmt.Errorf("auth-прокси: некорректный allow path %q", rel)
		}
		allowed[rel] = struct{}{}
	}
	if len(opts.Providers) == 0 {
		return nil, errors.New("auth-прокси: нет ни одного provider-токена")
	}
	providers := make(map[[32]byte]Provider, len(opts.Providers))
	for _, provider := range opts.Providers {
		if strings.TrimSpace(provider.ID) == "" || strings.TrimSpace(provider.Token) == "" {
			return nil, errors.New("auth-прокси: provider должен иметь непустые ID и Token")
		}
		if hasControlChars(provider.ID) {
			return nil, errors.New("auth-прокси: ID provider содержит управляющие символы")
		}
		if invalidToken(provider.Token) {
			return nil, errors.New("auth-прокси: токен provider содержит пробелы или управляющие символы")
		}
		if hasControlChars(provider.APIKey) {
			return nil, errors.New("auth-прокси: API-ключ provider содержит управляющие символы")
		}
		hash := sha256.Sum256([]byte(provider.Token))
		if _, exists := providers[hash]; exists {
			return nil, errors.New("auth-прокси: обнаружен дублирующийся токен provider")
		}
		providers[hash] = provider
	}
	var tlsConfig *tls.Config
	if target.Scheme == "https" {
		tlsConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: opts.InsecureSkipVerify, //nolint:gosec // explicit [endpoint].insecure_skip_verify
		}
		if len(opts.RootCAsPEM) > 0 {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(opts.RootCAsPEM) {
				return nil, errors.New("auth-прокси: некорректный CA-сертификат upstream")
			}
			tlsConfig.RootCAs = pool
		} else if !opts.InsecureSkipVerify {
			return nil, errors.New("auth-прокси: не передан CA-сертификат upstream")
		}
	}
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	maxRPM := opts.MaxRequestsPerMinute
	if maxRPM <= 0 {
		maxRPM = defaultMaxRequestsPerMinute
	}
	upstreamTimeout := opts.UpstreamTimeout
	if upstreamTimeout <= 0 {
		upstreamTimeout = defaultUpstreamTimeout
	}
	if opts.MaxRequestsTotal < 0 {
		return nil, errors.New("auth-прокси: max_requests_total не может быть отрицательным")
	}
	if opts.MaxConcurrent < 0 {
		return nil, errors.New("auth-прокси: max_concurrent_requests не может быть отрицательным")
	}
	audit := opts.AuditWriter
	if audit == nil {
		audit = io.Discard
	}

	transport := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     target.Scheme == "https",
		DisableCompression:    true,
		ResponseHeaderTimeout: upstreamTimeout,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
	}

	s := &Server{
		basePath:      basePath,
		allowed:       allowed,
		maxBodyBytes:  maxBody,
		limiter:       &rateLimiter{limit: maxRPM, window: time.Minute},
		maxTotal:      opts.MaxRequestsTotal,
		maxConcurrent: opts.MaxConcurrent,
		providers:     providers,
		transport:     transport,
		audit:         audit,
	}
	if s.maxConcurrent > 0 {
		s.sem = make(chan struct{}, s.maxConcurrent)
	}
	s.reverseProxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			provider, _ := pr.In.Context().Value(providerContextKey{}).(Provider)
			pr.SetURL(target)
			pr.Out.Host = target.Host
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("X-Api-Key")
			pr.Out.Header.Del("Proxy-Authorization")
			if provider.APIKey != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+provider.APIKey)
			}
		},
		Transport:     transport,
		FlushInterval: -1, // stream SSE immediately
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds ocjail proxy limit")
				return
			}
			writeJSONError(w, http.StatusBadGateway, "upstream_error", "upstream model endpoint request failed")
		},
	}
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	sw := &statusWriter{ResponseWriter: w}
	providerID := ""
	defer func() {
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		s.writeAudit(auditEntry{
			Time:       started.UTC().Format(time.RFC3339Nano),
			Provider:   providerID,
			Method:     r.Method,
			Path:       sanitizeAuditPath(r.URL.Path),
			Status:     status,
			Bytes:      sw.bytes,
			DurationMS: time.Since(started).Milliseconds(),
		})
	}()

	provider, ok := s.lookupToken(extractToken(r))
	if !ok {
		writeJSONError(sw, http.StatusUnauthorized, "invalid_token", "missing or invalid ocjail proxy token")
		return
	}
	providerID = provider.ID

	rel, ok := s.matchPath(r.URL.Path)
	if !ok {
		writeJSONError(sw, http.StatusForbidden, "path_not_allowed", "path is not allowed by ocjail proxy")
		return
	}
	if !methodAllowed(rel, r.Method) {
		if rel == "/models" {
			sw.Header().Set("Allow", "GET, HEAD")
		} else {
			sw.Header().Set("Allow", "POST")
		}
		writeJSONError(sw, http.StatusMethodNotAllowed, "method_not_allowed", "method is not allowed for this path")
		return
	}
	if !s.limiter.Allow(time.Now()) {
		sw.Header().Set("Retry-After", "60")
		writeJSONError(sw, http.StatusTooManyRequests, "rate_limited", "request rate limit exceeded")
		return
	}
	if r.ContentLength > s.maxBodyBytes {
		writeJSONError(sw, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds ocjail proxy limit")
		return
	}
	if s.maxConcurrent > 0 {
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		default:
			writeJSONError(sw, http.StatusTooManyRequests, "too_many_concurrent_requests", "too many concurrent requests")
			return
		}
	}
	if s.maxTotal > 0 {
		s.totalMu.Lock()
		if s.total >= s.maxTotal {
			s.totalMu.Unlock()
			writeJSONError(sw, http.StatusTooManyRequests, "request_quota_exceeded", "session request quota exceeded")
			return
		}
		s.total++
		s.totalMu.Unlock()
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(sw, r.Body, s.maxBodyBytes)
	}
	ctx := context.WithValue(r.Context(), providerContextKey{}, provider)
	s.reverseProxy.ServeHTTP(sw, r.WithContext(ctx))
}

func (s *Server) lookupToken(token string) (Provider, bool) {
	if token == "" {
		return Provider{}, false
	}
	hash := sha256.Sum256([]byte(token))
	provider, ok := s.providers[hash]
	return provider, ok
}

func (s *Server) matchPath(reqPath string) (string, bool) {
	if reqPath == "" || !strings.HasPrefix(reqPath, "/") || path.Clean(reqPath) != reqPath || strings.Contains(reqPath, "..") {
		return "", false
	}
	rel := reqPath
	if s.basePath != "" {
		if !strings.HasPrefix(reqPath, s.basePath+"/") {
			return "", false
		}
		rel = strings.TrimPrefix(reqPath, s.basePath)
	}
	_, ok := s.allowed[rel]
	return rel, ok
}

func extractToken(r *http.Request) string {
	if auth := r.Header.Get("Authorization"); auth != "" {
		fields := strings.Fields(auth)
		if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") {
			return fields[1]
		}
		return ""
	}
	return strings.TrimSpace(r.Header.Get("X-API-Key"))
}

func methodAllowed(rel, method string) bool {
	if rel == "/models" {
		return method == http.MethodGet || method == http.MethodHead
	}
	return method == http.MethodPost
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func invalidToken(token string) bool {
	if hasControlChars(token) {
		return true
	}
	for _, r := range token {
		if unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

// sanitizeAuditPath bounds request paths recorded in the audit log and
// replaces control characters, so a hostile/long URL cannot bloat or break
// log processing.
func sanitizeAuditPath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > maxAuditPathBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

type auditEntry struct {
	Time       string `json:"time"`
	Provider   string `json:"provider,omitempty"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Status     int    `json:"status"`
	Bytes      int64  `json:"bytes"`
	DurationMS int64  `json:"duration_ms"`
}

func (s *Server) writeAudit(entry auditEntry) {
	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	_, _ = s.audit.Write(raw)
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status != 0 {
		return
	}
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *statusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Hijack lets ReverseProxy pass WebSocket/upgrade connections through if the
// upstream transport is ever used for one.
func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"message": message,
			"type":    "ocjail_proxy_error",
			"code":    code,
		},
	})
}

// rateLimiter is a precise sliding-window limiter: at most limit requests in
// any rolling window.
type rateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	times  []time.Time
}

func (l *rateLimiter) Allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	drop := 0
	for drop < len(l.times) && !l.times[drop].After(cutoff) {
		drop++
	}
	if drop > 0 {
		l.times = append(l.times[:0], l.times[drop:]...)
	}
	if len(l.times) >= l.limit {
		return false
	}
	l.times = append(l.times, now)
	return true
}
