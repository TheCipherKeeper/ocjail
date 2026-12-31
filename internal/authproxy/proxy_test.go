package authproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func certPEM(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// lockedBuffer is a goroutine-safe audit sink for tests. The proxy writes audit
// entries from handler goroutines, possibly after the HTTP response is sent.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newTestProxy(t *testing.T, srv *httptest.Server, providers []Provider, modify func(*Options)) (*Server, *lockedBuffer) {
	t.Helper()
	audit := &lockedBuffer{}
	opts := Options{
		UpstreamURL:          srv.URL,
		BasePath:             "/v1",
		AllowPaths:           []string{"/models", "/chat/completions", "/custom"},
		MaxBodyBytes:         1024,
		MaxRequestsPerMinute: 100,
		UpstreamTimeout:      5 * time.Second,
		RootCAsPEM:           certPEM(srv),
		Providers:            providers,
		AuditWriter:          audit,
	}
	if modify != nil {
		modify(&opts)
	}
	proxy, err := Start(opts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Close(ctx)
	})
	return proxy, audit
}

func proxyEndpoint(proxy *Server, p string) string {
	return "http://127.0.0.1:" + itoa(proxy.Port()) + p
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestProxyInjectsKeyAndStreamsSSE(t *testing.T) {
	type seenRequest struct {
		method, path, query, host, auth, xAPIKey string
		allHeaders                               string
	}
	seen := make(chan seenRequest, 4)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var headers strings.Builder
		for k, vals := range r.Header {
			headers.WriteString(k + ":" + strings.Join(vals, ",") + "\n")
		}
		seen <- seenRequest{
			method: r.Method, path: r.URL.Path, query: r.URL.RawQuery,
			host: r.Host, auth: r.Header.Get("Authorization"), xAPIKey: r.Header.Get("X-Api-Key"),
			allHeaders: headers.String(),
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: one\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = io.WriteString(w, "data: two\n\n")
	}))
	defer upstream.Close()

	const sessionToken = "ocjail-session-token-1"
	const realKey = "real-provider-key-1"
	proxy, audit := newTestProxy(t, upstream, []Provider{{ID: "local-llm", Token: sessionToken, APIKey: realKey}}, nil)
	client := &http.Client{Timeout: 5 * time.Second}

	// POST chat/completions with Authorization Bearer.
	req, _ := http.NewRequest(http.MethodPost, proxyEndpoint(proxy, "/v1/chat/completions?x=1"), strings.NewReader(`{"stream":true}`))
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	req.Header.Set("X-Api-Key", "client-junk")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST chat/completions: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "data: one\n\ndata: two\n\n" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q", ct)
	}
	got := <-seen
	if got.method != http.MethodPost || got.path != "/v1/chat/completions" || got.query != "x=1" {
		t.Errorf("upstream request = %+v", got)
	}
	if got.auth != "Bearer "+realKey {
		t.Errorf("upstream Authorization = %q", got.auth)
	}
	if got.xAPIKey != "" {
		t.Errorf("guest X-Api-Key leaked upstream: %q", got.xAPIKey)
	}
	if got.host != strings.TrimPrefix(upstream.URL, "https://") {
		t.Errorf("upstream Host = %q, want %q", got.host, strings.TrimPrefix(upstream.URL, "https://"))
	}
	if strings.Contains(got.allHeaders, sessionToken) || strings.Contains(got.allHeaders, "client-junk") {
		t.Errorf("guest token leaked upstream in headers:\n%s", got.allHeaders)
	}

	// GET /models with X-API-Key token.
	req, _ = http.NewRequest(http.MethodGet, proxyEndpoint(proxy, "/v1/models"), nil)
	req.Header.Set("X-API-Key", sessionToken)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET models: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET models status = %d", resp.StatusCode)
	}
	got = <-seen
	if got.method != http.MethodGet || got.path != "/v1/models" || got.auth != "Bearer "+realKey {
		t.Errorf("models upstream request = %+v", got)
	}

	// Audit log: metadata only, no tokens/keys.
	auditText := audit.String()
	if strings.Contains(auditText, sessionToken) || strings.Contains(auditText, realKey) ||
		strings.Contains(auditText, "x=1") || strings.Contains(auditText, "stream") {
		t.Errorf("audit log contains sensitive/request data:\n%s", auditText)
	}
	scanner := bufio.NewScanner(strings.NewReader(auditText))
	lines := 0
	for scanner.Scan() {
		lines++
		var entry auditEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatalf("audit line is not JSON: %v", err)
		}
		if entry.Time == "" || entry.Method == "" || entry.Path == "" || entry.Status == 0 || entry.DurationMS < 0 {
			t.Errorf("incomplete audit entry: %+v", entry)
		}
		if entry.Provider != "local-llm" {
			t.Errorf("audit provider = %q", entry.Provider)
		}
	}
	if lines != 2 {
		t.Errorf("audit lines = %d, want 2", lines)
	}
}

func TestProxyHTTPUpstreamAndInsecureTLS(t *testing.T) {
	run := func(t *testing.T, upstream *httptest.Server, insecure bool) {
		audit := &lockedBuffer{}
		proxy, err := Start(Options{
			UpstreamURL: upstream.URL, BasePath: "/v1", AllowPaths: []string{"/models"},
			InsecureSkipVerify: insecure, Providers: []Provider{{ID: "p", Token: "tok", APIKey: "real"}},
			AuditWriter: audit,
		})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = proxy.Close(ctx)
		}()
		req, _ := http.NewRequest(http.MethodGet, proxyEndpoint(proxy, "/v1/models"), nil)
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer real" {
			t.Errorf("upstream Authorization = %q", r.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	t.Run("plain-http", func(t *testing.T) {
		upstream := httptest.NewServer(handler)
		defer upstream.Close()
		run(t, upstream, false)
	})
	t.Run("https-insecure", func(t *testing.T) {
		upstream := httptest.NewTLSServer(handler)
		defer upstream.Close()
		run(t, upstream, true)
	})
}

func TestProxyStripsTokenWhenProviderHasNoKey(t *testing.T) {
	var gotAuth string
	var sawHeader bool
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sawHeader = r.Header["Authorization"]
		gotAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	proxy, _ := newTestProxy(t, upstream, []Provider{{ID: "no-key", Token: "tok", APIKey: ""}}, nil)
	req, _ := http.NewRequest(http.MethodGet, proxyEndpoint(proxy, "/v1/models"), nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if sawHeader || gotAuth != "" {
		t.Errorf("Authorization must be stripped for keyless provider: present=%v value=%q", sawHeader, gotAuth)
	}
}

func TestProxyDenials(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	proxy, audit := newTestProxy(t, upstream, []Provider{{ID: "p", Token: "tok", APIKey: "real"}}, func(o *Options) {
		o.MaxBodyBytes = 64
		o.MaxRequestsPerMinute = 2
	})
	client := &http.Client{Timeout: 5 * time.Second}

	errorCode := func(resp *http.Response) string {
		t.Helper()
		defer resp.Body.Close()
		var payload struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			t.Fatalf("decode error body: %v", err)
		}
		return payload.Error.Code
	}

	// Missing / wrong token.
	resp, err := client.Get(proxyEndpoint(proxy, "/v1/models"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized || errorCode(resp) != "invalid_token" {
		t.Errorf("missing token response = %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, proxyEndpoint(proxy, "/v1/models"), nil)
	req.Header.Set("Authorization", "Bearer wrong")
	resp, _ = client.Do(req)
	if resp.StatusCode != http.StatusUnauthorized || errorCode(resp) != "invalid_token" {
		t.Errorf("wrong token response = %d", resp.StatusCode)
	}

	// Disallowed path.
	req, _ = http.NewRequest(http.MethodPost, proxyEndpoint(proxy, "/v1/admin"), nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, _ = client.Do(req)
	if resp.StatusCode != http.StatusForbidden || errorCode(resp) != "path_not_allowed" {
		t.Errorf("disallowed path response = %d", resp.StatusCode)
	}
	// Base path mismatch / traversal are rejected as path_not_allowed.
	for _, p := range []string{"/v1/models/../admin", "/v2/v1/models", "/v1"} {
		req, _ = http.NewRequest(http.MethodGet, proxyEndpoint(proxy, p), nil)
		req.Header.Set("Authorization", "Bearer tok")
		resp, _ = client.Do(req)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("path %q status = %d, want 403", p, resp.StatusCode)
		}
		resp.Body.Close()
	}
	// Wrong method for /models.
	req, _ = http.NewRequest(http.MethodPost, proxyEndpoint(proxy, "/v1/models"), nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, _ = client.Do(req)
	if resp.StatusCode != http.StatusMethodNotAllowed || errorCode(resp) != "method_not_allowed" {
		t.Errorf("POST /models response = %d", resp.StatusCode)
	}
	if allow := resp.Header.Get("Allow"); allow != "GET, HEAD" {
		t.Errorf("Allow = %q", allow)
	}

	// Oversized Content-Length.
	req, _ = http.NewRequest(http.MethodPost, proxyEndpoint(proxy, "/v1/chat/completions"), strings.NewReader(strings.Repeat("x", 100)))
	req.Header.Set("Authorization", "Bearer tok")
	resp, _ = client.Do(req)
	if resp.StatusCode != http.StatusRequestEntityTooLarge || errorCode(resp) != "body_too_large" {
		t.Errorf("oversized known-length body response = %d", resp.StatusCode)
	}

	// First rate-limited request succeeds, second (GET /models) exceeds limit=2
	// only after the known-length 413 already consumed one slot.
	req, _ = http.NewRequest(http.MethodGet, proxyEndpoint(proxy, "/v1/models"), nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, _ = client.Do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first allowed request status = %d", resp.StatusCode)
	}
	resp.Body.Close()
	req, _ = http.NewRequest(http.MethodGet, proxyEndpoint(proxy, "/v1/models"), nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, _ = client.Do(req)
	if resp.StatusCode != http.StatusTooManyRequests || errorCode(resp) != "rate_limited" {
		t.Errorf("rate limited response = %d", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") != "60" {
		t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	if !strings.Contains(audit.String(), `"status":429`) || !strings.Contains(audit.String(), `"status":401`) {
		t.Errorf("audit missing denial statuses:\n%s", audit.String())
	}
}

func TestProxyChunkedBodyTooLarge(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	proxy, _ := newTestProxy(t, upstream, []Provider{{ID: "p", Token: "tok", APIKey: "real"}}, func(o *Options) {
		o.MaxBodyBytes = 64
		o.MaxRequestsPerMinute = 100
	})
	// io.NopCloser over a strings.Reader is not recognized as a known-length
	// body by http.NewRequest, so the client sends chunked encoding.
	body := io.NopCloser(strings.NewReader(strings.Repeat("x", 256)))
	req, _ := http.NewRequest(http.MethodPost, proxyEndpoint(proxy, "/v1/chat/completions"), body)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("chunked oversized body status = %d, body=%s", resp.StatusCode, raw)
	}
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil || payload.Error.Code != "body_too_large" {
		t.Errorf("chunked oversized error = %+v, err=%v", payload, err)
	}
}

func TestProxyPassesUpstreamErrors(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"upstream says no"}`)
	}))
	defer upstream.Close()
	proxy, _ := newTestProxy(t, upstream, []Provider{{ID: "p", Token: "tok", APIKey: "bad-key"}}, nil)
	req, _ := http.NewRequest(http.MethodGet, proxyEndpoint(proxy, "/v1/models"), nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusUnauthorized || string(raw) != `{"error":"upstream says no"}` {
		t.Errorf("upstream error passthrough = %d %q", resp.StatusCode, raw)
	}
}

func proxyErrorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	return payload.Error.Code
}

func TestProxyRequestTotalLimit(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	proxy, audit := newTestProxy(t, upstream, []Provider{{ID: "p", Token: "tok", APIKey: "real"}}, func(o *Options) {
		o.MaxRequestsPerMinute = 100
		o.MaxRequestsTotal = 2
		o.MaxConcurrent = 0
	})
	client := &http.Client{Timeout: 5 * time.Second}
	do := func() *http.Response {
		req, _ := http.NewRequest(http.MethodGet, proxyEndpoint(proxy, "/v1/models"), nil)
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		return resp
	}
	for i := 0; i < 2; i++ {
		resp := do()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d status = %d, want 200", i+1, resp.StatusCode)
		}
		resp.Body.Close()
	}
	resp := do()
	if resp.StatusCode != http.StatusTooManyRequests || proxyErrorCode(t, resp) != "request_quota_exceeded" {
		t.Errorf("third request status = %d, want 429 request_quota_exceeded", resp.StatusCode)
	}
	if !strings.Contains(audit.String(), `"status":429`) {
		t.Errorf("audit missing quota rejection:\n%s", audit.String())
	}
}

func TestProxyConcurrentLimit(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	proxy, _ := newTestProxy(t, upstream, []Provider{{ID: "p", Token: "tok", APIKey: "real"}}, func(o *Options) {
		o.MaxRequestsPerMinute = 100
		o.MaxRequestsTotal = 0
		o.MaxConcurrent = 1
	})
	client := &http.Client{Timeout: 5 * time.Second}
	newReq := func() *http.Request {
		req, _ := http.NewRequest(http.MethodGet, proxyEndpoint(proxy, "/v1/models"), nil)
		req.Header.Set("Authorization", "Bearer tok")
		return req
	}

	firstResult := make(chan int, 1)
	go func() {
		resp, err := client.Do(newReq())
		if err != nil {
			firstResult <- -1
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		firstResult <- resp.StatusCode
	}()
	<-started

	resp, err := client.Do(newReq())
	if err != nil {
		t.Fatalf("second request: %v", err)
	}
	if resp.StatusCode != http.StatusTooManyRequests || proxyErrorCode(t, resp) != "too_many_concurrent_requests" {
		t.Errorf("second concurrent request status = %d, want 429 too_many_concurrent_requests", resp.StatusCode)
	}

	close(release)
	if code := <-firstResult; code != http.StatusOK {
		t.Errorf("first request status = %d, want 200", code)
	}
	// The concurrency slot is released after the first response completes.
	// A fresh one-slot request must now pass; use a new upstream handler wait
	// that is already unblocked because release is closed.
	resp, err = client.Do(newReq())
	if err != nil {
		t.Fatalf("third request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("request after release status = %d, want 200", resp.StatusCode)
	}
}

func TestProxyConcurrentRequestsAudit(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	proxy, audit := newTestProxy(t, upstream, []Provider{{ID: "p", Token: "tok", APIKey: "real"}}, func(o *Options) {
		o.MaxRequestsPerMinute = 1000
	})
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, proxyEndpoint(proxy, "/v1/models"), nil)
			req.Header.Set("Authorization", "Bearer tok")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				errs <- err
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs <- &statusError{code: resp.StatusCode}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent request failed: %v", err)
	}
	// Audit is written in the handler's defer, which may run slightly after the
	// client receives the response; wait briefly for all entries.
	var lines []string
	deadline := time.Now().Add(2 * time.Second)
	for {
		lines = strings.Split(strings.TrimSpace(audit.String()), "\n")
		if len(lines) == n || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(lines) != n {
		t.Errorf("audit lines = %d, want %d", len(lines), n)
	}
	for _, line := range lines {
		var entry auditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Errorf("invalid audit line %q: %v", line, err)
		}
	}
}

type statusError struct{ code int }

func (e *statusError) Error() string { return "unexpected status " + itoa(e.code) }

func TestRateLimiterSlidingWindow(t *testing.T) {
	limiter := &rateLimiter{limit: 2, window: time.Minute}
	t0 := time.Unix(1000, 0)
	if !limiter.Allow(t0) || !limiter.Allow(t0.Add(10*time.Second)) {
		t.Fatal("first two requests must be allowed")
	}
	if limiter.Allow(t0.Add(20 * time.Second)) {
		t.Error("third request inside window must be denied")
	}
	if !limiter.Allow(t0.Add(61 * time.Second)) {
		t.Error("request after oldest entry leaves window must be allowed")
	}
	if limiter.Allow(t0.Add(62 * time.Second)) {
		t.Error("window must still contain the second request")
	}
}

func TestSanitizeAuditPath(t *testing.T) {
	long := "/v1/" + strings.Repeat("x", 2000)
	got := sanitizeAuditPath(long)
	if len(got) > maxAuditPathBytes || !strings.HasPrefix(got, "/v1/") {
		t.Errorf("long path not bounded: len=%d prefix=%q", len(got), got[:min(8, len(got))])
	}
	got = sanitizeAuditPath("/v1/\x00\n\x7fmodels")
	if got != "/v1/???models" {
		t.Errorf("control chars sanitize = %q, want /v1/???models", got)
	}
	if got := sanitizeAuditPath("/v1/models"); got != "/v1/models" {
		t.Errorf("clean path changed: %q", got)
	}
	// Multi-byte runes must not be split in the middle, including with an odd prefix.
	for _, prefix := range []string{"/v1/", "/"} {
		unicodeLong := prefix + strings.Repeat("\u00e9", 600)
		got = sanitizeAuditPath(unicodeLong)
		if len(got) > maxAuditPathBytes || !utf8.ValidString(got) {
			t.Errorf("unicode path truncation invalid (prefix %q): len=%d valid=%v", prefix, len(got), utf8.ValidString(got))
		}
	}
}

func TestProxyAuditLongPath(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	proxy, audit := newTestProxy(t, upstream, []Provider{{ID: "p", Token: "tok", APIKey: "real"}}, nil)
	longPath := "/v1/" + strings.Repeat("x", 1500)
	req, _ := http.NewRequest(http.MethodGet, proxyEndpoint(proxy, longPath), nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	deadline := time.Now().Add(2 * time.Second)
	for audit.String() == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	var entry auditEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(audit.String())), &entry); err != nil {
		t.Fatalf("audit entry: %v (%q)", err, audit.String())
	}
	if entry.Path == "" || len(entry.Path) > maxAuditPathBytes {
		t.Errorf("audit path length = %d, want 1..%d", len(entry.Path), maxAuditPathBytes)
	}
}

func TestServerNilAndCloseIdempotent(t *testing.T) {
	var nilServer *Server
	if nilServer.Port() != 0 {
		t.Error("nil server port must be 0")
	}
	if err := nilServer.Close(context.Background()); err != nil {
		t.Errorf("nil Close: %v", err)
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	proxy, _ := newTestProxy(t, upstream, []Provider{{ID: "p", Token: "tok", APIKey: "real"}}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := proxy.Close(ctx); err != nil {
		t.Errorf("first Close: %v", err)
	}
	if err := proxy.Close(ctx); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestStartValidation(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	base := func() Options {
		return Options{
			UpstreamURL: srv.URL, BasePath: "/v1", AllowPaths: []string{"/models"},
			RootCAsPEM: certPEM(srv), Providers: []Provider{{ID: "p", Token: "tok", APIKey: "key"}},
		}
	}
	cases := map[string]func(*Options){
		"ftp-upstream":        func(o *Options) { o.UpstreamURL = "ftp://127.0.0.1:1" },
		"https-no-ca":         func(o *Options) { o.RootCAsPEM = nil },
		"upstream-path":       func(o *Options) { o.UpstreamURL = srv.URL + "/v1" },
		"bad-basepath":        func(o *Options) { o.BasePath = "v1" },
		"bad-basepath-2":      func(o *Options) { o.BasePath = "/v1/../admin" },
		"empty-allow":         func(o *Options) { o.AllowPaths = nil },
		"bad-allow":           func(o *Options) { o.AllowPaths = []string{"/models/../admin"} },
		"allow-root":          func(o *Options) { o.AllowPaths = []string{"/"} },
		"no-providers":        func(o *Options) { o.Providers = nil },
		"empty-token":         func(o *Options) { o.Providers = []Provider{{ID: "p", Token: ""}} },
		"token-space":         func(o *Options) { o.Providers = []Provider{{ID: "p", Token: "bad token"}} },
		"token-newline":       func(o *Options) { o.Providers = []Provider{{ID: "p", Token: "bad\ntoken"}} },
		"provider-id-control": func(o *Options) { o.Providers = []Provider{{ID: "p\x00", Token: "tok"}} },
		"api-key-newline":     func(o *Options) { o.Providers = []Provider{{ID: "p", Token: "tok", APIKey: "key\r\nInjected: 1"}} },
		"api-key-nul":         func(o *Options) { o.Providers = []Provider{{ID: "p", Token: "tok", APIKey: "key\x00"}} },
		"dup-token":           func(o *Options) { o.Providers = []Provider{{ID: "a", Token: "t"}, {ID: "b", Token: "t"}} },
		"no-ca":               func(o *Options) { o.RootCAsPEM = nil },
		"bad-ca":              func(o *Options) { o.RootCAsPEM = []byte("not a cert") },
		"negative-total":      func(o *Options) { o.MaxRequestsTotal = -1 },
		"negative-concurrent": func(o *Options) { o.MaxConcurrent = -1 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			opts := base()
			mutate(&opts)
			if s, err := Start(opts); err == nil {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				_ = s.Close(ctx)
				t.Error("expected Start to fail")
			}
		})
	}
}
