package config

import (
	"path"
	"strings"
)

// parseProxy reads proxy settings. Standard and strict also enable the proxy when the table is empty.
func parseProxy(raw map[string]any) (ProxyConfig, error) {
	if err := checkKeys(
		raw,
		[]string{
			"allow_paths", "max_body_bytes", "max_requests_per_minute",
			"max_requests_total", "max_concurrent_requests", "upstream_timeout",
		},
		"[proxy]",
	); err != nil {
		return ProxyConfig{}, err
	}
	cfg := ProxyConfig{
		Enabled:              len(raw) > 0,
		AllowPaths:           append([]string(nil), DefaultProxyAllowPaths...),
		MaxBodyBytes:         DefaultProxyMaxBodyBytes,
		MaxRequestsPerMinute: DefaultProxyMaxRequestsPerMin,
		MaxRequestsTotal:     DefaultProxyMaxRequestsTotal,
		MaxConcurrent:        DefaultProxyMaxConcurrent,
		UpstreamTimeoutSec:   DefaultProxyUpstreamTimeoutSec,
	}
	if v, exists := raw["allow_paths"]; exists {
		paths, err := parseProxyAllowPaths(v)
		if err != nil {
			return ProxyConfig{}, err
		}
		cfg.AllowPaths = paths
	}
	if v, exists := raw["max_body_bytes"]; exists {
		n, ok := v.(int64)
		if !ok || n < 1024 || n > 1<<30 {
			return ProxyConfig{}, Errorf("[proxy].max_body_bytes must be an integer from 1024 to %d", 1<<30)
		}
		cfg.MaxBodyBytes = n
	}
	if v, exists := raw["max_requests_per_minute"]; exists {
		n, ok := v.(int64)
		if !ok || n < 1 || n > 100000 {
			return ProxyConfig{}, Errorf("[proxy].max_requests_per_minute must be an integer from 1 to 100000")
		}
		cfg.MaxRequestsPerMinute = int(n)
	}
	if v, exists := raw["max_requests_total"]; exists {
		n, ok := v.(int64)
		if !ok || n < 0 || n > 10_000_000 {
			return ProxyConfig{}, Errorf(
				"[proxy].max_requests_total must be an integer from 0 to 10000000 (0 means unlimited)",
			)
		}
		cfg.MaxRequestsTotal = int(n)
	}
	if v, exists := raw["max_concurrent_requests"]; exists {
		n, ok := v.(int64)
		if !ok || n < 1 || n > 1000 {
			return ProxyConfig{}, Errorf("[proxy].max_concurrent_requests must be an integer from 1 to 1000")
		}
		cfg.MaxConcurrent = int(n)
	}
	if v, exists := raw["upstream_timeout"]; exists {
		n, ok := v.(int64)
		if !ok || n < 1 || n > 86400 {
			// Seconds; bounds keep it a sane response-header timeout.
			return ProxyConfig{}, Errorf("[proxy].upstream_timeout must be an integer from 1 to 86400 seconds")
		}
		cfg.UpstreamTimeoutSec = int(n)
	}
	return cfg, nil
}

// parseProxyAllowPaths validates endpoint-relative API paths. Paths are
// exact (no wildcards), normalized, and cannot escape the endpoint base path.
func parseProxyAllowPaths(raw any) ([]string, error) {
	items, ok := sliceValues(raw)
	if !ok || len(items) == 0 {
		return nil, Errorf("[proxy].allow_paths must be a nonempty list of paths such as '/models'")
	}
	result := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for index, item := range items {
		p, ok := item.(string)
		if !ok || p == "" {
			return nil, Errorf("[proxy].allow_paths[%d] must be a path string", index)
		}
		if len(p) > 256 || !strings.HasPrefix(p, "/") || p == "/" || containsControlChar(p) ||
			strings.ContainsAny(p, " ?#\\") || strings.Contains(p, "*") || strings.Contains(p, "..") {
			return nil, Errorf("[proxy].allow_paths[%d]: invalid path %q", index, p)
		}
		if path.Clean(p) != p {
			return nil, Errorf("[proxy].allow_paths[%d]: path must be normalized: %q", index, p)
		}
		if _, exists := seen[p]; exists {
			continue
		}
		seen[p] = struct{}{}
		result = append(result, p)
	}
	return result, nil
}
