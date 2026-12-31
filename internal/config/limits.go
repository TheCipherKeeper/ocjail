package config

import (
	"strconv"
	"strings"
	"time"
)

// parseLimits validates the optional [limits] section.
func parseLimits(raw map[string]any) (LimitsConfig, error) {
	if err := checkKeys(
		raw,
		[]string{"max_duration", "max_output_bytes", "max_tcp_connections", "max_network_mbps", "max_audit_logs"},
		"[limits]",
	); err != nil {
		return LimitsConfig{}, err
	}
	cfg := LimitsConfig{
		MaxDurationSec:    DefaultLimitsMaxDurationSec,
		MaxOutputBytes:    DefaultLimitsMaxOutputBytes,
		MaxTCPConnections: DefaultLimitsMaxTCPConns,
		MaxNetworkMbps:    0,
		MaxAuditLogs:      DefaultLimitsMaxAuditLogs,
	}
	if v, exists := raw["max_duration"]; exists {
		seconds, err := ParseDurationSeconds(v, "[limits].max_duration")
		if err != nil {
			return LimitsConfig{}, err
		}
		cfg.MaxDurationSec = seconds
	}
	if v, exists := raw["max_output_bytes"]; exists {
		n, ok := v.(int64)
		if !ok || n < 0 || n > MaxLimitsOutputBytes {
			return LimitsConfig{}, Errorf(
				"[limits].max_output_bytes должен быть целым в диапазоне 0..%d (0 = без ограничения)",
				MaxLimitsOutputBytes,
			)
		}
		cfg.MaxOutputBytes = n
	}
	if v, exists := raw["max_tcp_connections"]; exists {
		n, ok := v.(int64)
		if !ok || n < 0 || n > 65535 {
			return LimitsConfig{}, Errorf(
				"[limits].max_tcp_connections должен быть целым в диапазоне 0..65535 (0 = без ограничения)",
			)
		}
		cfg.MaxTCPConnections = int(n)
	}
	if v, exists := raw["max_network_mbps"]; exists {
		n, ok := v.(int64)
		if !ok || n < 0 || n > MaxLimitsNetworkMbps {
			return LimitsConfig{}, Errorf(
				"[limits].max_network_mbps должен быть целым в диапазоне 0..%d (0 = без ограничения)",
				MaxLimitsNetworkMbps,
			)
		}
		cfg.MaxNetworkMbps = int(n)
	}
	if v, exists := raw["max_audit_logs"]; exists {
		n, ok := v.(int64)
		if !ok || n < 0 || n > 100000 {
			return LimitsConfig{}, Errorf(
				"[limits].max_audit_logs должен быть целым в диапазоне 0..100000 (0 = хранить все)",
			)
		}
		cfg.MaxAuditLogs = int(n)
	}
	return cfg, nil
}

// ParseDurationSeconds accepts TOML integer seconds or a duration string such
// as "30m", "4h", "1h30m" or "0" (unlimited). Sub-second precision is rejected
// because microsandbox carries lifecycle limits in whole seconds.
func ParseDurationSeconds(value any, name string) (int, error) {
	toSeconds := func(seconds int64) (int, error) {
		if seconds < 0 || seconds > MaxLimitsDurationSec {
			return 0, Errorf(
				"%s должен быть в диапазоне 0..%d секунд (0 = без ограничения)",
				name, MaxLimitsDurationSec,
			)
		}
		return int(seconds), nil
	}
	switch v := value.(type) {
	case int64:
		return toSeconds(v)
	case int:
		return toSeconds(int64(v))
	case string:
		text := strings.TrimSpace(v)
		if text == "" {
			return 0, Errorf("%s: пустое значение (пример: '4h', '30m', 0)", name)
		}
		if n, err := strconv.ParseInt(text, 10, 64); err == nil {
			return toSeconds(n)
		}
		d, err := time.ParseDuration(text)
		if err != nil {
			return 0, Errorf("%s: не удалось разобрать %q (пример: '4h', '30m', 0)", name, v)
		}
		if d < 0 {
			return 0, Errorf("%s не может быть отрицательным", name)
		}
		if d%time.Second != 0 {
			return 0, Errorf("%s должен быть кратен секунде: %q", name, v)
		}
		return toSeconds(int64(d / time.Second))
	default:
		return 0, Errorf("%s: ожидается строка ('4h', '30m') или целое число секунд", name)
	}
}
