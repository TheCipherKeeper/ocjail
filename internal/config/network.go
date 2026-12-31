package config

import (
	"net"
	"strconv"
	"strings"
)

// IsValidDomain reports whether host is a syntactically valid lowercase DNS name.
func IsValidDomain(host string, minLabels int) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < minLabels {
		return false
	}
	for _, label := range labels {
		if !reDomainLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// IsIPLiteral reports whether host is an IPv4 or IPv6 literal.
func IsIPLiteral(host string) bool {
	return net.ParseIP(host) != nil
}

func isIPv4(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil
}

func parseExtraAllow(raw any) ([]HostPort, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := sliceValues(raw)
	if !ok {
		return nil, Errorf("network.extra_allow должен быть списком строк 'IP:PORT', 'domain:PORT' или '*.domain:PORT'")
	}
	result := make([]HostPort, 0, len(items))
	seen := make(map[HostPort]struct{}, len(items))
	add := func(entry HostPort) {
		if _, exists := seen[entry]; exists {
			return
		}
		seen[entry] = struct{}{}
		result = append(result, entry)
	}
	for index, item := range items {
		s, ok := item.(string)
		if !ok || !strings.Contains(s, ":") {
			return nil, Errorf(
				"network.extra_allow[%d]: ожидается 'IP:PORT', 'domain:PORT' или '*.domain:PORT' (сейчас %v)",
				index, item,
			)
		}
		// Split on the last colon (matches Python rpartition(":")).
		idx := strings.LastIndex(s, ":")
		host, portText := s[:idx], s[idx+1:]
		port, err := strconv.Atoi(portText)
		if err != nil {
			return nil, Errorf("network.extra_allow[%d]: некорректный порт %q", index, portText)
		}
		if port < 1 || port > 65535 {
			return nil, Errorf("network.extra_allow[%d]: порт вне диапазона: %d", index, port)
		}
		if strings.HasPrefix(host, "*.") {
			suffix := strings.ToLower(host[2:])
			if !IsValidDomain(suffix, 2) {
				return nil, Errorf(
					"network.extra_allow[%d]: некорректный домен-суффикс %q (нужно минимум 2 метки, например '*.example.com:443')",
					index, host,
				)
			}
			add(HostPort{Host: "*." + suffix, Port: port})
			continue
		}
		if isIPv4(host) {
			add(HostPort{Host: host, Port: port})
			continue
		}
		domain := strings.ToLower(host)
		if !IsValidDomain(domain, 1) {
			return nil, Errorf("network.extra_allow[%d]: нужен IPv4, домен или '*.домен' (%q)", index, host)
		}
		add(HostPort{Host: domain, Port: port})
	}
	return result, nil
}
