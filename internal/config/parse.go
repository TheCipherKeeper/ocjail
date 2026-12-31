package config

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"io"
	"math"
	"net/url"
	"os"
	pathpkg "path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

const maxConfigFileBytes = 4 << 20

var (
	reTag         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*$`)
	reImageRef    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
	reAptPkg      = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`)
	reUVPkg       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9._,-]+\])?(?:==[A-Za-z0-9._-]+)?$`)
	rePNPMPkg     = regexp.MustCompile(`^(@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*(?:@[A-Za-z0-9._^~<>=*-]+)?$`)
	reDomainLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	reSHA256      = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	reSize        = regexp.MustCompile(`^\s*(\d+)\s*([MmGg])?\s*$`)
	reHost        = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
)

// NormalizeModelURL validates endpoint.url and returns normalized URL, host and explicit port.
func NormalizeModelURL(raw string) (string, string, int, error) {
	value := strings.TrimRight(strings.TrimSpace(raw), "/")
	if value == "" {
		return "", "", 0, Errorf("пустой endpoint.url")
	}
	if strings.ContainsAny(value, "\"'\\ \t\r\n") || containsControlChar(value) {
		return "", "", 0, Errorf("endpoint.url содержит недопустимые символы: %q", value)
	}
	u, err := url.Parse(value)
	if err != nil {
		return "", "", 0, Errorf("не удалось разобрать endpoint.url %q: %v", value, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", 0, Errorf("endpoint.url должен начинаться с http:// или https:// (сейчас: %s)", value)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", 0, Errorf("endpoint.url не должен содержать логин, пароль, query или fragment")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || !reHost.MatchString(host) {
		return "", "", 0, Errorf("некорректный хост в endpoint.url: %q", host)
	}
	portText := u.Port()
	if portText == "" {
		return "", "", 0, Errorf(
			"в endpoint.url должен быть явно указан порт, например https://192.168.77.2:8443/v1",
		)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", "", 0, Errorf("некорректный порт в endpoint.url: %s", value)
	}
	escapedPath := u.EscapedPath()
	if escapedPath != "" {
		// The auth proxy matches basePath + allow_paths against the decoded
		// request path. Reject non-normalized or percent-encoded endpoint paths
		// at config load instead of failing later when a session starts.
		if !strings.HasPrefix(escapedPath, "/") || strings.ContainsAny(escapedPath, "%\\") ||
			strings.Contains(escapedPath, "..") || pathpkg.Clean(escapedPath) != escapedPath {
			return "", "", 0, Errorf(
				"endpoint.url содержит некорректный путь %q: нужен нормализованный путь без '..', '//', '.' и percent-кодирования",
				u.Path,
			)
		}
	}
	normalized := scheme + "://" + host + ":" + strconv.Itoa(port) + escapedPath
	return normalized, host, port, nil
}

// ParseSizeMiB parses "4G", "512M", or a plain MiB integer.
func ParseSizeMiB(value any, name string) (int, error) {
	switch v := value.(type) {
	case int:
		if v <= 0 {
			return 0, Errorf("%s должен быть > 0", name)
		}
		if int64(v) > math.MaxUint32 {
			return 0, Errorf("%s слишком большой (максимум %d MiB)", name, uint64(math.MaxUint32))
		}
		return v, nil
	case int64:
		if v <= 0 {
			return 0, Errorf("%s должен быть > 0", name)
		}
		if v > math.MaxUint32 {
			return 0, Errorf("%s слишком большой (максимум %d MiB)", name, uint64(math.MaxUint32))
		}
		return int(v), nil
	case string:
		match := reSize.FindStringSubmatch(v)
		if match == nil {
			return 0, Errorf("%s: не удалось разобрать %q (пример: '4G', '512M', 4096)", name, v)
		}
		number, err := strconv.ParseUint(match[1], 10, 64)
		if err != nil {
			return 0, Errorf("%s: не удалось разобрать %q (пример: '4G', '512M', 4096)", name, v)
		}
		unit := strings.ToUpper(match[2])
		if unit == "" {
			unit = "M"
		}
		mib := number
		if unit == "G" {
			if number > math.MaxUint32/1024 {
				return 0, Errorf("%s слишком большой (максимум %d MiB)", name, uint64(math.MaxUint32))
			}
			mib = number * 1024
		}
		if mib == 0 {
			return 0, Errorf("%s должен быть > 0", name)
		}
		if mib > math.MaxUint32 {
			return 0, Errorf("%s слишком большой (максимум %d MiB)", name, uint64(math.MaxUint32))
		}
		return int(mib), nil
	default:
		return 0, Errorf("%s: ожидается размер вроде '4G' или число MiB", name)
	}
}

func checkKeys(table map[string]any, allowed []string, where string) error {
	allow := make(map[string]struct{}, len(allowed))
	for _, key := range allowed {
		allow[key] = struct{}{}
	}
	var unknown []string
	for key := range table {
		if _, ok := allow[key]; !ok {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return Errorf("%s: неизвестные ключи: %s", where, strings.Join(unknown, ", "))
	}
	return nil
}

func asTable(value any) (map[string]any, bool) {
	table, ok := value.(map[string]any)
	return table, ok
}

func tableSection(data map[string]any, key string, required bool) (map[string]any, error) {
	value, exists := data[key]
	if !exists || value == nil {
		if required {
			return nil, Errorf("в конфиге отсутствует секция [%s]", key)
		}
		return map[string]any{}, nil
	}
	table, ok := asTable(value)
	if !ok {
		return nil, Errorf("[%s] должен быть таблицей", key)
	}
	return table, nil
}

func sliceValues(value any) ([]any, bool) {
	if value == nil {
		return nil, false
	}
	rv := reflect.ValueOf(value)
	if rv.Kind() != reflect.Slice && rv.Kind() != reflect.Array {
		return nil, false
	}
	out := make([]any, rv.Len())
	for i := 0; i < rv.Len(); i++ {
		out[i] = rv.Index(i).Interface()
	}
	return out, true
}

func parsePackageList(raw any, where string, pattern *regexp.Regexp, hint string) ([]string, error) {
	items, ok := sliceValues(raw)
	if !ok || len(items) == 0 {
		return nil, Errorf("%s должен быть непустым списком строк", where)
	}
	result := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for index, item := range items {
		s, ok := item.(string)
		if !ok || !pattern.MatchString(s) {
			return nil, Errorf("%s[%d]: %s: %v", where, index, hint, item)
		}
		if _, exists := seen[s]; !exists {
			seen[s] = struct{}{}
			result = append(result, s)
		}
	}
	return result, nil
}

// ValidateCABundle verifies that path is a readable PEM certificate bundle.
func ValidateCABundle(path string) error {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return Errorf("CA-сертификат не найден: %s", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Errorf("не удалось прочитать CA-сертификат %s: %v", path, err)
	}
	return validateCABytes(raw, path)
}

func validateCABytes(raw []byte, label string) error {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return Errorf("некорректный CA-сертификат %s: PEM не содержит сертификатов", label)
	}
	return nil
}

// readConfigFile reads at most maxConfigFileBytes from path, so a growing file
// cannot bypass the size limit between stat and read.
func readConfigFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, Errorf("не удалось прочитать %s: %v", path, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return nil, Errorf("не удалось прочитать %s: %v", path, err)
	}
	if len(raw) > maxConfigFileBytes {
		return nil, Errorf(
			"файл конфига %s слишком большой (максимум %d байт)", path, maxConfigFileBytes,
		)
	}
	return raw, nil
}

// LoadConfig reads and validates ocjail.toml.
func LoadConfig(configPath string) (*Config, error) {
	abs, err := filepath.Abs(expandUser(configPath))
	if err != nil {
		return nil, Errorf("не удалось определить путь к конфигу %s: %v", configPath, err)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	rawBytes, err := readConfigFile(abs)
	if err != nil {
		return nil, err
	}
	var data map[string]any
	if _, err := toml.Decode(string(rawBytes), &data); err != nil {
		return nil, Errorf("не удалось разобрать %s: %v", abs, err)
	}
	if data == nil {
		return nil, Errorf("%s: ожидается TOML-таблица", abs)
	}
	if err := checkKeys(data, []string{"security", "sessions", "opencode", "endpoint", "image", "sandbox", "network", "proxy", "limits", "docker", "mounts"}, abs); err != nil {
		return nil, err
	}
	baseDir := filepath.Dir(abs)
	sessionsRaw, err := tableSection(data, "sessions", true)
	if err != nil {
		return nil, err
	}
	if err := checkKeys(sessionsRaw, []string{"sessions_dir"}, "[sessions]"); err != nil {
		return nil, err
	}
	rawSessionsDir, hasSessionsDir := sessionsRaw["sessions_dir"]
	if !hasSessionsDir || rawSessionsDir == nil {
		return nil, Errorf("[sessions].sessions_dir обязателен: укажи путь к каталогу сессий на хосте (например, '~/ocjail-sessions')")
	}
	sessionsDirValue, ok := rawSessionsDir.(string)
	if !ok || strings.TrimSpace(sessionsDirValue) == "" || containsControlChar(sessionsDirValue) {
		return nil, Errorf("[sessions].sessions_dir должен быть непустым путём к каталогу на хосте")
	}
	sessionsPath := resolvePath(strings.TrimSpace(sessionsDirValue), baseDir)
	if within(baseDir, sessionsPath) {
		return nil, Errorf("sessions_dir не должен находиться внутри каталога конфига/проекта: %s", sessionsPath)
	}
	homeDir := ""
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		homeDir = resolvePath(h, baseDir)
	}
	if sessionsPath == filepath.Dir(sessionsPath) || (homeDir != "" && (sessionsPath == homeDir || within(sessionsPath, homeDir))) || within(sessionsPath, baseDir) {
		return nil, Errorf("sessions_dir: недопустимый путь (корень, домашний каталог или его родитель): %s", sessionsPath)
	}

	// [endpoint]
	endpointRaw, err := tableSection(data, "endpoint", true)
	if err != nil {
		return nil, err
	}
	if err := checkKeys(endpointRaw, []string{"url", "ca_cert", "insecure_skip_verify"}, "[endpoint]"); err != nil {
		return nil, err
	}
	urlValue, ok := endpointRaw["url"].(string)
	if !ok {
		return nil, Errorf("[endpoint].url должен быть строкой")
	}
	normalizedURL, host, port, err := NormalizeModelURL(urlValue)
	if err != nil {
		return nil, err
	}
	if !isIPv4(host) && !IsValidDomain(host, 1) {
		return nil, Errorf("[endpoint].url: нужен IPv4-адрес или доменное имя (сейчас %q)", host)
	}
	scheme := "https"
	if strings.HasPrefix(normalizedURL, "http://") {
		scheme = "http"
	}
	insecureSkipVerify := false
	if rawInsecure, exists := endpointRaw["insecure_skip_verify"]; exists {
		flag, ok := rawInsecure.(bool)
		if !ok {
			return nil, Errorf("[endpoint].insecure_skip_verify должен быть true или false")
		}
		insecureSkipVerify = flag
	}
	caPath := ""
	if rawCA, exists := endpointRaw["ca_cert"]; exists && rawCA != nil {
		caValue, ok := rawCA.(string)
		if !ok {
			return nil, Errorf("[endpoint].ca_cert должен быть строкой")
		}
		caValue = strings.TrimSpace(caValue)
		if containsControlChar(caValue) {
			return nil, Errorf("[endpoint].ca_cert содержит недопустимые управляющие символы")
		}
		if caValue != "" {
			caPath = resolvePath(caValue, baseDir)
			if err := ValidateCABundle(caPath); err != nil {
				if info, statErr := os.Stat(caPath); statErr != nil || info.IsDir() {
					return nil, Errorf("[endpoint].ca_cert: файл не найден: %s", caPath)
				}
				return nil, err
			}
		}
	}
	needsCA := scheme == "https" && !insecureSkipVerify
	if needsCA && caPath == "" {
		return nil, Errorf("[endpoint].ca_cert обязателен для https:// (или явно задай insecure_skip_verify = true)")
	}
	endpoint := EndpointConfig{
		URL:                normalizedURL,
		Scheme:             scheme,
		Host:               host,
		Port:               port,
		CACert:             caPath,
		InsecureSkipVerify: insecureSkipVerify,
	}

	// [image]
	imageRaw, err := tableSection(data, "image", true)
	if err != nil {
		return nil, err
	}
	if err := checkKeys(imageRaw, []string{"apt_packages", "uv_packages", "pnpm_packages"}, "[image]"); err != nil {
		return nil, err
	}
	rawApt, exists := imageRaw["apt_packages"]
	if !exists {
		return nil, Errorf("[image].apt_packages обязателен: перечисли в нём все apt-пакеты для образа")
	}
	aptPackages, err := parsePackageList(rawApt, "[image].apt_packages", reAptPkg, "некорректное имя apt-пакета")
	if err != nil {
		return nil, err
	}
	aptSet := make(map[string]struct{}, len(aptPackages))
	for _, pkg := range aptPackages {
		aptSet[pkg] = struct{}{}
	}
	dockerRaw, err := tableSection(data, "docker", false)
	if err != nil {
		return nil, err
	}
	dockerEnabled, ok := defaultValue(dockerRaw, "enabled", true).(bool)
	if !ok {
		return nil, Errorf("[docker].enabled должен быть true или false")
	}
	var missingRequired []string
	for _, pkg := range RequiredAptPackages {
		if !dockerEnabled && pkg == "docker.io" {
			continue
		}
		if _, ok := aptSet[pkg]; !ok {
			missingRequired = append(missingRequired, pkg)
		}
	}
	if len(missingRequired) > 0 {
		return nil, Errorf("[image].apt_packages: обязательные пакеты отсутствуют: %s", strings.Join(missingRequired, ", "))
	}
	parseOptionalPackages := func(key, hint string, pattern *regexp.Regexp) ([]string, error) {
		rawList, present := imageRaw[key]
		if !present || rawList == nil {
			return nil, nil
		}
		if items, ok := sliceValues(rawList); ok && len(items) == 0 {
			return nil, nil
		}
		return parsePackageList(rawList, "[image]."+key, pattern, hint)
	}
	uvPackages, err := parseOptionalPackages("uv_packages", "некорректное имя uv-пакета", reUVPkg)
	if err != nil {
		return nil, err
	}
	pnpmPackages, err := parseOptionalPackages("pnpm_packages", "некорректное имя pnpm-пакета", rePNPMPkg)
	if err != nil {
		return nil, err
	}
	image := ImageConfig{AptPackages: aptPackages, UVPackages: uvPackages, PNPMPackages: pnpmPackages}

	// [sandbox]
	sandboxRaw, err := tableSection(data, "sandbox", false)
	if err != nil {
		return nil, err
	}
	if err := checkKeys(sandboxRaw, []string{"cpus", "memory", "root_disk"}, "[sandbox]"); err != nil {
		return nil, err
	}
	cpus := 4
	if v, exists := sandboxRaw["cpus"]; exists {
		n, ok := v.(int64)
		if !ok || n <= 0 {
			return nil, Errorf("[sandbox].cpus должен быть целым > 0")
		}
		if n > 255 {
			return nil, Errorf("[sandbox].cpus: максимум 255")
		}
		cpus = int(n)
	}
	memoryMiB, err := ParseSizeMiB(defaultValue(sandboxRaw, "memory", "4G"), "[sandbox].memory")
	if err != nil {
		return nil, err
	}
	rootDiskMiB, err := ParseSizeMiB(defaultValue(sandboxRaw, "root_disk", "20G"), "[sandbox].root_disk")
	if err != nil {
		return nil, err
	}
	imageTag := projectImagePrefix(abs, sessionsPath) + "initial"

	// [opencode]
	opencodeRaw, err := tableSection(data, "opencode", false)
	if err != nil {
		return nil, err
	}
	if err := checkKeys(opencodeRaw, []string{"binary", "binary_sha256", "config_dir"}, "[opencode]"); err != nil {
		return nil, err
	}
	binarySHA := ""
	if v, exists := opencodeRaw["binary_sha256"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, Errorf("[opencode].binary_sha256 должен быть SHA-256 из 64 hex-символов")
		}
		if s != "" {
			if !reSHA256.MatchString(s) {
				return nil, Errorf("[opencode].binary_sha256 должен быть SHA-256 из 64 hex-символов")
			}
			binarySHA = strings.ToLower(s)
		}
	}
	binaryPath := ""
	binaryURL := ""
	if v, exists := opencodeRaw["binary"]; exists && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, Errorf("[opencode].binary должен быть строкой (путь или https:// URL)")
		}
		value := strings.TrimSpace(s)
		if value != "" {
			if strings.ContainsAny(value, "\"'\\ \t\r\n") || containsControlChar(value) {
				return nil, Errorf("[opencode].binary содержит недопустимые символы: %q", value)
			}
			lowerValue := strings.ToLower(value)
			if strings.Contains(value, "://") || strings.HasPrefix(lowerValue, "http:") || strings.HasPrefix(lowerValue, "https:") {
				u, err := url.Parse(value)
				if err != nil {
					return nil, Errorf("[opencode].binary: некорректный URL: %q", value)
				}
				if strings.ToLower(u.Scheme) != "https" {
					return nil, Errorf("[opencode].binary: поддерживается только https:// URL (сейчас %q)", value)
				}
				if u.Hostname() == "" || u.User != nil {
					return nil, Errorf("[opencode].binary: некорректный URL (нужен https://host/path без логина): %q", value)
				}
				if portText := u.Port(); portText != "" {
					if p, err := strconv.Atoi(portText); err != nil || p < 1 || p > 65535 {
						return nil, Errorf("[opencode].binary: некорректный порт в URL: %q", value)
					}
				}
				binaryURL = value
			} else {
				binaryPath = resolvePath(value, baseDir)
			}
		}
	}
	configDirValue := "~/.config/opencode"
	if v, exists := opencodeRaw["config_dir"]; exists {
		s, ok := v.(string)
		if !ok || strings.TrimSpace(s) == "" || containsControlChar(s) {
			return nil, Errorf("[opencode].config_dir должен быть строкой")
		}
		configDirValue = strings.TrimSpace(s)
	}
	configDir := resolvePath(configDirValue, baseDir)
	opencode := OpenCodeConfig{
		Binary:       binaryPath,
		BinaryURL:    binaryURL,
		ConfigDir:    configDir,
		BinarySHA256: binarySHA,
	}

	// [network]
	networkRaw, err := tableSection(data, "network", false)
	if err != nil {
		return nil, err
	}
	if err := checkKeys(networkRaw, []string{"extra_allow", "strict"}, "[network]"); err != nil {
		return nil, err
	}
	strict := true
	if v, exists := networkRaw["strict"]; exists {
		flag, ok := v.(bool)
		if !ok {
			return nil, Errorf("[network].strict должен быть true или false")
		}
		strict = flag
	}
	extraAllow, err := parseExtraAllow(networkRaw["extra_allow"])
	if err != nil {
		return nil, err
	}
	network := NetworkConfig{ExtraAllow: extraAllow, Strict: strict}

	// [proxy]
	proxyRaw, err := tableSection(data, "proxy", false)
	if err != nil {
		return nil, err
	}
	proxy, err := parseProxy(proxyRaw)
	if err != nil {
		return nil, err
	}

	// [limits]
	limitsRaw, err := tableSection(data, "limits", false)
	if err != nil {
		return nil, err
	}
	limits, err := parseLimits(limitsRaw)
	if err != nil {
		return nil, err
	}

	// [docker]
	if err := checkKeys(dockerRaw, []string{"enabled", "preload"}, "[docker]"); err != nil {
		return nil, err
	}
	var preload []string
	if rawPreload, exists := dockerRaw["preload"]; exists && rawPreload != nil {
		items, ok := sliceValues(rawPreload)
		if !ok {
			return nil, Errorf("[docker].preload должен быть списком имён образов")
		}
		seen := make(map[string]struct{}, len(items))
		for index, item := range items {
			s, ok := item.(string)
			if !ok || !reImageRef.MatchString(s) {
				return nil, Errorf("[docker].preload[%d]: некорректная ссылка на образ: %v", index, item)
			}
			if _, exists := seen[s]; !exists {
				seen[s] = struct{}{}
				preload = append(preload, s)
			}
		}
	}
	if !dockerEnabled && len(preload) > 0 {
		return nil, Errorf("[docker].preload должен быть пустым при enabled = false")
	}
	docker := DockerConfig{Disabled: !dockerEnabled, Preload: preload}

	mounts, err := parseMounts(data["mounts"], baseDir)
	if err != nil {
		return nil, err
	}
	security, err := parseSecurity(data)
	if err != nil {
		return nil, err
	}
	if security.Profile != "custom" {
		proxy.Enabled = true
	}
	if endpoint.Scheme == "https" && !isIPv4(endpoint.Host) && !proxy.Enabled && network.Strict {
		return nil, Errorf(
			"[endpoint].url: доменный https-endpoint в direct-режиме требует [network].strict = false или непустую секцию [proxy]",
		)
	}
	if within(sessionsPath, configDir) {
		return nil, Errorf(
			"sessions_dir не должен содержать [opencode].config_dir: %s",
			sessionsPath,
		)
	}
	if within(configDir, sessionsPath) {
		return nil, Errorf(
			"sessions_dir не должен находиться внутри [opencode].config_dir (сессии попали бы в копию конфига OpenCode): %s",
			sessionsPath,
		)
	}
	for index, mount := range mounts {
		if within(sessionsPath, mount.Source) {
			return nil, Errorf(
				"sessions_dir не должен содержать источник mounts[%d].source: %s",
				index, sessionsPath,
			)
		}
		if within(mount.Source, sessionsPath) {
			return nil, Errorf(
				"sessions_dir не должен находиться внутри источника mounts[%d].source (сессии могли бы быть изменены из microVM): %s",
				index, sessionsPath,
			)
		}
	}

	sum := sha256.Sum256(rawBytes)
	cfg := &Config{
		Security:  security,
		Source:    abs,
		RawSHA256: hex.EncodeToString(sum[:]),
		Endpoint:  endpoint,
		Network:   network,
		Image:     image,
		Docker:    docker,
		Proxy:     proxy,
		Limits:    limits,
		Sandbox: SandboxConfig{
			CPUs:        cpus,
			MemoryMiB:   memoryMiB,
			RootDiskMiB: rootDiskMiB,
			Image:       imageTag,
			SessionsDir: sessionsPath,
		},
		OpenCode: opencode,
		Mounts:   mounts,
	}
	if err := cfg.validateSecurity(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func defaultValue(table map[string]any, key string, fallback any) any {
	if v, exists := table[key]; exists {
		return v
	}
	return fallback
}
