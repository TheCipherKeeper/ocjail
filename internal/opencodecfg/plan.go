// Package opencodecfg builds a sanitized OpenCode config directory for a
// proxied session: real API keys stay on the host, while the guest copy only
// references OCJAIL_PROXY_URL and per-provider session token environment vars.
package opencodecfg

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"ocjail/internal/config"
	"ocjail/internal/jsonc"
)

const (
	proxyURLEnv     = "OCJAIL_PROXY_URL"
	maxConfigBytes  = 4 << 20
	maxKeyFileBytes = 64 << 10
)

var errFileTooLarge = errors.New("файл слишком большой")

// readLimitedFile reads at most limit bytes, failing if the file grows beyond
// the limit between open and read.
func readLimitedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%w (максимум %d байт)", errFileTooLarge, limit)
	}
	return raw, nil
}

// Provider is one proxied OpenCode provider: the guest gets Token via EnvName,
// the host auth proxy substitutes the real APIKey when forwarding upstream.
type Provider struct {
	ID      string
	EnvName string
	Token   string
	APIKey  string
}

// Plan is a prepared, validated proxy configuration. Tokens are generated once
// in Prepare and stay stable across Materialize calls.
type Plan struct {
	hostConfigDir   string
	configFileName  string
	sanitizedConfig []byte
	providers       []Provider
	secretFiles     map[string]struct{}
}

// Prepare reads the host OpenCode config, resolves keys for providers that
// point at the configured endpoint, and prepares a sanitized config document.
// It returns user-facing config errors and never prints key material.
func Prepare(cfg *config.Config) (*Plan, error) {
	configDir := cfg.OpenCode.ConfigDir
	info, err := os.Stat(configDir)
	if err != nil || !info.IsDir() {
		return nil, config.Errorf("auth-прокси: каталог [opencode].config_dir не найден: %s", configDir)
	}
	configFileName, configPath, err := findConfigFile(configDir)
	if err != nil {
		return nil, err
	}
	rawFile, err := readLimitedFile(configPath, maxConfigBytes)
	if err != nil {
		if errors.Is(err, errFileTooLarge) {
			return nil, config.Errorf("auth-прокси: файл %s слишком большой (максимум %d байт)", configPath, maxConfigBytes)
		}
		return nil, config.Errorf("auth-прокси: не удалось прочитать %s: %v", configPath, err)
	}
	strictJSON, err := jsonc.ToJSON(rawFile)
	if err != nil {
		return nil, config.Errorf("auth-прокси: не удалось разобрать %s: %v", configPath, err)
	}
	doc, err := decodeDocument(strictJSON)
	if err != nil {
		return nil, config.Errorf("auth-прокси: не удалось разобрать %s: %v", configPath, err)
	}

	plan := &Plan{
		hostConfigDir:  configDir,
		configFileName: configFileName,
		secretFiles:    map[string]struct{}{},
	}
	usedEnvNames := map[string]struct{}{}
	endpointURL := strings.TrimRight(strings.TrimSpace(cfg.Endpoint.URL), "/")
	matched := 0
	// v2 config uses providers.<id>.settings; legacy config used provider.<id>.options.
	sections := []struct {
		key         string
		settingsKey string
	}{
		{key: "providers", settingsKey: "settings"},
		{key: "provider", settingsKey: "options"},
	}
	for _, section := range sections {
		rawSection, exists := doc[section.key]
		if !exists {
			continue
		}
		providersMap, ok := rawSection.(map[string]any)
		if !ok {
			return nil, config.Errorf("auth-прокси: поле %q в %s должно быть объектом", section.key, configPath)
		}
		ids := make([]string, 0, len(providersMap))
		for id := range providersMap {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			providerObj, ok := providersMap[id].(map[string]any)
			if !ok {
				continue
			}
			settings, ok := providerObj[section.settingsKey].(map[string]any)
			if !ok {
				continue
			}
			apiKeyValue, hasKey := settings["apiKey"]
			apiKeyStr, _ := apiKeyValue.(string)
			if hasKey && apiKeyValue != nil {
				if _, ok := apiKeyValue.(string); !ok {
					return nil, config.Errorf("auth-прокси: %s.%s.%s.apiKey должен быть строкой", section.key, id, section.settingsKey)
				}
			}
			// Never copy key files referenced by any provider, even non-proxied ones.
			if filePath, ok := parseFileRef(apiKeyStr); ok {
				if resolved, resolveErr := resolveHostPath(filePath, configDir); resolveErr == nil {
					plan.secretFiles[resolved] = struct{}{}
				}
			}
			baseURL, _ := settings["baseURL"].(string)
			if baseURL == "" || strings.TrimRight(strings.TrimSpace(baseURL), "/") != endpointURL {
				// Non-endpoint providers cannot work through the restricted
				// network anyway; strip their apiKey so no secret enters the VM.
				if hasKey && apiKeyStr != "" {
					settings["apiKey"] = ""
				}
				continue
			}
			apiKey, err := resolveAPIKey(apiKeyValue, configDir, id)
			if err != nil {
				return nil, err
			}
			if filePath, ok := parseFileRef(apiKeyStr); ok {
				if resolved, resolveErr := resolveHostPath(filePath, configDir); resolveErr == nil {
					plan.secretFiles[resolved] = struct{}{}
				}
			}
			envName := uniqueEnvName(id, usedEnvNames)
			token, err := randomToken()
			if err != nil {
				return nil, config.Errorf("auth-прокси: не удалось сгенерировать токен: %v", err)
			}
			plan.providers = append(plan.providers, Provider{
				ID:      id,
				EnvName: envName,
				Token:   token,
				APIKey:  apiKey,
			})
			settings["baseURL"] = "{env:" + proxyURLEnv + "}"
			settings["apiKey"] = "{env:" + envName + "}"
			matched++
		}
	}
	if matched == 0 {
		return nil, config.Errorf(
			"auth-прокси включён, но в %s нет ни одного provider с baseURL = %s",
			configPath, endpointURL,
		)
	}
	sanitized, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, config.Errorf("auth-прокси: не удалось сериализовать конфиг: %v", err)
	}
	plan.sanitizedConfig = append(sanitized, '\n')
	return plan, nil
}

// Providers returns the proxied providers and their session tokens/real keys.
func (p *Plan) Providers() []Provider {
	return append([]Provider(nil), p.providers...)
}

// Materialize writes the sanitized OpenCode config directory and returns its
// path, guest env vars, and a cleanup function. The returned env contains
// OCJAIL_PROXY_URL and one token variable per provider.
func (p *Plan) Materialize(proxyURL string) (string, map[string]string, func(), error) {
	if strings.TrimSpace(proxyURL) == "" {
		return "", nil, nil, config.Errorf("auth-прокси: пустой proxy URL")
	}
	tmpDir, err := os.MkdirTemp("", "ocjail-opencode-*")
	if err != nil {
		return "", nil, nil, config.Errorf("auth-прокси: не удалось создать временный каталог конфига: %v", err)
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		cleanup()
		return "", nil, nil, config.Errorf("auth-прокси: не удалось выставить права на %s: %v", tmpDir, err)
	}
	if err := copyFilteredTree(p.hostConfigDir, tmpDir, p.configFileName, p.secretFiles); err != nil {
		cleanup()
		return "", nil, nil, err
	}
	configTarget := filepath.Join(tmpDir, p.configFileName)
	if err := os.WriteFile(configTarget, p.sanitizedConfig, 0o600); err != nil {
		cleanup()
		return "", nil, nil, config.Errorf("auth-прокси: не удалось записать %s: %v", configTarget, err)
	}
	env := map[string]string{proxyURLEnv: proxyURL}
	for _, provider := range p.providers {
		env[provider.EnvName] = provider.Token
	}
	return tmpDir, env, cleanup, nil
}

func findConfigFile(configDir string) (string, string, error) {
	jsoncPath := filepath.Join(configDir, "opencode.jsonc")
	jsonPath := filepath.Join(configDir, "opencode.json")
	_, jsoncErr := os.Stat(jsoncPath)
	_, jsonErr := os.Stat(jsonPath)
	hasJSONC := jsoncErr == nil
	hasJSON := jsonErr == nil
	switch {
	case hasJSONC && hasJSON:
		return "", "", config.Errorf(
			"auth-прокси: в %s найдены одновременно opencode.jsonc и opencode.json; оставь один файл", configDir,
		)
	case hasJSONC:
		return "opencode.jsonc", jsoncPath, nil
	case hasJSON:
		return "opencode.json", jsonPath, nil
	default:
		return "", "", config.Errorf(
			"auth-прокси: в %s нет opencode.json или opencode.jsonc — нечего настраивать на прокси", configDir,
		)
	}
}

func decodeDocument(strictJSON []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(strictJSON))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, fmt.Errorf("ожидается JSON-объект")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("ожидается один JSON-объект без данных после него")
		}
		return nil, err
	}
	return doc, nil
}

func parseFileRef(value string) (string, bool) {
	if !strings.HasPrefix(value, "{file:") || !strings.HasSuffix(value, "}") {
		return "", false
	}
	return strings.TrimSpace(value[len("{file:") : len(value)-1]), true
}

func parseEnvRef(value string) (string, bool) {
	if !strings.HasPrefix(value, "{env:") || !strings.HasSuffix(value, "}") {
		return "", false
	}
	return strings.TrimSpace(value[len("{env:") : len(value)-1]), true
}

func expandHome(p string) string {
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func resolveHostPath(p, baseDir string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", fmt.Errorf("пустой путь")
	}
	p = expandHome(p)
	if !filepath.IsAbs(p) {
		p = filepath.Join(baseDir, p)
	}
	p = filepath.Clean(p)
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		p = real
	}
	return p, nil
}

func validateResolvedKey(key, providerID string) (string, error) {
	if strings.ContainsAny(key, "\r\n\x00") {
		return "", config.Errorf("auth-прокси: apiKey провайдера %s содержит недопустимые управляющие символы", providerID)
	}
	return key, nil
}

func resolveAPIKey(value any, configDir, providerID string) (string, error) {
	if value == nil {
		return "", nil
	}
	s, ok := value.(string)
	if !ok {
		return "", config.Errorf("auth-прокси: apiKey провайдера %s должен быть строкой", providerID)
	}
	if s == "" {
		return "", nil
	}
	if fileRef, ok := parseFileRef(s); ok {
		keyPath, err := resolveHostPath(fileRef, configDir)
		if err != nil {
			return "", config.Errorf("auth-прокси: некорректный путь к ключу провайдера %s", providerID)
		}
		raw, err := readLimitedFile(keyPath, maxKeyFileBytes)
		if err != nil {
			if errors.Is(err, errFileTooLarge) {
				return "", config.Errorf(
					"auth-прокси: файл ключа провайдера %s слишком большой (максимум %d байт): %s",
					providerID, maxKeyFileBytes, keyPath,
				)
			}
			return "", config.Errorf("auth-прокси: не удалось прочитать ключ провайдера %s (%s): %v", providerID, keyPath, err)
		}
		key := strings.TrimSpace(string(raw))
		if key == "" {
			return "", config.Errorf("auth-прокси: файл ключа провайдера %s пуст: %s", providerID, keyPath)
		}
		return validateResolvedKey(key, providerID)
	}
	if envName, ok := parseEnvRef(s); ok {
		if envName == "" {
			return "", config.Errorf("auth-прокси: пустое имя переменной окружения в apiKey провайдера %s", providerID)
		}
		// #nosec G101 -- reading a configured secret from the host environment is intended.
		key := os.Getenv(envName)
		if key == "" {
			return "", config.Errorf(
				"auth-прокси: переменная окружения %s для apiKey провайдера %s не задана или пуста",
				envName, providerID,
			)
		}
		return validateResolvedKey(key, providerID)
	}
	return validateResolvedKey(s, providerID)
}

func envSuffix(providerID string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(providerID) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s := strings.Trim(b.String(), "_")
	if s == "" {
		return "PROVIDER"
	}
	return s
}

func uniqueEnvName(providerID string, used map[string]struct{}) string {
	base := "OCJAIL_PROXY_TOKEN_" + envSuffix(providerID)
	name := base
	for i := 2; ; i++ {
		if _, exists := used[name]; !exists {
			used[name] = struct{}{}
			return name
		}
		name = fmt.Sprintf("%s_%d", base, i)
	}
}

func randomToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func firstPathComponent(rel string) string {
	if i := strings.IndexAny(rel, `/\`); i >= 0 {
		return rel[:i]
	}
	return rel
}

// copyFilteredTree copies configDir into dst, leaving out secrets/, service.json,
// config backups, the primary config file (written sanitized separately) and
// files referenced as {file:...} API keys.
func copyFilteredTree(src, dst, configFileName string, secretFiles map[string]struct{}) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		topLevel := !strings.Contains(relSlash, "/")
		skip := false
		switch {
		case firstPathComponent(relSlash) == "secrets":
			skip = true
		case relSlash == configFileName:
			skip = true
		case topLevel && (rel == "service.json" ||
			strings.HasPrefix(rel, "opencode.json.") || strings.HasPrefix(rel, "opencode.jsonc.")):
			skip = true
		}
		if !skip && isSecretFile(path, secretFiles) {
			skip = true
		}
		if skip {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(dst, rel)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			return os.Symlink(link, target)
		case info.IsDir():
			return os.MkdirAll(target, info.Mode().Perm())
		case info.Mode().IsRegular():
			return copyFile(path, target, info.Mode().Perm())
		default:
			return fmt.Errorf("auth-proxy: неподдерживаемый тип файла в config_dir: %s", path)
		}
	})
}

func isSecretFile(path string, secretFiles map[string]struct{}) bool {
	clean := filepath.Clean(path)
	if _, ok := secretFiles[clean]; ok {
		return true
	}
	if abs, err := filepath.Abs(clean); err == nil {
		if _, ok := secretFiles[abs]; ok {
			return true
		}
	}
	if real, err := filepath.EvalSymlinks(clean); err == nil {
		if _, ok := secretFiles[real]; ok {
			return true
		}
	}
	return false
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	_ = os.Remove(dst)
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}
