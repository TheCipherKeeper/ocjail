package app

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"ocjail/internal/config"
	"ocjail/internal/fsutil"
)

const maxOpenCodeDownloadBytes int64 = 512 * 1024 * 1024

var errNotELF = errors.New("файл не является ELF-бинарем")

// FileSHA256 returns the hex SHA-256 of a file.
func FileSHA256(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hasELFMagic(filePath string) bool {
	f, err := os.Open(filePath)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	return string(magic[:]) == "\x7fELF"
}

// validateOpenCodeELF checks that filePath is an executable Linux ELF for the
// guest architecture (the microVM runs linux/<runtime.GOARCH>). A magic-only
// check would accept an x86_64 binary on an arm64 host (or a non-Linux ELF),
// producing an image that only fails later when OpenCode starts in the VM.
func validateOpenCodeELF(filePath string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil || string(magic[:]) != "\x7fELF" {
		return errNotELF
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	ef, err := elf.NewFile(f)
	if err != nil {
		return fmt.Errorf("%w: повреждён заголовок ELF: %v", errNotELF, err)
	}
	var wantMachine elf.Machine
	var wantArch string
	switch runtime.GOARCH {
	case "amd64":
		wantMachine, wantArch = elf.EM_X86_64, "amd64"
	case "arm64":
		wantMachine, wantArch = elf.EM_AARCH64, "arm64"
	default:
		return fmt.Errorf("неподдерживаемая архитектура хоста %s", runtime.GOARCH)
	}
	if ef.Class != elf.ELFCLASS64 || ef.Data != elf.ELFDATA2LSB || ef.Machine != wantMachine {
		return fmt.Errorf(
			"ELF для другой архитектуры: нужен Linux %s (ELF64/LSB), получено %s/%s/%s",
			wantArch, ef.Class, ef.Data, ef.Machine,
		)
	}
	if ef.OSABI != elf.ELFOSABI_NONE && ef.OSABI != elf.ELFOSABI_LINUX {
		return fmt.Errorf("ELF не для Linux (OSABI %s)", ef.OSABI)
	}
	if ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN {
		return fmt.Errorf("ELF не является исполняемым файлом (тип %s)", ef.Type)
	}
	return nil
}

func isExecutableFile(filePath string) bool {
	info, err := os.Stat(filePath)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS == "windows" {
		// Windows has no POSIX execute bit; the ELF is only copied into the Linux guest.
		return true
	}
	return info.Mode().Perm()&0o111 != 0
}

func newOpenCodeHTTPClient(transport http.RoundTripper) *http.Client {
	if transport == nil {
		// Do not use http.Client.Timeout here: it also bounds reading the body,
		// which would abort a large OpenCode archive on a slow but healthy link.
		// Bound connection setup and response headers instead; cancellation is
		// handled by the caller's context.
		base, ok := http.DefaultTransport.(*http.Transport)
		if ok {
			cloned := base.Clone()
			cloned.ResponseHeaderTimeout = 120 * time.Second
			cloned.TLSHandshakeTimeout = 15 * time.Second
			cloned.ExpectContinueTimeout = 5 * time.Second
			cloned.IdleConnTimeout = 90 * time.Second
			transport = cloned
		} else {
			transport = http.DefaultTransport
		}
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if strings.ToLower(req.URL.Scheme) != "https" {
				return config.Errorf("скачивание OpenCode отклонено: редирект на небезопасный URL %q", req.URL.String())
			}
			if len(via) >= 10 {
				return errors.New("слишком много редиректов")
			}
			return nil
		},
	}
}

// Retry only transient responses to this idempotent HTTPS GET.
func requestBinary(client *http.Client, req *http.Request) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		switch resp.StatusCode {
		case 429, 502, 503, 504:
			if attempt >= 2 {
				return resp, nil
			}
			resp.Body.Close()
			select {
			case <-req.Context().Done():
				return nil, req.Context().Err()
			case <-time.After(time.Second << attempt):
			}
		default:
			return resp, nil
		}
	}
}

func binaryCacheKey(rawURL, expected string) string {
	sum := sha256.Sum256([]byte(runtime.GOARCH + "\x00" + rawURL + "\x00" + expected))
	return hex.EncodeToString(sum[:])
}

func downloadOpenCodeWithClient(ctx context.Context, rawURL, cacheDir string, client *http.Client) (string, error) {
	return downloadChecked(ctx, rawURL, cacheDir, client, "")
}

func downloadChecked(ctx context.Context, rawURL, cacheDir string, client *http.Client, expected string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || strings.ToLower(parsed.Scheme) != "https" {
		return "", config.Errorf("скачивание OpenCode разрешено только по https://: %q", rawURL)
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", config.Errorf("не удалось создать кэш OpenCode %s: %v", cacheDir, err)
	}
	if info, err := os.Lstat(cacheDir); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", config.Errorf("кэш OpenCode %s не является обычным каталогом", cacheDir)
	}
	_ = os.Chmod(cacheDir, 0o700)
	target := filepath.Join(cacheDir, "opencode")

	fmt.Printf("[opencode] скачивание с %s\n", parsed.Host)
	err = func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "ocjail")
		resp, err := requestBinary(client, req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.Request != nil && resp.Request.URL != nil && strings.ToLower(resp.Request.URL.Scheme) != "https" {
			return config.Errorf("скачивание OpenCode отклонено: редирект на небезопасный URL %q", resp.Request.URL.String())
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("HTTP %s", resp.Status)
		}
		// Unique temporary files allow concurrent apply runs and never touch sessions_dir
		// and keep the previously cached binary intact until the new one has
		// been fully downloaded, extracted and validated.
		download, err := os.CreateTemp(cacheDir, ".opencode-download-*")
		if err != nil {
			return err
		}
		tmp := download.Name()
		stagedFile, err := os.CreateTemp(cacheDir, ".opencode-stage-*")
		if err != nil {
			_ = download.Close()
			_ = os.Remove(tmp)
			return err
		}
		staged := stagedFile.Name()
		_ = stagedFile.Close()
		_ = os.Remove(staged)
		defer func() {
			_ = os.Remove(tmp)
			_ = os.Remove(staged)
			_ = os.Remove(staged + ".part")
		}()
		written, copyErr := io.Copy(download, io.LimitReader(resp.Body, maxOpenCodeDownloadBytes+1))
		closeErr := download.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if written > maxOpenCodeDownloadBytes {
			return config.Errorf(
				"скачивание OpenCode отклонено: файл больше %d MiB", maxOpenCodeDownloadBytes/(1024*1024),
			)
		}
		candidate := tmp
		if !hasELFMagic(tmp) {
			extracted, err := extractOpenCodeFromArchive(tmp, staged)
			if err != nil {
				return err
			}
			if !extracted {
				return config.Errorf("по %s скачан не ELF-бинарь и не архив с файлом opencode", rawURL)
			}
			candidate = staged
		}
		if err := validateOpenCodeELF(candidate); err != nil {
			return config.Errorf("скачанный OpenCode не подходит для гостевой microVM: %v", err)
		}
		if expected != "" {
			actual, err := FileSHA256(candidate)
			if err != nil {
				return err
			}
			if actual != expected {
				return config.Errorf("SHA-256 OpenCode не совпадает, кэш сохранён")
			}
		}
		if err := os.Chmod(candidate, 0o755); err != nil {
			return err
		}
		return os.Rename(candidate, target)
	}()
	if err != nil {
		if config.AsUserError(err) {
			return "", err
		}
		return "", config.Errorf("не удалось скачать OpenCode по %s: %v", rawURL, err)
	}
	_ = os.Chmod(target, 0o755)
	fmt.Printf("[opencode] сохранено: %s\n", target)
	return target, nil
}

func extractOpenCodeFromArchive(archivePath, target string) (bool, error) {
	if found, err := extractOpenCodeFromTar(archivePath, target); err != nil {
		return false, err
	} else if found {
		return true, nil
	}
	if found, err := extractOpenCodeFromZip(archivePath, target); err != nil {
		return false, err
	} else if found {
		return true, nil
	}
	return false, nil
}

func extractTarToTarget(reader io.Reader, target string) (bool, error) {
	tr := tar.NewReader(reader)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		if path.Base(strings.TrimSuffix(hdr.Name, "/")) != "opencode" {
			continue
		}
		if err := writeLimitedFile(tr, target, hdr.FileInfo().Mode().Perm()); err != nil {
			return false, err
		}
		return true, nil
	}
}

func extractOpenCodeFromTar(archivePath, target string) (bool, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return false, err
	}
	defer f.Close()
	br := bufio.NewReader(f)
	magic, err := br.Peek(2)
	if err == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, gzErr := gzip.NewReader(br)
		if gzErr != nil {
			return false, nil
		}
		defer gz.Close()
		found, tarErr := extractTarToTarget(gz, target)
		if tarErr != nil {
			if config.AsUserError(tarErr) {
				return false, tarErr
			}
			return false, nil
		}
		return found, nil
	}
	found, tarErr := extractTarToTarget(br, target)
	if tarErr != nil {
		if config.AsUserError(tarErr) {
			return false, tarErr
		}
		// Not a tar archive; the caller will try zip.
		return false, nil
	}
	return found, nil
}

func extractOpenCodeFromZip(archivePath, target string) (bool, error) {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return false, nil
	}
	defer zr.Close()
	for _, file := range zr.File {
		if file.FileInfo().IsDir() || strings.HasSuffix(file.Name, "/") {
			continue
		}
		if path.Base(file.Name) != "opencode" {
			continue
		}
		rc, err := file.Open()
		if err != nil {
			return false, err
		}
		writeErr := writeLimitedFile(rc, target, file.Mode().Perm())
		rc.Close()
		if writeErr != nil {
			return false, writeErr
		}
		return true, nil
	}
	return false, nil
}

func writeLimitedFile(reader io.Reader, target string, mode os.FileMode) error {
	if mode == 0 {
		mode = 0o755
	}
	partial := target + ".part"
	out, err := os.OpenFile(partial, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(out, io.LimitReader(reader, maxOpenCodeDownloadBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(partial)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(partial)
		return closeErr
	}
	if written > maxOpenCodeDownloadBytes {
		_ = os.Remove(partial)
		return config.Errorf(
			"распаковка OpenCode отклонена: файл больше %d MiB", maxOpenCodeDownloadBytes/(1024*1024),
		)
	}
	if err := os.Rename(partial, target); err != nil {
		_ = os.Remove(partial)
		return err
	}
	return nil
}

// FindOpenCodeBinary resolves/downloads the Linux ELF copied into the guest image.
// URL downloads persist under an architecture, URL and digest specific key.
func FindOpenCodeBinary(ctx context.Context, cfg *config.Config) (opencodePath string, cleanup func(), err error) {
	return findOpenCodeBinary(ctx, cfg, false)
}

func findOpenCodeBinary(ctx context.Context, cfg *config.Config, refresh bool) (opencodePath string, cleanup func(), err error) {
	cleanup = func() {}
	defer func() {
		if err != nil && cleanup != nil {
			cleanup()
			cleanup = nil
		}
	}()
	switch {
	case cfg.OpenCode.BinaryURL != "":
		key := binaryCacheKey(cfg.OpenCode.BinaryURL, cfg.OpenCode.BinarySHA256)
		if err := fsutil.EnsureSubdirectory(config.CacheDir(), 0o700, "opencode", key); err != nil {
			return "", nil, config.Errorf("не удалось подготовить кэш OpenCode %s: %v", config.CacheDir(), err)
		}
		cacheDir := filepath.Join(config.CacheDir(), "opencode", key)
		cachePath := filepath.Join(cacheDir, "opencode")
		cacheValid := false
		if info, statErr := os.Lstat(cachePath); statErr == nil && info.Mode().IsRegular() &&
			info.Mode()&os.ModeSymlink == 0 && validateOpenCodeELF(cachePath) == nil {
			cacheValid = true
			if cfg.OpenCode.BinarySHA256 != "" {
				if actual, shaErr := FileSHA256(cachePath); shaErr != nil || strings.ToLower(actual) != cfg.OpenCode.BinarySHA256 {
					cacheValid = false
				}
			}
		}
		if cacheValid && !refresh {
			fmt.Printf("[opencode] из кэша: %s\n", cachePath)
			opencodePath = cachePath
		} else {
			path, dlErr := downloadChecked(ctx, cfg.OpenCode.BinaryURL, cacheDir, newOpenCodeHTTPClient(nil), cfg.OpenCode.BinarySHA256)
			if dlErr != nil {
				return "", nil, dlErr
			}
			opencodePath = path
		}
	case cfg.OpenCode.Binary != "":
		opencodePath = cfg.OpenCode.Binary
		if !isExecutableFile(opencodePath) {
			return "", nil, config.Errorf(
				"[opencode].binary не найден или не исполняется: %s\n  Укажи локальный ELF-бинарь или https:// URL standalone-архива OpenCode.",
				opencodePath,
			)
		}
	default:
		candidate, lookErr := exec.LookPath("opencode")
		if lookErr != nil {
			if home, homeErr := os.UserHomeDir(); homeErr == nil && home != "" {
				fallback := filepath.Join(home, ".opencode", "bin", "opencode")
				if isExecutableFile(fallback) {
					candidate = fallback
				}
			}
		}
		if candidate == "" {
			return "", nil, config.Errorf(
				"opencode не найден. Установи standalone OpenCode:\n  curl -fsSL https://opencode.ai/v2/install | bash\nили укажи путь/URL в [opencode].binary.",
			)
		}
		abs, absErr := filepath.Abs(candidate)
		if absErr != nil {
			abs = candidate
		}
		if real, realErr := filepath.EvalSymlinks(abs); realErr == nil {
			abs = real
		}
		opencodePath = abs
	}
	if err = validateOpenCodeELF(opencodePath); err != nil {
		if errors.Is(err, errNotELF) {
			return "", nil, config.Errorf(
				"OpenCode должен быть Linux ELF-бинарем для гостевой microVM: %s\n  На Linux подойдёт официальный install-скрипт; на macOS/Windows укажи в [opencode].binary\n  https:// URL Linux-архива под архитектуру гостя (arm64 для Apple Silicon, x64 для Windows x64).",
				opencodePath,
			)
		}
		return "", nil, config.Errorf("OpenCode не подходит для гостевой microVM (%s): %v", opencodePath, err)
	}
	if cfg.OpenCode.BinarySHA256 != "" {
		actual, shaErr := FileSHA256(opencodePath)
		if shaErr != nil {
			return "", nil, config.Errorf("не удалось вычислить SHA-256 OpenCode: %v", shaErr)
		}
		if strings.ToLower(actual) != cfg.OpenCode.BinarySHA256 {
			return "", nil, config.Errorf(
				"SHA-256 OpenCode не совпадает с [opencode].binary_sha256: ожидался %s, получен %s",
				cfg.OpenCode.BinarySHA256, actual,
			)
		}
	}
	return opencodePath, cleanup, nil
}
