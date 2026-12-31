package app

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"ocjail/internal/assets"
	"ocjail/internal/config"
	"ocjail/internal/preload"
	"ocjail/internal/registry"
)

func repoExampleCA(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "example-ca.pem"))
	if err != nil {
		t.Fatalf("read example CA: %v", err)
	}
	return raw
}

func exampleText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "ocjail.example.toml"))
	if err != nil {
		t.Fatalf("read example config: %v", err)
	}
	caPath, err := filepath.Abs(filepath.Join("..", "..", "example-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(raw), `ca_cert = "example-ca.pem"`,
		`ca_cert = `+strconv.Quote(filepath.ToSlash(caPath)), 1)
	if text == string(raw) {
		t.Fatal("example config has no ca_cert = \"example-ca.pem\" line")
	}
	return text
}

func replacePreload(text string, preload []string) string {
	start := strings.Index(text, "preload = [")
	if start < 0 {
		return text
	}
	rest := text[start:]
	end := strings.Index(rest, "]")
	if end < 0 {
		return text
	}
	if len(preload) == 0 {
		return text[:start] + "preload = []" + rest[end+1:]
	}
	var b strings.Builder
	b.WriteString("preload = [\n")
	for _, ref := range preload {
		b.WriteString("  \"" + ref + "\",\n")
	}
	b.WriteString("]")
	return text[:start] + b.String() + rest[end+1:]
}

func appTestConfig(t *testing.T, preload []string) *config.Config {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	opencodeDir := filepath.Join(root, "opencode-config")
	sessionsDir := filepath.Join(root, "sessions")
	for _, dir := range []string{cfgDir, opencodeDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	text := exampleText(t)
	text = strings.Replace(text, `sessions_dir = "~/ocjail-sessions"`, `sessions_dir = `+strconv.Quote(sessionsDir), 1)
	text = strings.Replace(text, `config_dir = "~/.config/opencode"`, `config_dir = `+strconv.Quote(opencodeDir), 1)
	text = strings.Replace(text, `binary = "~/.opencode/bin/opencode"`, `binary = ""`, 1)
	text = replacePreload(text, preload)
	path := filepath.Join(cfgDir, config.ConfigFilename)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return cfg
}

func TestEnsureSessionsDirAndEnsureApplied(t *testing.T) {
	cfg := appTestConfig(t, nil)
	if err := EnsureSessionsDir(cfg); err != nil {
		t.Fatalf("EnsureSessionsDir: %v", err)
	}
	info, err := os.Lstat(cfg.Sandbox.SessionsDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("sessions dir not created as real dir: %v", err)
	}
	if err := EnsureSessionsDir(cfg); err != nil {
		t.Fatalf("second EnsureSessionsDir: %v", err)
	}
	if err := config.EnsureApplied(cfg); err == nil {
		t.Error("EnsureApplied must fail before applied.json")
	}
	tempCA := filepath.Join(filepath.Dir(cfg.Source), "ca.pem")
	if err := os.WriteFile(tempCA, repoExampleCA(t), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Endpoint.CACert = tempCA
	if err := config.WriteAppliedMeta(cfg, "opencode-sha", "image-sha"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.AppliedMetaPath()); err != nil {
		t.Fatalf("applied.json must live in sessions_dir: %v", err)
	}
	if err := config.EnsureApplied(cfg); err != nil {
		t.Fatalf("EnsureApplied: %v", err)
	}
	if err := os.WriteFile(tempCA, []byte("not a pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := config.EnsureApplied(cfg); err == nil || !strings.Contains(err.Error(), "CA") {
		t.Fatalf("EnsureApplied must reject corrupt explicit CA, got %v", err)
	}
}

func TestEnsureSessionsDirRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require extra privileges on Windows")
	}
	cfg := appTestConfig(t, nil)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, cfg.Sandbox.SessionsDir); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSessionsDir(cfg); err == nil || !strings.Contains(err.Error(), "regular directory") {
		t.Fatalf("symlinked sessions dir must be rejected, got %v", err)
	}
}

func TestCACertPEMExplicit(t *testing.T) {
	cfg := appTestConfig(t, nil)
	if _, err := cfg.CACertPEM(); err != nil {
		t.Fatalf("valid explicit CA rejected: %v", err)
	}
	cfg.Endpoint.CACert = ""
	if _, err := cfg.CACertPEM(); err == nil {
		t.Error("empty CA path must fail")
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not a pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Endpoint.CACert = bad
	if _, err := cfg.CACertPEM(); err == nil {
		t.Error("invalid CA must fail")
	}
}

func TestPreloadFilename(t *testing.T) {
	a := preload.Filename("postgres:17-alpine")
	if !strings.HasSuffix(a, ".tar") || len(a) > 80 {
		t.Errorf("unexpected preload filename %q", a)
	}
	if a != preload.Filename("postgres:17-alpine") {
		t.Error("filename must be deterministic")
	}
	if a == preload.Filename("postgres:18-alpine") {
		t.Error("different refs must have different files")
	}
	weird := preload.Filename(strings.Repeat("a/b:c d", 12))
	if strings.ContainsAny(weird[:len(weird)-len("-")-16-4], `/: `) {
		t.Errorf("unsafe chars in filename %q", weird)
	}
	digest := sha256.Sum256([]byte("postgres:17-alpine"))
	if !strings.Contains(a, hex.EncodeToString(digest[:])[:16]) {
		t.Errorf("filename %q does not carry digest", a)
	}
}

func TestPreparePreloadArchives(t *testing.T) {
	var calls []string
	fail := false
	digestHex := strings.Repeat("a", 64)
	digestRef := "postgres@sha256:" + digestHex
	pull := func(ctx context.Context, ref, archivePath string) error {
		calls = append(calls, ref)
		if fail {
			return errors.New("registry unavailable")
		}
		return os.WriteFile(archivePath, []byte("fake-tar-"+ref), 0o600)
	}

	t.Setenv("OCJAIL_CACHE_DIR", filepath.Join(t.TempDir(), "cache"))
	cfg := &config.Config{Docker: config.DockerConfig{Preload: []string{"image-a:1", "image-b:2", digestRef}}}
	preloadDir := filepath.Join(config.CacheDir(), "preloads")
	entries, err := preparePreloadArchives(context.Background(), cfg, pull, false)
	if err != nil {
		t.Fatalf("preparePreloadArchives: %v", err)
	}
	if len(entries) != 3 || len(calls) != 3 {
		t.Fatalf("entries=%+v calls=%v", entries, calls)
	}
	for i, entry := range entries {
		if entry.Ref != cfg.Docker.Preload[i] {
			t.Errorf("entry[%d].Ref = %q", i, entry.Ref)
		}
		if !strings.HasPrefix(entry.File, config.GuestPreloadDir+"/") {
			t.Errorf("entry[%d].File = %q does not use baked preload dir", i, entry.File)
		}
		hostTar := filepath.Join(preloadDir, filepath.Base(entry.File))
		if data, err := os.ReadFile(hostTar); err != nil || string(data) != "fake-tar-"+entry.Ref {
			t.Errorf("tar %s = %q, %v", hostTar, data, err)
		}
	}
	wantTag := "index.docker.io/library/postgres:ocjail-" + digestHex[:12]
	if entries[2].Tag != wantTag {
		t.Errorf("digest tag = %q, want %q", entries[2].Tag, wantTag)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(preloadDir, "docker-preload.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifestRaw), config.GuestPreloadDir+"/") || !strings.Contains(string(manifestRaw), wantTag) {
		t.Errorf("manifest = %s", manifestRaw)
	}
	// Cached tars are reused without registry access on the next build.
	if _, err := preparePreloadArchives(context.Background(), cfg, pull, false); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 {
		t.Errorf("calls after cached build = %v, want 3", calls)
	}
	// refresh=true re-pulls, failed refresh keeps previous cached tar.
	if _, err := preparePreloadArchives(context.Background(), cfg, pull, true); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 6 {
		t.Errorf("calls after refresh = %v, want 6", calls)
	}
	fail = true
	if _, err := preparePreloadArchives(context.Background(), cfg, pull, true); err == nil {
		t.Error("expected pull failure")
	}
	firstTar := filepath.Join(preloadDir, filepath.Base(entries[0].File))
	if data, err := os.ReadFile(firstTar); err != nil || string(data) != "fake-tar-image-a:1" {
		t.Errorf("existing cache must survive failed refresh: %q, %v", data, err)
	}
}

func TestPreparePreloadArchivesSymlinkAndEmpty(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require extra privileges on Windows")
	}
	cfg := &config.Config{Docker: config.DockerConfig{Preload: []string{"image-a:1"}}}
	pull := func(_ context.Context, _ string, archivePath string) error {
		return os.WriteFile(archivePath, []byte("tar"), 0o600)
	}
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.MkdirAll(filepath.Join(root, "cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "cache", "preloads")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OCJAIL_CACHE_DIR", filepath.Join(root, "cache"))
	if _, err := preparePreloadArchives(context.Background(), cfg, pull, false); err == nil || !strings.Contains(err.Error(), "regular directory") {
		t.Fatalf("symlinked preload cache must be rejected, got %v", err)
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Errorf("files written through symlink: %v", entries)
	}
	emptyCache := filepath.Join(root, "empty-cache")
	t.Setenv("OCJAIL_CACHE_DIR", emptyCache)
	entries, err := preparePreloadArchives(context.Background(), &config.Config{}, pull, false)
	if err != nil || len(entries) != 0 {
		t.Fatalf("empty preload = %v, %v", entries, err)
	}
	raw, err := os.ReadFile(filepath.Join(emptyCache, "preloads", "docker-preload.json"))
	if err != nil || strings.TrimSpace(string(raw)) != "[]" {
		t.Errorf("empty manifest = %q, %v", raw, err)
	}
}

func makeTarGz(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeZip(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func assertOnlyCacheFile(t *testing.T, cacheDir string) {
	t.Helper()
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "opencode" {
			t.Errorf("leftover temporary file in cache: %s", entry.Name())
		}
	}
}

func TestDownloadOpenCode(t *testing.T) {
	elf := testELF()
	wrongArch := testELFForArch(testOtherArch())
	tarGz := makeTarGz(t, "opencode-linux-x64/bin/opencode", string(elf))
	zipData := makeZip(t, "opencode-linux-x64/opencode", string(elf))
	wrongArchTar := makeTarGz(t, "opencode-linux-x64/bin/opencode", string(wrongArch))
	notELFTar := makeTarGz(t, "opencode-linux-x64/bin/opencode", "#!/bin/sh\necho nope\n")
	mux := http.NewServeMux()
	mux.HandleFunc("/elf", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "ocjail" {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		_, _ = w.Write(elf)
	})
	mux.HandleFunc("/archive.tar.gz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(tarGz) })
	mux.HandleFunc("/archive.zip", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(zipData) })
	mux.HandleFunc("/wrong-arch", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(wrongArch) })
	mux.HandleFunc("/wrong-arch.tar.gz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(wrongArchTar) })
	mux.HandleFunc("/not-elf.tar.gz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(notELFTar) })
	mux.HandleFunc("/bad", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not an archive")) })
	mux.HandleFunc("/redirect-elf", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elf", http.StatusFound)
	})
	mux.HandleFunc("/redirect-http", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/opencode", http.StatusFound)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	client := newOpenCodeHTTPClient(srv.Client().Transport)

	cases := []struct {
		path string
		want []byte
	}{
		{"/elf", elf},
		{"/redirect-elf", elf},
		{"/archive.tar.gz", elf},
		{"/archive.zip", elf},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			cacheDir := filepath.Join(t.TempDir(), "cache")
			target, err := downloadOpenCodeWithClient(context.Background(), srv.URL+tc.path, cacheDir, client)
			if err != nil {
				t.Fatalf("downloadOpenCode: %v", err)
			}
			data, err := os.ReadFile(target)
			if err != nil || !bytes.Equal(data, tc.want) {
				t.Errorf("downloaded %d bytes (err=%v), want valid ELF of %d bytes", len(data), err, len(tc.want))
			}
			if runtime.GOOS != "windows" {
				info, _ := os.Stat(target)
				if info.Mode().Perm() != 0o755 {
					t.Errorf("mode = %o, want 755", info.Mode().Perm())
				}
			}
			assertOnlyCacheFile(t, cacheDir)
		})
	}

	for name, tc := range map[string]struct {
		path string
		want string
	}{
		"bad":             {"/bad", ""},
		"redirect-http":   {"/redirect-http", ""},
		"wrong-arch-elf":  {"/wrong-arch", "architecture"},
		"wrong-arch-tar":  {"/wrong-arch.tar.gz", "architecture"},
		"not-elf-archive": {"/not-elf.tar.gz", "ELF"},
	} {
		t.Run("reject-"+name, func(t *testing.T) {
			cacheDir := filepath.Join(t.TempDir(), "cache")
			target, err := downloadOpenCodeWithClient(context.Background(), srv.URL+tc.path, cacheDir, client)
			if err == nil {
				t.Fatalf("expected error, got target %s", target)
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err, tc.want)
			}
			if _, statErr := os.Stat(filepath.Join(cacheDir, "opencode")); !os.IsNotExist(statErr) {
				t.Error("failed download must not leave target")
			}
			assertOnlyCacheFile(t, cacheDir)
		})
	}

	if _, err := downloadOpenCodeWithClient(context.Background(), "http://example.com/opencode", t.TempDir(), client); err == nil {
		t.Error("plain http URL must be rejected")
	}
}

func TestDownloadOpenCodePreservesCacheOnBadUpdate(t *testing.T) {
	good := testELF()
	bad := testELFForArch(testOtherArch())
	var payload []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	client := newOpenCodeHTTPClient(srv.Client().Transport)
	cacheDir := filepath.Join(t.TempDir(), "cache")

	payload = good
	target, err := downloadOpenCodeWithClient(context.Background(), srv.URL+"/opencode", cacheDir, client)
	if err != nil {
		t.Fatalf("initial download: %v", err)
	}
	if data, _ := os.ReadFile(target); !bytes.Equal(data, good) {
		t.Fatal("initial cache content mismatch")
	}

	for name, badPayload := range map[string][]byte{
		"wrong-arch": bad,
		"not-elf":    []byte("broken archive"),
	} {
		t.Run(name, func(t *testing.T) {
			payload = badPayload
			if _, err := downloadOpenCodeWithClient(context.Background(), srv.URL+"/opencode", cacheDir, client); err == nil {
				t.Fatal("bad update must fail")
			}
			if data, err := os.ReadFile(target); err != nil || !bytes.Equal(data, good) {
				t.Errorf("previous valid cache must be preserved: len=%d err=%v", len(data), err)
			}
			assertOnlyCacheFile(t, cacheDir)
		})
	}
	// A valid update atomically replaces the cached binary.
	updated := append(append([]byte(nil), good...), []byte("-v2")...)
	payload = updated
	if _, err := downloadChecked(context.Background(), srv.URL, cacheDir, client, sha256Hex(good)); err == nil {
		t.Fatal("expected digest mismatch")
	}
	if data, err := os.ReadFile(target); err != nil || !bytes.Equal(data, good) {
		t.Fatal("failed pin check replaced valid cache")
	}
	if _, err := downloadOpenCodeWithClient(context.Background(), srv.URL+"/opencode", cacheDir, client); err != nil {
		t.Fatalf("valid update: %v", err)
	}
	if data, err := os.ReadFile(target); err != nil || !bytes.Equal(data, updated) {
		t.Errorf("valid update not applied: len=%d err=%v", len(data), err)
	}
	assertOnlyCacheFile(t, cacheDir)
}

func TestDownloadOpenCodeRejectsSymlinkedCacheDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require extra privileges on Windows")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(testELF())
	}))
	defer srv.Close()
	root := t.TempDir()
	target := filepath.Join(root, "outside")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "cache")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	client := newOpenCodeHTTPClient(srv.Client().Transport)
	if _, err := downloadOpenCodeWithClient(context.Background(), srv.URL+"/opencode", link, client); err == nil || !strings.Contains(err.Error(), "regular directory") {
		t.Fatalf("symlinked cache dir must be rejected, got %v", err)
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Errorf("files written through symlinked cache dir: %v", entries)
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestFindOpenCodeBinaryLocal(t *testing.T) {
	elf := testELF()
	dir := t.TempDir()
	bin := filepath.Join(dir, "opencode")
	if err := os.WriteFile(bin, elf, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		OpenCode: config.OpenCodeConfig{Binary: bin, BinarySHA256: sha256Hex(elf)},
	}
	found, cleanup, err := FindOpenCodeBinary(context.Background(), cfg)
	if err != nil || found != bin || cleanup == nil {
		t.Fatalf("FindOpenCodeBinary = %q, %v", found, err)
	}
	cleanup()

	brokenELF := filepath.Join(dir, "opencode-broken-elf")
	if err := os.WriteFile(brokenELF, []byte("\x7fELFopencode"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.OpenCode.BinarySHA256 = ""
	cfg.OpenCode.Binary = brokenELF
	if _, _, err := FindOpenCodeBinary(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "ELF") {
		t.Errorf("expected ELF error, got %v", err)
	}
	wrongArch := filepath.Join(dir, "opencode-wrong-arch")
	if err := os.WriteFile(wrongArch, testELFForArch(testOtherArch()), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.OpenCode.Binary = wrongArch
	if _, _, err := FindOpenCodeBinary(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "architecture") {
		t.Errorf("expected wrong-arch error, got %v", err)
	}
	cfg.OpenCode.Binary = bin
	cfg.OpenCode.BinarySHA256 = strings.Repeat("0", 64)
	if _, _, err := FindOpenCodeBinary(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Errorf("expected SHA mismatch, got %v", err)
	}
	cfg.OpenCode.BinarySHA256 = ""
	notELF := filepath.Join(dir, "not-elf")
	if err := os.WriteFile(notELF, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.OpenCode.Binary = notELF
	if _, _, err := FindOpenCodeBinary(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "ELF") {
		t.Errorf("expected ELF error, got %v", err)
	}
	if runtime.GOOS != "windows" {
		nonExec := filepath.Join(dir, "opencode-noexec")
		if err := os.WriteFile(nonExec, elf, 0o644); err != nil {
			t.Fatal(err)
		}
		cfg.OpenCode.Binary = nonExec
		if _, _, err := FindOpenCodeBinary(context.Background(), cfg); err == nil {
			t.Error("non-executable local binary must be rejected")
		}
	}
	cfg.OpenCode.Binary = filepath.Join(dir, "missing")
	if _, _, err := FindOpenCodeBinary(context.Background(), cfg); err == nil {
		t.Error("missing binary must be rejected")
	}
}

func TestNewBuilderBaseTag(t *testing.T) {
	a, err := newBuilderBaseTag()
	if err != nil {
		t.Fatal(err)
	}
	b, err := newBuilderBaseTag()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a, "ocjail-builder-base-") || !strings.HasSuffix(a, ":local") {
		t.Errorf("unexpected tag format: %q", a)
	}
	if a == b {
		t.Error("builder base tags must be unique per build")
	}
	if _, err := registry.ParseRef(a); err != nil {
		t.Errorf("builder base tag is not a valid image reference: %v", err)
	}
}

func TestEmbeddedGuestBinaries(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		bin, err := assets.GuestBinary(arch)
		if err != nil {
			t.Fatalf("GuestBinary(%s): %v", arch, err)
		}
		if len(bin) < 1<<20 || !bytes.HasPrefix(bin, []byte("\x7fELF")) {
			t.Errorf("guest binary %s is not a sizeable Linux ELF (len=%d)", arch, len(bin))
		}
	}
	if _, err := assets.GuestBinary("riscv64"); err == nil {
		t.Error("unsupported guest arch must fail")
	}
	hostBin, err := guestBinaryForHost()
	if err != nil || len(hostBin) == 0 {
		t.Errorf("guestBinaryForHost: %v", err)
	}
}
