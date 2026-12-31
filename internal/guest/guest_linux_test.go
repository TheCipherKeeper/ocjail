//go:build linux

package guest

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProbeHTTP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/denied", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"network_policy_denied","message":"blocked"}`))
	})
	mux.HandleFunc("/denied-text", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Request Blocked By Network Policy"))
	})
	mux.HandleFunc("/real-forbidden", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("real site forbidden"))
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cases := []struct {
		path string
		want string
	}{
		{"/ok", "reachable"},
		{"/denied", "blocked"},
		{"/denied-text", "blocked"},
		{"/real-forbidden", "reachable"},
		{"/slow", "timeout"},
	}
	for _, tc := range cases {
		got := probeHTTP(srv.URL+tc.path, 100*time.Millisecond)
		if got != tc.want {
			t.Errorf("probeHTTP(%s) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestDoctorPreservesWorkspace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".ocjail-doctor-write-test")
	if err := os.WriteFile(path, []byte("user"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := probeWrite(dir); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	data, readErr := os.ReadFile(path)
	if err != nil || readErr != nil || string(data) != "user" || len(files) != 1 {
		t.Fatal("workspace changed")
	}
	if probeHTTP("://", time.Second) != "unknown" {
		t.Fatal("request error is not proof of blocking")
	}
}

func TestIsTimeoutError(t *testing.T) {
	if !isTimeoutError(context.DeadlineExceeded) {
		t.Error("context deadline must be timeout")
	}
	if isTimeoutError(errors.New("other")) {
		t.Error("plain error is not a timeout")
	}
	if isTimeoutError(nil) {
		t.Error("nil is not a timeout")
	}
}

func TestValidPreloadEntry(t *testing.T) {
	good := preloadEntry{Ref: "postgres:17-alpine", File: "/opt/ocjail/preloads/postgres.tar"}
	if !validPreloadEntry(good) {
		t.Error("valid entry rejected")
	}
	if good.imageRef() != good.Ref {
		t.Errorf("imageRef for tagged entry = %q", good.imageRef())
	}
	digestEntry := preloadEntry{
		Ref:  "postgres@sha256:" + strings.Repeat("a", 64),
		Tag:  "index.docker.io/library/postgres:ocjail-aaaaaaaaaaaa",
		File: "/opt/ocjail/preloads/postgres-digest.tar",
	}
	if !validPreloadEntry(digestEntry) {
		t.Error("valid digest entry rejected")
	}
	if digestEntry.imageRef() != digestEntry.Tag {
		t.Errorf("imageRef for digest entry = %q, want tag", digestEntry.imageRef())
	}
	if validPreloadEntry(preloadEntry{Ref: good.Ref, File: good.File, Tag: "bad tag"}) {
		t.Error("tag with whitespace must be rejected")
	}
	if validPreloadEntry(preloadEntry{Ref: good.Ref, File: good.File, Tag: "index.docker.io/library/postgres:ocjail-aaaaaaaaaaaa"}) {
		t.Error("unexpected tag on a regular tag ref must be rejected")
	}
	digestWithoutTag := digestEntry
	digestWithoutTag.Tag = ""
	if validPreloadEntry(digestWithoutTag) {
		t.Error("digest ref without synthetic tag must be rejected")
	}
	for name, entry := range map[string]preloadEntry{
		"empty-ref":      {Ref: "", File: good.File},
		"empty-file":     {Ref: good.Ref, File: ""},
		"outside-cache":  {Ref: good.Ref, File: "/tmp/evil.tar"},
		"traversal":      {Ref: good.Ref, File: "/opt/ocjail/preloads/../evil.tar"},
		"dot-segment":    {Ref: good.Ref, File: "/opt/ocjail/preloads/./a.tar"},
		"double-slash":   {Ref: good.Ref, File: "/opt/ocjail/preloads//a.tar"},
		"nested-file":    {Ref: good.Ref, File: "/opt/ocjail/preloads/sub/a.tar"},
		"backslash":      {Ref: good.Ref, File: `/opt/ocjail/preloads/a\b.tar`},
		"trailing-slash": {Ref: good.Ref, File: "/opt/ocjail/preloads/"},
		"ref-newline":    {Ref: "postgres:17\n", File: good.File},
		"tag-backslash":  {Ref: digestEntry.Ref, File: digestEntry.File, Tag: `bad\tag`},
		"tag-with-space": {Ref: digestEntry.Ref, File: digestEntry.File, Tag: "bad tag"},
		"directory":      {Ref: good.Ref, File: "/opt/ocjail/preloads/sub"},
	} {
		// "directory" is actually a clean path and is allowed syntactically;
		// loading it will be rejected later by os.Stat/docker load.
		if name == "directory" {
			continue
		}
		if validPreloadEntry(entry) {
			t.Errorf("%s: invalid entry accepted: %+v", name, entry)
		}
	}
}

func TestProcessAlive(t *testing.T) {
	if !processAlive(os.Getpid()) {
		t.Error("current process must be alive")
	}
	if processAlive(0) || processAlive(-1) {
		t.Error("non-positive pid must not be alive")
	}
}

func TestRunCommandTimeoutAndOutput(t *testing.T) {
	stdout, stderr, err := runCommand(2*time.Second, "sh", "-c", "printf out; printf err >&2")
	if err != nil || string(stdout) != "out" || string(stderr) != "err" {
		t.Fatalf("runCommand = %q/%q/%v", stdout, stderr, err)
	}
	_, _, err = runCommand(50*time.Millisecond, "sh", "-c", "sleep 2")
	if err == nil {
		t.Error("expected timeout error")
	}
}

func TestReadPreloadManifest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, []byte(`[{"ref":"postgres:17-alpine","file":"/opt/ocjail/preloads/p.tar"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := readPreloadManifest(path)
	if err != nil || len(entries) != 1 || entries[0].Ref != "postgres:17-alpine" {
		t.Fatalf("entries = %+v, err=%v", entries, err)
	}
	if err := os.WriteFile(path, []byte(`{"not":"a list"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPreloadManifest(path); err == nil {
		t.Error("non-list manifest must fail")
	}
}

func TestLoadCAPool(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	caPEM, err := os.ReadFile(filepath.Join("..", "..", "example-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCAPool(path); err != nil {
		t.Fatalf("valid CA rejected: %v", err)
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("not a pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCAPool(empty); err == nil {
		t.Error("invalid CA accepted")
	}
	if _, err := loadCAPool(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Error("missing CA accepted")
	}
}

func TestCopyTreePreservesFilesAndSymlinks(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	dst := filepath.Join(t.TempDir(), "dst")
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "opencode.json"), []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "file.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("opencode.json", filepath.Join(src, "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(src, dst); err != nil {
		t.Fatalf("copyTree: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dst, "sub", "file.txt"))
	if err != nil || string(raw) != "hello" {
		t.Errorf("copied file = %q, %v", raw, err)
	}
	link, err := os.Readlink(filepath.Join(dst, "link.json"))
	if err != nil || link != "opencode.json" {
		t.Errorf("copied symlink = %q, %v", link, err)
	}
}

func TestGuestKernelRelease(t *testing.T) {
	if got := guestKernelRelease(); got == "" {
		t.Error("kernel release must not be empty")
	}
}
