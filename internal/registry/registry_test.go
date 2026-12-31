package registry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

func newTestRegistry(t *testing.T) (host string, closeFn func()) {
	t.Helper()
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	host = strings.TrimPrefix(srv.URL, "http://")
	return host, srv.Close
}

func TestPullImageAndWriteDockerArchive(t *testing.T) {
	host, closeSrv := newTestRegistry(t)
	defer closeSrv()

	src, err := random.Image(2048, 2)
	if err != nil {
		t.Fatal(err)
	}
	refStr := host + "/test/app:v1"
	pushRef, err := name.ParseReference(refStr)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(pushRef, src); err != nil {
		t.Fatalf("push test image: %v", err)
	}

	ctx := context.Background()
	parsed, pulled, err := PullImage(ctx, refStr, PullOptions{Platform: PlatformForArch("amd64")})
	if err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	if parsed.String() != pushRef.String() {
		t.Errorf("parsed ref = %s, want %s", parsed, pushRef)
	}
	wantDigest, _ := src.Digest()
	gotDigest, _ := pulled.Digest()
	if wantDigest != gotDigest {
		t.Errorf("pulled digest = %s, want %s", gotDigest, wantDigest)
	}

	archive := filepath.Join(t.TempDir(), "out", "app.tar")
	if err := WriteDockerArchive(parsed, pulled, archive); err != nil {
		t.Fatalf("WriteDockerArchive: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(archive))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "app.tar" {
		t.Errorf("archive directory entries = %v, want only app.tar", entries)
	}
	loaded, err := LoadDockerArchive(archive)
	if err != nil {
		t.Fatalf("LoadDockerArchive: %v", err)
	}
	loadedLayers, _ := loaded.Layers()
	srcLayers, _ := src.Layers()
	if len(loadedLayers) != len(srcLayers) {
		t.Errorf("loaded layers = %d, want %d", len(loadedLayers), len(srcLayers))
	}
}

func TestWriteDockerArchiveWithProgress(t *testing.T) {
	img, err := random.Image(64*1024, 2)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := ParseRef("ocjail-progress:local")
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "out.tar")
	var updates []v1.Update
	err = WriteDockerArchiveWithProgress(ref, img, archive, func(update v1.Update) {
		updates = append(updates, update)
	})
	if err != nil {
		t.Fatalf("WriteDockerArchiveWithProgress: %v", err)
	}
	if len(updates) == 0 {
		t.Fatal("progress callback was never called")
	}
	last := updates[len(updates)-1]
	if last.Total <= 0 || last.Complete != last.Total {
		t.Errorf("final progress update = %+v, want Complete==Total>0", last)
	}
	if _, err := LoadDockerArchive(archive); err != nil {
		t.Errorf("archive written with progress is unreadable: %v", err)
	}
}

type countingLayer struct {
	v1.Layer
	mu     sync.Mutex
	opened int
	closed int
}

type countingReadCloser struct {
	io.ReadCloser
	onClose func()
	once    sync.Once
}

func (r *countingReadCloser) Close() error {
	r.once.Do(r.onClose)
	return r.ReadCloser.Close()
}

func (l *countingLayer) wrap(rc io.ReadCloser, err error) (io.ReadCloser, error) {
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.opened++
	l.mu.Unlock()
	return &countingReadCloser{ReadCloser: rc, onClose: func() {
		l.mu.Lock()
		l.closed++
		l.mu.Unlock()
	}}, nil
}

func (l *countingLayer) Compressed() (io.ReadCloser, error) {
	return l.wrap(l.Layer.Compressed())
}

func (l *countingLayer) Uncompressed() (io.ReadCloser, error) {
	return l.wrap(l.Layer.Uncompressed())
}

func TestWriteDockerArchiveClosesLayerReaders(t *testing.T) {
	src, err := random.Image(1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	layers, err := src.Layers()
	if err != nil || len(layers) == 0 {
		t.Fatalf("layers = %v, err=%v", layers, err)
	}
	tracked := &countingLayer{Layer: layers[0]}
	img, err := mutate.Append(empty.Image, mutate.Addendum{Layer: tracked})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := ParseRef("ocjail:close-test")
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "close-test.tar")
	if err := WriteDockerArchive(ref, img, archive); err != nil {
		t.Fatalf("WriteDockerArchive: %v", err)
	}
	tracked.mu.Lock()
	opened, closed := tracked.opened, tracked.closed
	tracked.mu.Unlock()
	if opened == 0 {
		t.Fatal("layer reader was never opened")
	}
	if closed < opened {
		t.Errorf("layer readers opened=%d closed=%d; writer leaked readers", opened, closed)
	}
}

func TestArchiveTag(t *testing.T) {
	tagRef, err := ParseRef("postgres:17-alpine")
	if err != nil {
		t.Fatal(err)
	}
	tag, err := ArchiveTag(tagRef)
	if err != nil || tag.String() != tagRef.String() {
		t.Errorf("ArchiveTag(tag) = %q, %v", tag.String(), err)
	}
	digest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	digestRef, err := ParseRef("postgres@" + digest)
	if err != nil {
		t.Fatal(err)
	}
	tag, err = ArchiveTag(digestRef)
	if err != nil {
		t.Fatalf("ArchiveTag(digest): %v", err)
	}
	want := "index.docker.io/library/postgres:ocjail-0123456789ab"
	if tag.String() != want {
		t.Errorf("ArchiveTag(digest) = %q, want %q", tag.String(), want)
	}
	preloadTag, err := PreloadTag("postgres@" + digest)
	if err != nil || preloadTag != want {
		t.Errorf("PreloadTag(digest) = %q, %v; want %q", preloadTag, err, want)
	}
	preloadTag, err = PreloadTag("postgres:17-alpine")
	if err != nil || preloadTag != "" {
		t.Errorf("PreloadTag(tag) = %q, %v; want empty", preloadTag, err)
	}
}

func TestDigestPinnedPreloadArchiveIsTagged(t *testing.T) {
	host, closeSrv := newTestRegistry(t)
	defer closeSrv()
	src, err := random.Image(1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	pushRef, err := name.ParseReference(host + "/test/digestapp:v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(pushRef, src); err != nil {
		t.Fatal(err)
	}
	digest, err := src.Digest()
	if err != nil {
		t.Fatal(err)
	}
	refStr := host + "/test/digestapp@" + digest.String()
	parsed, pulled, err := PullImage(context.Background(), refStr, PullOptions{Platform: PlatformForArch("amd64")})
	if err != nil {
		t.Fatalf("PullImage(digest): %v", err)
	}
	archive := filepath.Join(t.TempDir(), "digest.tar")
	if err := WriteDockerArchive(parsed, pulled, archive); err != nil {
		t.Fatalf("WriteDockerArchive(digest): %v", err)
	}
	manifest, err := tarball.LoadManifest(func() (io.ReadCloser, error) { return os.Open(archive) })
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	wantSuffix := ":ocjail-" + digest.Hex[:12]
	if len(manifest) != 1 || len(manifest[0].RepoTags) != 1 || !strings.HasSuffix(manifest[0].RepoTags[0], wantSuffix) {
		t.Errorf("digest archive RepoTags = %+v, want suffix %q", manifest, wantSuffix)
	}
	if _, err := LoadDockerArchive(archive); err != nil {
		t.Errorf("digest archive unreadable: %v", err)
	}
}

func TestPullImageSelectsPlatformFromIndex(t *testing.T) {
	host, closeSrv := newTestRegistry(t)
	defer closeSrv()

	amdImg, err := random.Image(1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	armImg, err := random.Image(1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{
			Add:        amdImg,
			Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}},
		},
		mutate.IndexAddendum{
			Add:        armImg,
			Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}},
		},
	)
	refStr := host + "/test/multi:latest"
	idxRef, err := name.ParseReference(refStr)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(idxRef, index); err != nil {
		t.Fatalf("push index: %v", err)
	}

	ctx := context.Background()
	_, gotAmd, err := PullImage(ctx, refStr, PullOptions{Platform: PlatformForArch("amd64")})
	if err != nil {
		t.Fatalf("pull amd64: %v", err)
	}
	wantAmd, _ := amdImg.Digest()
	gotAmdDigest, _ := gotAmd.Digest()
	if gotAmdDigest != wantAmd {
		t.Errorf("amd64 digest = %s, want %s", gotAmdDigest, wantAmd)
	}

	_, gotArm, err := PullImage(ctx, refStr, PullOptions{Platform: PlatformForArch("arm64")})
	if err != nil {
		t.Fatalf("pull arm64: %v", err)
	}
	wantArm, _ := armImg.Digest()
	gotArmDigest, _ := gotArm.Digest()
	if gotArmDigest != wantArm {
		t.Errorf("arm64 digest = %s, want %s", gotArmDigest, wantArm)
	}

	if _, _, err := PullImage(ctx, refStr, PullOptions{Platform: PlatformForArch("riscv64")}); err == nil {
		t.Error("missing platform must fail")
	}

	if _, _, err := PullImage(ctx, "://bad ref", PullOptions{}); err == nil {
		t.Error("bad reference must fail")
	}
}

func TestPullImageRejectsWrongPlatformSingleImage(t *testing.T) {
	host, closeSrv := newTestRegistry(t)
	defer closeSrv()

	img, err := random.Image(1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cf.OS = "linux"
	cf.Architecture = "arm64"
	img, err = mutate.ConfigFile(img, cf)
	if err != nil {
		t.Fatal(err)
	}
	refStr := host + "/test/arm-only:v1"
	ref, err := name.ParseReference(refStr)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatalf("push: %v", err)
	}
	if _, _, err := PullImage(context.Background(), refStr, PullOptions{Platform: PlatformForArch("amd64")}); err == nil || !strings.Contains(err.Error(), "architecture") {
		t.Fatalf("expected architecture mismatch error, got %v", err)
	}
	if _, _, err := PullImage(context.Background(), refStr, PullOptions{Platform: PlatformForArch("arm64")}); err != nil {
		t.Fatalf("matching platform must succeed: %v", err)
	}
}

func TestLoadDockerArchiveErrors(t *testing.T) {
	if _, err := LoadDockerArchive(filepath.Join(t.TempDir(), "missing.tar")); err == nil {
		t.Error("missing archive must fail")
	}
	bad := filepath.Join(t.TempDir(), "bad.tar")
	if err := os.WriteFile(bad, []byte("not a tar"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDockerArchive(bad); err == nil {
		t.Error("corrupt archive must fail")
	}
}

func TestPullImageNotFound(t *testing.T) {
	host, closeSrv := newTestRegistry(t)
	defer closeSrv()
	if _, _, err := PullImage(context.Background(), host+"/missing/image:v1", PullOptions{}); err == nil {
		t.Error("missing image must fail")
	}
}

func TestMergeEnv(t *testing.T) {
	base := []string{"PATH=/usr/bin", "HOME=/base", "KEEP=1", "EMPTY="}
	merged := MergeEnv(base, []string{"HOME=/root", "NODE_EXTRA_CA_CERTS=/ca.pem"})
	want := []string{"PATH=/usr/bin", "KEEP=1", "EMPTY=", "HOME=/root", "NODE_EXTRA_CA_CERTS=/ca.pem"}
	if strings.Join(merged, "|") != strings.Join(want, "|") {
		t.Errorf("MergeEnv = %v, want %v", merged, want)
	}
}

func makeRootfsTarGz(t *testing.T, files map[string]string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rootfs.tar.gz")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		hdr := &tar.Header{Name: "./" + name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAssembleImage(t *testing.T) {
	base, err := random.Image(2048, 1)
	if err != nil {
		t.Fatal(err)
	}
	baseCF, err := base.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	baseCF.OS = "linux"
	baseCF.Architecture = "amd64"
	baseCF.Config.Env = []string{"PATH=/usr/bin", "HOME=/base"}
	baseCF.Config.Cmd = []string{"/bin/bash"}
	baseCF.Config.WorkingDir = "/base"
	base, err = mutate.ConfigFile(base, baseCF)
	if err != nil {
		t.Fatal(err)
	}

	rootfs := makeRootfsTarGz(t, map[string]string{
		"etc/os-release":         "ID=ubuntu\n",
		"usr/local/bin/opencode": "fake-opencode",
	})
	img, err := AssembleImage(base, rootfs, []string{"HOME=/root", "NODE_EXTRA_CA_CERTS=/ca.pem"}, "/workspace")
	if err != nil {
		t.Fatalf("AssembleImage: %v", err)
	}
	baseLayers, err := base.Layers()
	if err != nil {
		t.Fatal(err)
	}
	layers, err := img.Layers()
	if err != nil || len(layers) != len(baseLayers)+1 {
		t.Fatalf("layers = %d, err=%v; want %d (base + rootfs)", len(layers), err, len(baseLayers)+1)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	if cf.Architecture != baseCF.Architecture || cf.OS != "linux" {
		t.Errorf("platform = %s/%s", cf.OS, cf.Architecture)
	}
	if cf.Config.WorkingDir != "/workspace" {
		t.Errorf("WorkingDir = %q", cf.Config.WorkingDir)
	}
	if got := strings.Join(cf.Config.Env, "|"); got != "PATH=/usr/bin|HOME=/root|NODE_EXTRA_CA_CERTS=/ca.pem" {
		t.Errorf("Env = %s", got)
	}
	if got := strings.Join(cf.Config.Cmd, " "); got != "/bin/bash" {
		t.Errorf("Cmd = %q", got)
	}
	if len(cf.RootFS.DiffIDs) != len(layers) || len(cf.History) == 0 {
		t.Errorf("rootfs/history not recorded: diffIDs=%d history=%d layers=%d", len(cf.RootFS.DiffIDs), len(cf.History), len(layers))
	}

	// Round-trip through a docker-archive tar.
	ref, err := ParseRef("ocjail:test")
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "ocjail.tar")
	if err := WriteDockerArchive(ref, img, archive); err != nil {
		t.Fatalf("WriteDockerArchive: %v", err)
	}
	loaded, err := tarball.ImageFromPath(archive, nil)
	if err != nil {
		t.Fatalf("read back archive: %v", err)
	}
	rc := mutate.Extract(loaded)
	tr := tar.NewReader(rc)
	found := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = rc.Close()
			t.Fatal(err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		data, _ := io.ReadAll(tr)
		// mutate.Extract cleans tar names with filepath.Clean, which yields
		// backslashes on Windows; normalize before asserting image paths.
		name := strings.TrimPrefix(filepath.ToSlash(hdr.Name), "./")
		found[name] = string(data)
	}
	// Drain the extract pipe so its goroutine closes layer readers (and the
	// rootfs.tar.gz handle) before TempDir cleanup runs on Windows.
	_, _ = io.Copy(io.Discard, rc)
	_ = rc.Close()
	if found["etc/os-release"] != "ID=ubuntu\n" || found["usr/local/bin/opencode"] != "fake-opencode" {
		t.Errorf("extracted rootfs = %+v", found)
	}
}

func TestAssembleImageLayersInOrder(t *testing.T) {
	base, err := random.Image(1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	layerOne := makeRootfsTarGz(t, map[string]string{"one.txt": "1"})
	layerTwo := makeRootfsTarGz(t, map[string]string{"two.txt": "2"})
	img, err := AssembleImageLayers(base, []string{layerOne, layerTwo}, []string{"HOME=/root"}, "/workspace")
	if err != nil {
		t.Fatalf("AssembleImageLayers: %v", err)
	}
	baseLayers, err := base.Layers()
	if err != nil {
		t.Fatal(err)
	}
	layers, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	if len(layers) != len(baseLayers)+2 {
		t.Fatalf("layers = %d, want %d", len(layers), len(baseLayers)+2)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	if len(cf.RootFS.DiffIDs) != len(layers) {
		t.Errorf("diffIDs = %d, want %d", len(cf.RootFS.DiffIDs), len(layers))
	}
	var layerComments []string
	for _, h := range cf.History {
		if strings.Contains(h.Comment, "rootfs layer") {
			layerComments = append(layerComments, h.Comment)
		}
	}
	if len(layerComments) != 2 || !strings.Contains(layerComments[0], "1/2") || !strings.Contains(layerComments[1], "2/2") {
		t.Errorf("layer history = %v", layerComments)
	}
	if _, err := AssembleImageLayers(base, nil, nil, ""); err == nil {
		t.Error("expected error for empty layer list")
	}
}

func TestAssembleImageMissingRootfs(t *testing.T) {
	base, err := random.Image(512, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AssembleImage(base, filepath.Join(t.TempDir(), "missing.tar.gz"), nil, "/workspace"); err == nil {
		t.Error("missing rootfs must fail")
	}
}
