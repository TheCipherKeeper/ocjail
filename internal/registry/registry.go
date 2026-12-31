// Package registry pulls OCI/Docker images and assembles microVM images
// without requiring a Docker or Podman daemon on the host.
package registry

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// PullOptions tunes registry access. Zero values use production defaults.
type PullOptions struct {
	Platform  v1.Platform
	Keychain  authn.Keychain
	Transport http.RoundTripper
	// UserAgent overrides the User-Agent header when non-empty.
	UserAgent string
}

// PlatformForArch returns the guest platform for a host/guest CPU architecture.
// Variant is left empty so any arm64 variant in a multi-arch index matches.
func PlatformForArch(arch string) v1.Platform {
	return v1.Platform{OS: "linux", Architecture: arch}
}

// DefaultPlatform returns the linux/<host-arch> platform used by the microVM.
func DefaultPlatform() v1.Platform {
	return PlatformForArch(runtime.GOARCH)
}

// ParseRef parses an image reference (tag or digest).
func ParseRef(raw string) (name.Reference, error) {
	ref, err := name.ParseReference(raw)
	if err != nil {
		return nil, fmt.Errorf("некорректная ссылка на образ %q: %w", raw, err)
	}
	return ref, nil
}

// PullImage resolves ref for the requested platform and returns a lazy v1.Image.
func PullImage(ctx context.Context, rawRef string, opts PullOptions) (name.Reference, v1.Image, error) {
	parsed, err := ParseRef(rawRef)
	if err != nil {
		return nil, nil, err
	}
	platform := opts.Platform
	if platform.OS == "" || platform.Architecture == "" {
		platform = DefaultPlatform()
	}
	keychain := opts.Keychain
	if keychain == nil {
		keychain = authn.DefaultKeychain
	}
	remoteOpts := []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(keychain),
		remote.WithPlatform(platform),
	}
	if opts.UserAgent != "" {
		remoteOpts = append(remoteOpts, remote.WithUserAgent(opts.UserAgent))
	} else {
		remoteOpts = append(remoteOpts, remote.WithUserAgent("ocjail"))
	}
	if opts.Transport != nil {
		remoteOpts = append(remoteOpts, remote.WithTransport(opts.Transport))
	}
	desc, err := remote.Get(parsed, remoteOpts...)
	if err != nil {
		return nil, nil, fmt.Errorf("не удалось получить образ %s: %w", rawRef, err)
	}
	// Descriptor.Image resolves multi-arch indexes to the requested platform.
	img, err := desc.Image()
	if err != nil {
		return nil, nil, fmt.Errorf("не удалось выбрать образ %s для платформы %s: %w", rawRef, platform.String(), err)
	}
	// A single-platform manifest ignores WithPlatform; verify the image config
	// actually matches the guest platform we are going to boot.
	cf, err := img.ConfigFile()
	if err != nil {
		return nil, nil, fmt.Errorf("не удалось прочитать конфиг образа %s: %w", rawRef, err)
	}
	if cf.OS != "" && cf.OS != platform.OS {
		return nil, nil, fmt.Errorf("образ %s имеет OS %q, а нужен %q", rawRef, cf.OS, platform.OS)
	}
	if cf.Architecture != "" && cf.Architecture != platform.Architecture {
		return nil, nil, fmt.Errorf("образ %s имеет архитектуру %q, а нужна %q", rawRef, cf.Architecture, platform.Architecture)
	}
	return parsed, img, nil
}

// ArchiveTag returns a tag suitable for a docker-archive tar. Tag references
// are returned unchanged. Digest references get a deterministic synthetic tag
// "<repository>:ocjail-<digest prefix>" because Docker cannot load untagged
// archives and docker-archive RepoTags cannot carry a digest reference.
func ArchiveTag(ref name.Reference) (name.Tag, error) {
	if tag, ok := ref.(name.Tag); ok {
		return tag, nil
	}
	digest, ok := ref.(name.Digest)
	if !ok {
		return name.Tag{}, fmt.Errorf("неподдерживаемая ссылка для docker-archive: %s", ref.String())
	}
	hexPart := strings.TrimPrefix(digest.DigestStr(), "sha256:")
	if hexPart == "" {
		return name.Tag{}, fmt.Errorf("пустой digest в ссылке %s", ref.String())
	}
	if len(hexPart) > 12 {
		hexPart = hexPart[:12]
	}
	return digest.Context().Tag("ocjail-" + strings.ToLower(hexPart)), nil
}

// PreloadTag returns the synthetic archive tag for a digest-pinned preload ref,
// or "" for a regular tag reference (where the original Ref is used directly).
func PreloadTag(rawRef string) (string, error) {
	ref, err := ParseRef(rawRef)
	if err != nil {
		return "", err
	}
	if _, ok := ref.(name.Tag); ok {
		return "", nil
	}
	tag, err := ArchiveTag(ref)
	if err != nil {
		return "", err
	}
	return tag.String(), nil
}

// WriteDockerArchive writes a `docker save` compatible archive atomically.
// A unique temporary file in the target directory makes concurrent writers
// safe; the final rename is atomic.
func WriteDockerArchive(ref name.Reference, img v1.Image, archivePath string) error {
	return writeDockerArchive(ref, img, archivePath, nil)
}

// WriteDockerArchiveWithProgress is WriteDockerArchive with write-progress
// callbacks (bytes copied into the archive, including layer downloads).
func WriteDockerArchiveWithProgress(ref name.Reference, img v1.Image, archivePath string, onProgress func(v1.Update)) error {
	return writeDockerArchive(ref, img, archivePath, onProgress)
}

func writeDockerArchive(ref name.Reference, img v1.Image, archivePath string, onProgress func(v1.Update)) error {
	archiveTag, err := ArchiveTag(ref)
	if err != nil {
		return err
	}
	dir := filepath.Dir(archivePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("не удалось создать каталог для архива образа %s: %w", dir, err)
	}
	partFile, err := os.CreateTemp(dir, "."+filepath.Base(archivePath)+".part-*")
	if err != nil {
		return fmt.Errorf("не удалось создать временный файл архива образа %s: %w", archivePath, err)
	}
	part := partFile.Name()
	_ = partFile.Close()
	// tarball.WriteToFile creates the file itself; remove the empty placeholder first.
	_ = os.Remove(part)
	defer func() { _ = os.Remove(part) }()

	// go-containerregistry's tarball writer does not close layer readers itself.
	// Track them and close on EOF and after the write so source archives
	// (rootfs/base/image tar files) are not left locked on Windows.
	tracker := &layerReadTracker{}
	defer tracker.closeRemaining()
	writeImg := wrapLayerReaders(img, tracker)

	writeErr := func() error {
		if onProgress == nil {
			return tarball.WriteToFile(part, archiveTag, writeImg)
		}
		updates := make(chan v1.Update)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for update := range updates {
				onProgress(update)
			}
		}()
		err := tarball.WriteToFile(part, archiveTag, writeImg, tarball.WithProgress(updates))
		close(updates)
		<-done
		return err
	}()
	if writeErr != nil {
		return fmt.Errorf("не удалось записать архив образа %s: %w", archivePath, writeErr)
	}
	if err := os.Rename(part, archivePath); err != nil {
		return fmt.Errorf("не удалось переместить архив образа %s: %w", archivePath, err)
	}
	return nil
}

// layerReadTracker remembers layer readers handed to the tarball writer so
// they can be closed even when writing fails before EOF.
type layerReadTracker struct {
	mu      sync.Mutex
	readers []io.ReadCloser
}

func (t *layerReadTracker) wrap(rc io.ReadCloser) io.ReadCloser {
	wrapped := &closeOnEOFReader{ReadCloser: rc}
	t.mu.Lock()
	t.readers = append(t.readers, wrapped)
	t.mu.Unlock()
	return wrapped
}

func (t *layerReadTracker) closeRemaining() {
	t.mu.Lock()
	readers := t.readers
	t.readers = nil
	t.mu.Unlock()
	for _, rc := range readers {
		_ = rc.Close()
	}
}

type closeOnEOFReader struct {
	io.ReadCloser
	once sync.Once
}

func (r *closeOnEOFReader) close() {
	r.once.Do(func() { _ = r.ReadCloser.Close() })
}

func (r *closeOnEOFReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if err == io.EOF {
		r.close()
	}
	return n, err
}

func (r *closeOnEOFReader) Close() error {
	r.close()
	return nil
}

// layerReaderWrapper embeds v1.Layer and tracks/auto-closes readers returned
// by Compressed and Uncompressed.
type layerReaderWrapper struct {
	v1.Layer
	tracker *layerReadTracker
}

func (l layerReaderWrapper) Compressed() (io.ReadCloser, error) {
	rc, err := l.Layer.Compressed()
	if err != nil {
		return nil, err
	}
	return l.tracker.wrap(rc), nil
}

func (l layerReaderWrapper) Uncompressed() (io.ReadCloser, error) {
	rc, err := l.Layer.Uncompressed()
	if err != nil {
		return nil, err
	}
	return l.tracker.wrap(rc), nil
}

// imageReaderWrapper overrides Layers() while delegating the rest of v1.Image.
type imageReaderWrapper struct {
	v1.Image
	layers []v1.Layer
}

func (i *imageReaderWrapper) Layers() ([]v1.Layer, error) {
	return append([]v1.Layer(nil), i.layers...), nil
}

func wrapLayerReaders(img v1.Image, tracker *layerReadTracker) v1.Image {
	layers, err := img.Layers()
	if err != nil {
		return img
	}
	wrapped := make([]v1.Layer, len(layers))
	for index, layer := range layers {
		wrapped[index] = layerReaderWrapper{Layer: layer, tracker: tracker}
	}
	return &imageReaderWrapper{Image: img, layers: wrapped}
}

// LoadDockerArchive opens a docker-archive tar written by WriteDockerArchive.
// It lets image assembly reuse the already downloaded base layers without a
// second registry access.
func LoadDockerArchive(archivePath string) (v1.Image, error) {
	img, err := tarball.ImageFromPath(archivePath, nil)
	if err != nil {
		return nil, fmt.Errorf("не удалось прочитать docker-archive %s: %w", archivePath, err)
	}
	return img, nil
}

// PullToDockerArchive pulls rawRef for platform and saves it as a docker-archive tar.
func PullToDockerArchive(ctx context.Context, rawRef, archivePath string, opts PullOptions) error {
	return PullToDockerArchiveWithProgress(ctx, rawRef, archivePath, opts, nil)
}

// PullToDockerArchiveWithProgress is PullToDockerArchive with write-progress callbacks.
func PullToDockerArchiveWithProgress(
	ctx context.Context, rawRef, archivePath string, opts PullOptions, onProgress func(v1.Update),
) error {
	ref, img, err := PullImage(ctx, rawRef, opts)
	if err != nil {
		return err
	}
	return writeDockerArchive(ref, img, archivePath, onProgress)
}

// MergeEnv returns base env with override variables (same KEY= prefix) replaced in place.
func MergeEnv(base, overrides []string) []string {
	if len(overrides) == 0 {
		return append([]string(nil), base...)
	}
	keys := make(map[string]struct{}, len(overrides))
	for _, item := range overrides {
		key, _, _ := strings.Cut(item, "=")
		keys[key] = struct{}{}
	}
	result := make([]string, 0, len(base)+len(overrides))
	for _, item := range base {
		key, _, _ := strings.Cut(item, "=")
		if _, replaced := keys[key]; !replaced {
			result = append(result, item)
		}
	}
	return append(result, overrides...)
}

// AssembleImage builds a microVM image by appending the builder rootfs layer
// on top of the base image and updating its config (env, working directory).
// Keeping the base layers preserves base files intentionally excluded from the
// exported rootfs (e.g. /etc/hosts, /etc/resolv.conf, /tmp, /proc directories).
func AssembleImage(base v1.Image, rootfsTarGz string, env []string, workdir string) (v1.Image, error) {
	return AssembleImageLayers(base, []string{rootfsTarGz}, env, workdir)
}

// AssembleImageLayers appends several rootfs tar.gz layers in order. Large
// images are split by the builder because microsandbox's tar ingestion limit
// is 10 GiB of uncompressed data per layer.
func AssembleImageLayers(base v1.Image, rootfsTarGzLayers []string, env []string, workdir string) (v1.Image, error) {
	if len(rootfsTarGzLayers) == 0 {
		return nil, fmt.Errorf("не передан ни один rootfs-слой")
	}
	now := v1.Time{Time: time.Now().UTC()}
	img := base
	for index, rootfsTarGz := range rootfsTarGzLayers {
		layer, err := tarball.LayerFromFile(rootfsTarGz)
		if err != nil {
			return nil, fmt.Errorf("не удалось прочитать rootfs-архив %s: %w", rootfsTarGz, err)
		}
		img, err = mutate.Append(img, mutate.Addendum{
			Layer: layer,
			History: v1.History{
				Created:   now,
				CreatedBy: "ocjail builder VM (rootfs export)",
				Comment:   fmt.Sprintf("rootfs layer %d/%d built inside microsandbox microVM", index+1, len(rootfsTarGzLayers)),
			},
		})
		if err != nil {
			return nil, fmt.Errorf("не удалось добавить rootfs-слой %s: %w", rootfsTarGz, err)
		}
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return nil, fmt.Errorf("не удалось прочитать конфиг образа: %w", err)
	}
	cfg.Config.Env = MergeEnv(cfg.Config.Env, env)
	if workdir != "" {
		cfg.Config.WorkingDir = workdir
	}
	result, err := mutate.ConfigFile(img, cfg)
	if err != nil {
		return nil, fmt.Errorf("не удалось обновить конфиг образа: %w", err)
	}
	return result, nil
}
