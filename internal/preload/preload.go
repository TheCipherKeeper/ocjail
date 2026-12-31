// Package preload describes Docker images baked into the microVM image.
package preload

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"

	"ocjail/internal/config"
	"ocjail/internal/registry"
)

// Entry is one manifest record for the guest prepare helper.
type Entry struct {
	Ref  string `json:"ref"`
	Tag  string `json:"tag,omitempty"`
	File string `json:"file"`
}

var reUnsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Filename returns a deterministic flat tar filename for an image ref.
func Filename(ref string) string {
	sum := sha256.Sum256([]byte(ref))
	digest := hex.EncodeToString(sum[:])[:16]
	safe := reUnsafeName.ReplaceAllString(ref, "_")
	if len(safe) > 48 {
		safe = safe[:48]
	}
	safe = strings.Trim(safe, "_")
	if safe == "" {
		safe = "image"
	}
	return safe + "-" + digest + ".tar"
}

// Entries builds manifest entries for refs. Digest-pinned refs carry the
// synthetic Docker tag used when loading the baked tar.
func Entries(refs []string) ([]Entry, error) {
	entries := make([]Entry, 0, len(refs))
	for _, ref := range refs {
		tag, err := registry.PreloadTag(ref)
		if err != nil {
			return nil, err
		}
		entries = append(entries, Entry{
			Ref:  ref,
			Tag:  tag,
			File: config.GuestPreloadDir + "/" + Filename(ref),
		})
	}
	return entries, nil
}

// ManifestJSON renders entries as pretty JSON text.
func ManifestJSON(entries []Entry) ([]byte, error) {
	raw, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
