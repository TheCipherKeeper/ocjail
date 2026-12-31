//go:build linux || darwin || windows

package fsutil

import (
	"os"
	"testing"
)

func TestFreeBytes(t *testing.T) {
	free, err := FreeBytes(os.TempDir())
	if err != nil {
		t.Fatalf("FreeBytes: %v", err)
	}
	if free == 0 {
		t.Errorf("FreeBytes returned 0 for %s", os.TempDir())
	}
}
