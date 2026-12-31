package app

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func TestProgressPrinter(t *testing.T) {
	const mib = 1024 * 1024
	var buf bytes.Buffer
	p := newProgressPrinter(&buf, "images", "postgres:17-alpine")
	// Non-progress updates are ignored.
	p.Update(v1.Update{})
	p.Update(v1.Update{Error: errors.New("network")})
	// 5% arrives inside the throttle window -> suppressed.
	p.Update(v1.Update{Total: 100 * mib, Complete: 5 * mib})
	if buf.Len() != 0 {
		t.Fatalf("5%% update should be throttled, got %q", buf.String())
	}
	// 10%, 50% and 100% are printed; a duplicate 100% is suppressed.
	p.Update(v1.Update{Total: 100 * mib, Complete: 10 * mib})
	p.Update(v1.Update{Total: 100 * mib, Complete: 50 * mib})
	p.Update(v1.Update{Total: 100 * mib, Complete: 100 * mib})
	p.Update(v1.Update{Total: 100 * mib, Complete: 100 * mib})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	want := []string{
		"[images] postgres:17-alpine: 10% (10.0/100.0 MiB)",
		"[images] postgres:17-alpine: 50% (50.0/100.0 MiB)",
		"[images] postgres:17-alpine: 100% (100.0/100.0 MiB)",
	}
	if len(lines) != len(want) {
		t.Fatalf("progress lines = %q, want %d lines", lines, len(want))
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("line[%d] = %q, want %q", i, lines[i], want[i])
		}
	}

	// Custom prefix (used by [image] progress) and default prefix fallback.
	buf.Reset()
	newProgressPrinter(&buf, "image", "base ubuntu:24.04").Update(v1.Update{Total: 10 * mib, Complete: 10 * mib})
	newProgressPrinter(&buf, "", "fallback").Update(v1.Update{Total: 10 * mib, Complete: 10 * mib})
	if !strings.Contains(buf.String(), "[image] base ubuntu:24.04: 100% (10.0/10.0 MiB)") ||
		!strings.Contains(buf.String(), "[images] fallback: 100% (10.0/10.0 MiB)") {
		t.Errorf("prefix formatting:\n%s", buf.String())
	}

	// Defensive: nil printer is a no-op.
	var nilPrinter *progressPrinter
	nilPrinter.Update(v1.Update{Total: 1, Complete: 1})
}
