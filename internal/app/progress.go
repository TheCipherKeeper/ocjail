package app

import (
	"fmt"
	"io"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// progressPrinter emits throttled archive-write progress lines (at most every
// 10 percentage points or 3 seconds). It ignores non-progress updates.
type progressPrinter struct {
	w        io.Writer
	prefix   string
	label    string
	lastPct  int
	lastTime time.Time
}

func newProgressPrinter(w io.Writer, prefix, label string) *progressPrinter {
	return &progressPrinter{w: w, prefix: prefix, label: label, lastPct: -1, lastTime: time.Now()}
}

func (p *progressPrinter) Update(update v1.Update) {
	if p == nil || p.w == nil || update.Error != nil || update.Total <= 0 {
		return
	}
	pct := int(update.Complete * 100 / update.Total)
	if pct > 100 {
		pct = 100
	}
	if pct < 0 {
		pct = 0
	}
	if pct == p.lastPct {
		return
	}
	now := time.Now()
	if pct < 100 && pct-p.lastPct < 10 && now.Sub(p.lastTime) < 3*time.Second {
		return
	}
	p.lastPct = pct
	p.lastTime = now
	prefix := p.prefix
	if prefix == "" {
		prefix = "images"
	}
	fmt.Fprintf(
		p.w, "[%s] %s: %d%% (%.1f/%.1f MiB)\n",
		prefix, p.label, pct,
		float64(update.Complete)/(1024*1024),
		float64(update.Total)/(1024*1024),
	)
}
