package client

// WhiteDNS machine-readable connection progress (WD_PROGRESS) preserved
// from local patches; the desktop parses these lines.

import (
	"fmt"
	"strings"
	"time"
)

const mtuProgressInterval = 250 * time.Millisecond

func (c *Client) logConnectionProgress(phase string, percent int, keyValues ...any) {
	if c == nil || c.log == nil || phase == "" {
		return
	}
	if percent < 0 {
		percent = 0
	}
	if percent > 100 {
		percent = 100
	}
	var b strings.Builder
	fmt.Fprintf(&b, "WD_PROGRESS phase=%s percent=%d", phase, percent)
	for idx := 0; idx+1 < len(keyValues); idx += 2 {
		key, ok := keyValues[idx].(string)
		if !ok || key == "" {
			continue
		}
		fmt.Fprintf(&b, " %s=%v", key, keyValues[idx+1])
	}
	c.log.Machinef("%s", b.String())
}

func (c *Client) logMTUProgress(counters *mtuScanCounters, total int) {
	if counters == nil || total < 0 {
		return
	}
	completed := int(counters.completed.Load())
	valid := int(counters.valid.Load())
	rejected := int(counters.rejectUpload.Load() + counters.rejectDownload.Load())
	percent := 10
	if total > 0 {
		percent += (70 * completed) / total
	}
	if !c.shouldLogMTUProgress(completed, total, percent) {
		return
	}
	c.logConnectionProgress(
		"mtu",
		percent,
		"completed",
		completed,
		"total",
		total,
		"valid",
		valid,
		"rejected",
		rejected,
	)
}

func (c *Client) resetMTUProgressThrottle() {
	if c == nil {
		return
	}
	c.mtuProgressLogMu.Lock()
	c.lastMTUProgressPercent = -1
	c.lastMTUProgressAt = time.Time{}
	c.mtuProgressLogMu.Unlock()
}

func (c *Client) shouldLogMTUProgress(completed, total, percent int) bool {
	if c == nil {
		return true
	}
	if completed == 0 || (total > 0 && completed >= total) {
		c.mtuProgressLogMu.Lock()
		c.lastMTUProgressPercent = percent
		c.lastMTUProgressAt = c.now()
		c.mtuProgressLogMu.Unlock()
		return true
	}
	now := c.now()
	c.mtuProgressLogMu.Lock()
	defer c.mtuProgressLogMu.Unlock()
	if c.lastMTUProgressPercent != percent || c.lastMTUProgressAt.IsZero() || now.Sub(c.lastMTUProgressAt) >= mtuProgressInterval {
		c.lastMTUProgressPercent = percent
		c.lastMTUProgressAt = now
		return true
	}
	return false
}
