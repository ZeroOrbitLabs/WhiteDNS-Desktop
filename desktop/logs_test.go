package main

import (
	"testing"
	"time"
)

func TestNormalizeRuntimeLogExport(t *testing.T) {
	if got := normalizeRuntimeLogExport("  \n\t "); got != "" {
		t.Fatalf("expected empty export text, got %q", got)
	}
	if got := normalizeRuntimeLogExport("line one\nline two"); got != "line one\nline two\n" {
		t.Fatalf("unexpected export text: %q", got)
	}
}

func TestDefaultRuntimeLogFilename(t *testing.T) {
	now := time.Date(2026, 5, 26, 14, 30, 15, 0, time.UTC)
	if got := defaultRuntimeLogFilename(now); got != "whitedns-runtime-logs-20260526-143015.log" {
		t.Fatalf("unexpected filename: %q", got)
	}
}

func TestRuntimeLogRedactionWiredIntoExport(t *testing.T) {
	raw := "dial 1.2.3.4:443 key=supersecret password=hunter2 token: abc123 https://example.com/sub?x=1 host=evil.example.com:53"
	got := normalizeRuntimeLogExport(raw)
	for _, leaked := range []string{"supersecret", "hunter2", "abc123", "1.2.3.4", "example.com"} {
		if contains(got, leaked) {
			t.Fatalf("export leaked %q: %s", leaked, got)
		}
	}
	if line := sanitizeRuntimeLogLine("", raw); contains(line, "supersecret") {
		t.Fatalf("live log leaked secret: %s", line)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
