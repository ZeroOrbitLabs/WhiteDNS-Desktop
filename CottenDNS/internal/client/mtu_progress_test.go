package client

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cottendns-go/internal/cottenmax"
	"cottendns-go/internal/logger"
)

type maxStartupFixture struct {
	auth  func(context.Context) error
	probe func(context.Context, int) error
}

func (f maxStartupFixture) Authenticate(ctx context.Context) error { return f.auth(ctx) }
func (f maxStartupFixture) Probe(ctx context.Context, n int) error { return f.probe(ctx, n) }

// No application/proxy traffic is allowed to rescue startup here: Android's VPN
// is deliberately not established until the authenticated probe succeeds.
func TestCottenMaxStartupRetriesWithoutApplicationTraffic(t *testing.T) {
	for _, failedStage := range []string{"authenticating", "verifying"} {
		t.Run(failedStage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "startup.log")
			log := logger.NewWithFile("test", "WARN", path)
			defer log.Close()
			c := &Client{log: log}
			c.runtimePhase.Store(clientPhaseConnecting)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			authCalls, probeCalls := 0, 0
			fixture := maxStartupFixture{
				auth: func(ctx context.Context) error {
					authCalls++
					if failedStage == "authenticating" && authCalls == 1 {
						return context.DeadlineExceeded
					}
					return nil
				},
				probe: func(ctx context.Context, n int) error {
					probeCalls++
					if n != 32 {
						t.Errorf("unexpected probe size %d", n)
					}
					if failedStage == "verifying" && probeCalls == 1 {
						return context.DeadlineExceeded
					}
					return nil
				},
			}
			c.runCottenMaxStartup(ctx, fixture)
			if ctx.Err() != nil || c.runtimePhase.Load() != clientPhaseConnected || authCalls != 2 {
				t.Fatalf("did not recover: phase=%d auth=%d probe=%d err=%v", c.runtimePhase.Load(), authCalls, probeCalls, ctx.Err())
			}
			out := readFile(t, path)
			for _, want := range []string{"phase=authenticating", "phase=verifying", "phase=retry", "stage=" + failedStage, "phase=connected percent=100"} {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in %s", want, out)
				}
			}
		})
	}
}

func TestCottenMaxStartupDoesNotReportReadyOnFailureAndCancelsRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "startup.log")
	log := logger.NewWithFile("test", "WARN", path)
	defer log.Close()
	c := &Client{log: log}
	c.runtimePhase.Store(clientPhaseConnecting)
	ctx, cancel := context.WithCancel(context.Background())
	failed := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.runCottenMaxStartup(ctx, maxStartupFixture{
			auth:  func(context.Context) error { close(failed); return errors.New("resolver unavailable") },
			probe: func(context.Context, int) error { return errors.New("unexpected probe") },
		})
	}()
	<-failed
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancellation did not stop the startup retry")
	}
	if c.runtimePhase.Load() == clientPhaseConnected || strings.Contains(readFile(t, path), "phase=connected") {
		t.Fatal("failed startup reported a usable tunnel")
	}
}

func TestCottenMaxStartupCancelsActiveStages(t *testing.T) {
	for _, stage := range []string{"authenticating", "verifying"} {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "startup.log")
			log := logger.NewWithFile("test", "WARN", path)
			defer log.Close()
			c := &Client{log: log}
			c.runtimePhase.Store(clientPhaseConnecting)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			started, done := make(chan struct{}), make(chan struct{})
			wait := func(ctx context.Context) error { close(started); <-ctx.Done(); return ctx.Err() }
			go func() {
				defer close(done)
				c.runCottenMaxStartup(ctx, maxStartupFixture{
					auth: func(ctx context.Context) error {
						if stage == "authenticating" {
							return wait(ctx)
						}
						return nil
					},
					probe: func(ctx context.Context, _ int) error { return wait(ctx) },
				})
			}()
			<-started
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("active startup stage ignored cancellation")
			}
			if c.runtimePhase.Load() == clientPhaseConnected || strings.Contains(readFile(t, path), "phase=connected") {
				t.Fatal("cancelled startup reported readiness")
			}
		})
	}
}

func TestCottenMaxStartupPreservesConfirmedProxyReadiness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "startup.log")
	log := logger.NewWithFile("test", "WARN", path)
	defer log.Close()
	c := &Client{log: log}
	c.runtimePhase.Store(clientPhaseConnecting)
	c.runCottenMaxStartup(context.Background(), maxStartupFixture{
		auth: func(context.Context) error { return nil },
		probe: func(context.Context, int) error {
			c.runtimePhase.Store(clientPhaseConnected)
			return context.DeadlineExceeded
		},
	})
	if c.runtimePhase.Load() != clientPhaseConnected || strings.Contains(readFile(t, path), "phase=retry") {
		t.Fatal("diagnostic failure overwrote confirmed application readiness")
	}
}

// The desktop app draws its connection progress bar from WD_PROGRESS lines, so
// the MTU scan has to report as it goes. It must survive LOG_LEVEL=WARN, which
// suppresses the human-readable per-resolver lines.
func TestLogMTUProgressEmitsMachineLinesAtWarn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.txt")
	log := logger.NewWithFile("test", "WARN", path)
	t.Cleanup(func() { _ = log.Close() })

	now := time.Now()
	c := &Client{log: log, nowFn: func() time.Time { return now }}
	c.resetMTUProgressThrottle()

	counters := &mtuScanCounters{}
	total := 4

	c.logMTUProgress(counters, total) // completed=0, always emitted
	for i := 0; i < total; i++ {
		counters.completed.Add(1)
		if i%2 == 0 {
			counters.valid.Add(1)
		} else {
			counters.rejectUpload.Add(1)
		}
		now = now.Add(mtuProgressInterval)
		c.logMTUProgress(counters, total)
	}

	out := readFile(t, path)
	for _, want := range []string{
		"WD_PROGRESS phase=mtu percent=10 completed=0 total=4",
		"WD_PROGRESS phase=mtu percent=27 completed=1 total=4 valid=1 rejected=0",
		"WD_PROGRESS phase=mtu percent=80 completed=4 total=4 valid=2 rejected=2",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

// The scan runs one probe per resolver-domain pair and they finish in bursts, so
// unthrottled reporting would flood the log. Repeats within the interval that do
// not move the percent are dropped, but the final line never is.
func TestLogMTUProgressThrottlesRepeats(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.txt")
	log := logger.NewWithFile("test", "WARN", path)
	t.Cleanup(func() { _ = log.Close() })

	now := time.Now()
	c := &Client{log: log, nowFn: func() time.Time { return now }}
	c.resetMTUProgressThrottle()

	counters := &mtuScanCounters{}
	counters.completed.Store(1)
	total := 100

	c.logMTUProgress(counters, total)
	c.logMTUProgress(counters, total)
	c.logMTUProgress(counters, total)

	if got := strings.Count(readFile(t, path), "phase=mtu"); got != 1 {
		t.Fatalf("expected the repeats to be throttled to one line, got %d", got)
	}

	counters.completed.Store(int32(total))
	c.logMTUProgress(counters, total)
	if !strings.Contains(readFile(t, path), "completed=100 total=100") {
		t.Fatal("the final progress line must never be throttled away")
	}
}

func TestCottenMaxStartupTerminalOnRepeatedProbeResets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "startup.log")
	log := logger.NewWithFile("test", "WARN", path)
	defer log.Close()
	c := &Client{log: log}
	c.runtimePhase.Store(clientPhaseConnecting)
	probeCalls := 0
	err := c.runCottenMaxStartupWithSleep(context.Background(), maxStartupFixture{
		auth: func(context.Context) error { return nil },
		probe: func(context.Context, int) error {
			probeCalls++
			return cottenmax.ErrStreamReset
		},
	}, func(context.Context, time.Duration) bool { return true })
	if err == nil || probeCalls != cottenMaxProbeResetLimit {
		t.Fatalf("expected terminal error after %d resets, err=%v probes=%d", cottenMaxProbeResetLimit, err, probeCalls)
	}
	if c.runtimePhase.Load() == clientPhaseConnected {
		t.Fatal("terminal failure reported connected")
	}
}

// instantStartupSleep records requested backoff delays without waiting.
func instantStartupSleep(delays *[]time.Duration) func(context.Context, time.Duration) bool {
	return func(_ context.Context, delay time.Duration) bool {
		*delays = append(*delays, delay)
		return true
	}
}

func startupTestClient(t *testing.T, fecDownload bool) (*Client, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "startup.log")
	log := logger.NewWithFile("test", "WARN", path)
	t.Cleanup(func() { _ = log.Close() })
	c := &Client{log: log}
	c.cfg.CottenMaxFECDownloadEnabled = fecDownload
	c.runtimePhase.Store(clientPhaseConnecting)
	return c, path
}

// A transient FEC-not-confirmed timeout must not kill startup: two failures
// followed by a confirmed probe connect, with no silent FEC downgrade.
func TestCottenMaxStartupFECNotConfirmedRetriesThenConnects(t *testing.T) {
	c, path := startupTestClient(t, true)
	probeCalls := 0
	var delays []time.Duration
	err := c.runCottenMaxStartupWithSleep(context.Background(), maxStartupFixture{
		auth: func(context.Context) error { return nil },
		probe: func(context.Context, int) error {
			probeCalls++
			if probeCalls <= 2 {
				return cottenmax.ErrFECNotConfirmed
			}
			return nil
		},
	}, instantStartupSleep(&delays))
	if err != nil || probeCalls != 3 || c.runtimePhase.Load() != clientPhaseConnected {
		t.Fatalf("expected connect after transient FEC failures, err=%v probes=%d phase=%d", err, probeCalls, c.runtimePhase.Load())
	}
	out := readFile(t, path)
	if !strings.Contains(out, "download FEC on (effective)") {
		t.Fatalf("startup log must state effective download FEC state:\n%s", out)
	}
	if strings.Contains(out, "failed permanently") {
		t.Fatalf("transient FEC failure reported permanent:\n%s", out)
	}
}

// A persistent FEC-not-confirmed failure is terminal after the cap, with the
// typed error preserved for the caller.
func TestCottenMaxStartupFECNotConfirmedTerminalAfterCap(t *testing.T) {
	c, path := startupTestClient(t, true)
	probeCalls := 0
	var delays []time.Duration
	err := c.runCottenMaxStartupWithSleep(context.Background(), maxStartupFixture{
		auth: func(context.Context) error { return nil },
		probe: func(context.Context, int) error {
			probeCalls++
			return cottenmax.ErrFECNotConfirmed
		},
	}, instantStartupSleep(&delays))
	if !errors.Is(err, cottenmax.ErrFECNotConfirmed) || probeCalls != cottenMaxFECNotConfirmedLimit {
		t.Fatalf("expected typed terminal error after %d attempts, err=%v probes=%d", cottenMaxFECNotConfirmedLimit, err, probeCalls)
	}
	if c.runtimePhase.Load() == clientPhaseConnected {
		t.Fatal("terminal FEC failure reported connected")
	}
	if out := readFile(t, path); !strings.Contains(out, "disable download FEC and reconnect") {
		t.Fatalf("terminal FEC log must keep the actionable message:\n%s", out)
	}
}

// Alternating authenticating failures and probe resets must still reach the
// reset cap: a non-reset failure never clears the accumulated counters.
func TestCottenMaxStartupAlternatingAuthFailAndResetTerminal(t *testing.T) {
	c, _ := startupTestClient(t, false)
	authCalls, probeCalls := 0, 0
	var delays []time.Duration
	err := c.runCottenMaxStartupWithSleep(context.Background(), maxStartupFixture{
		auth: func(context.Context) error {
			authCalls++
			if authCalls%2 == 0 {
				return errors.New("resolver unavailable")
			}
			return nil
		},
		probe: func(context.Context, int) error {
			probeCalls++
			return cottenmax.ErrStreamReset
		},
	}, instantStartupSleep(&delays))
	if !errors.Is(err, cottenmax.ErrStreamReset) || probeCalls != cottenMaxProbeResetLimit {
		t.Fatalf("expected terminal reset error after %d resets, err=%v probes=%d auth=%d", cottenMaxProbeResetLimit, err, probeCalls, authCalls)
	}
}

// Resets one below the cap followed by a successful probe connect.
func TestCottenMaxStartupResetsBelowCapThenConnects(t *testing.T) {
	c, _ := startupTestClient(t, false)
	probeCalls := 0
	var delays []time.Duration
	err := c.runCottenMaxStartupWithSleep(context.Background(), maxStartupFixture{
		auth: func(context.Context) error { return nil },
		probe: func(context.Context, int) error {
			probeCalls++
			if probeCalls < cottenMaxProbeResetLimit {
				return cottenmax.ErrStreamReset
			}
			return nil
		},
	}, instantStartupSleep(&delays))
	if err != nil || probeCalls != cottenMaxProbeResetLimit || c.runtimePhase.Load() != clientPhaseConnected {
		t.Fatalf("expected connect below reset cap, err=%v probes=%d phase=%d", err, probeCalls, c.runtimePhase.Load())
	}
}

// Backoff is exactly 1, 2, 4, 8, 8, ... seconds.
func TestCottenMaxStartupBackoffSequence(t *testing.T) {
	want := []time.Duration{
		1 * time.Second, 2 * time.Second, 4 * time.Second,
		8 * time.Second, 8 * time.Second, 8 * time.Second, 8 * time.Second,
	}
	for i, w := range want {
		if got := cottenMaxStartupBackoff(i + 1); got != w {
			t.Fatalf("attempt %d backoff=%s want %s", i+1, got, w)
		}
	}
	// The loop must actually sleep with that sequence.
	c, _ := startupTestClient(t, false)
	probeCalls := 0
	var delays []time.Duration
	err := c.runCottenMaxStartupWithSleep(context.Background(), maxStartupFixture{
		auth: func(context.Context) error { return nil },
		probe: func(context.Context, int) error {
			probeCalls++
			if probeCalls <= len(want) {
				return errors.New("resolver unavailable")
			}
			return nil
		},
	}, instantStartupSleep(&delays))
	if err != nil {
		t.Fatal(err)
	}
	if len(delays) != len(want) {
		t.Fatalf("delays=%v want %v", delays, want)
	}
	for i := range want {
		if delays[i] != want[i] {
			t.Fatalf("delays=%v want %v", delays, want)
		}
	}
}
