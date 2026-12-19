package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getlantern/soar"
)

func TestResolverPlanConfiguredFirstSeedsAndSystemLast(t *testing.T) {
	cfg := defaults()
	cfg.SystemResolvers = []string{"192.168.1.1", "192.168.1.1:53"}
	var configured []string
	for i := 1; i <= 200; i++ {
		configured = append(configured, fmt.Sprintf("192.0.2.%d:53", i))
	}
	initial, candidates := cfg.resolverPlan(configured)
	// Configured (validated) resolvers lead; system DNS and bundled seeds
	// must not starve them during session establishment.
	if len(initial) != 32 || initial[0] != configured[0] {
		t.Fatalf("bad initial set: %v", initial)
	}
	if candidates[0] != configured[32] {
		t.Fatal("configured candidates were starved by untested seeds")
	}
	global, extra, system := -1, -1, -1
	seen := map[string]bool{}
	for index, resolver := range append(append([]string{}, initial...), candidates...) {
		if seen[resolver] {
			t.Fatal("duplicate path", resolver)
		}
		seen[resolver] = true
		if resolver == "1.1.1.1:53" {
			global = index
		}
		if resolver == configured[199] {
			extra = index
		}
		if resolver == "192.168.1.1:53" {
			system = index
		}
	}
	if global < 0 || extra < 0 || extra >= global {
		t.Fatal("configured resolvers must precede seed fallbacks")
	}
	if system <= global {
		t.Fatal("system DNS must come after configured and seed candidates")
	}
	cfg.Soar.Country = "TH"
	_, candidates = cfg.resolverPlan(configured)
	if candidates[0] != configured[32] {
		t.Fatal("configured candidates must lead for any country")
	}
	cfg.Soar.Discovery = false
	initial, candidates = cfg.resolverPlan([]string{"127.0.0.1:5353"})
	if len(initial) != 1 || initial[0] != "127.0.0.1:5353" || len(candidates) != 0 {
		t.Fatal("manual profile changed")
	}
}

func TestScannerRequiresHTTPSRatherThanOnlyAuthentication(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer origin.Close()
	client, cfg := tunnel(t, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
	})
	resolver := client.PathStats()[0].Resolver
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	// Each probe gets its own budget so the first cannot starve the second.
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if !probeResolver(ctx, cfg, resolver, roots) {
		t.Fatal("valid HTTPS resolver rejected")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if probeResolver(ctx, cfg, resolver, x509.NewCertPool()) {
		t.Fatal("scanner accepted a path without trusted HTTPS")
	}
}

// Forward a single client's DNS datagrams. Large responses are dropped and
// every forwarded packet is delayed; blocked can disable a path mid-session.
func restrictedResolver(t *testing.T, server string, blocked *atomic.Bool, maxNames ...int) string {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	destination, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); pc.Close() })
	go func() {
		var client *net.UDPAddr
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if blocked.Load() {
				continue
			}
			target := destination
			if from.String() == server {
				if n > 512 || client == nil {
					continue
				}
				target = client
			} else {
				if len(maxNames) > 0 {
					off, total := 12, 0
					for off < n && buf[off] != 0 {
						size := int(buf[off])
						off++
						if size > 63 || off+size > n {
							total = 999
							break
						}
						total += size + 1
						off += size
					}
					if total-1 > maxNames[0] {
						continue
					}
				}
				client = from
			}
			data := append([]byte{}, buf[:n]...)
			time.AfterFunc(40*time.Millisecond, func() {
				select {
				case <-done:
					return
				default:
				}
				if !blocked.Load() {
					_, _ = pc.WriteToUDP(data, target)
				}
			})
		}
	}()
	return pc.LocalAddr().String()
}

func TestConservativeHTTPSRecoversAfterOneDNSPathIsBlocked(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, strings.Repeat("payload", 300)) }))
	defer origin.Close()
	direct, cfg := tunnel(t, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
	})
	server := direct.PathStats()[0].Resolver
	var firstBlocked, secondBlocked atomic.Bool
	first, second := restrictedResolver(t, server, &firstBlocked), restrictedResolver(t, server, &secondBlocked)
	cfg.Soar.MaxAnswer, cfg.Soar.MaxQName, cfg.Soar.MaxInflight, cfg.Soar.MaxPathWindow = 512, 101, 32, 8
	client, err := soar.NewClient(cfg.clientConfig([]string{first, second}))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	if err := startupHTTPS(ctx, client.DialContext, roots); err != nil {
		t.Fatal("restricted DNS path failed", err)
	}
	firstBlocked.Store(true)
	if err := startupHTTPS(ctx, client.DialContext, roots); err != nil {
		t.Fatal("second resolver did not recover", err)
	}
}

// The exported profile may allow large names even though the network accepts only
// an intermediate size and small answers. A successful handshake alone is not enough.
func TestAdaptiveHTTPSWithFilteredQueryAndAnswerSizes(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, strings.Repeat("validated-body", 400)) }))
	defer origin.Close()
	direct, cfg := tunnel(t, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
	})
	var blocked atomic.Bool
	resolver := restrictedResolver(t, direct.PathStats()[0].Resolver, &blocked, 150)
	cfg.Soar.MaxQName = 253
	cfg.Soar.MaxAnswer = 1232
	client, err := soar.NewClient(cfg.clientConfig([]string{resolver}))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	tr := &http.Transport{DialContext: client.DialContext, TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	learned := false
	deadline := time.Now().Add(35 * time.Second)
	for time.Now().Before(deadline) {
		r, e := hc.Get("https://example.com/")
		if e != nil {
			t.Fatal("filtered path failed", e)
		}
		body, e := io.ReadAll(r.Body)
		r.Body.Close()
		if e != nil || string(body) != strings.Repeat("validated-body", 400) {
			t.Fatal("filtered path corrupted HTTPS body", e)
		}
		for _, p := range client.PathStats() {
			if p.Verified && p.NameLen > 101 && p.NameLen <= 152 {
				learned = true
			}
		}
		if learned {
			break
		}
	}
	if !learned {
		t.Fatal("never learned an intermediate name budget on a filtered path")
	}
}

func TestResolverPlanBoundaryCounts(t *testing.T) {
	for _, count := range []int{0, 8, 9} {
		cfg := defaults()
		cfg.SystemResolvers = []string{"192.168.1.1"}
		var configured []string
		for i := 1; i <= count; i++ {
			configured = append(configured, fmt.Sprintf("192.0.2.%d:53", i))
		}
		initial, candidates := cfg.resolverPlan(configured)
		if len(initial) > 32 {
			t.Fatalf("count=%d initial=%d", count, len(initial))
		}
		seen := map[string]bool{}
		for _, resolver := range append(append([]string{}, initial...), candidates...) {
			if seen[resolver] {
				t.Fatalf("count=%d duplicate %s", count, resolver)
			}
			seen[resolver] = true
		}
		if count == 9 && (initial[0] != configured[0] || len(initial) != 9) {
			t.Fatal("configured resolvers must lead at count=9")
		}
		if !seen["1.1.1.1:53"] {
			t.Fatalf("count=%d seed fallback missing", count)
		}
	}
}

func TestBootstrapDiscoveryFloorsLimitedProfile(t *testing.T) {
	o := defaults().Soar
	o.DiscoveryWant, o.DiscoveryConcurrency, o.DiscoveryPaceMs = 1, 1, 1500
	concurrency, pace := bootstrapDiscovery(o, 1126)
	if concurrency != 16 || pace != 20 {
		t.Fatalf("limited profile starves startup: concurrency=%d pace=%d", concurrency, pace)
	}
	if concurrency, pace := bootstrapDiscovery(o, 0); concurrency != 1 || pace != 1500 {
		t.Fatalf("no candidates must keep user settings: %d %d", concurrency, pace)
	}
	o.Discovery = false
	if concurrency, pace := bootstrapDiscovery(o, 1126); concurrency != 1 || pace != 1500 {
		t.Fatalf("discovery off must keep user settings: %d %d", concurrency, pace)
	}
	// The effective client config carries the floor, not the raw preset.
	cfg := defaults()
	cfg.Soar.DiscoveryWant, cfg.Soar.DiscoveryConcurrency, cfg.Soar.DiscoveryPaceMs = 1, 1, 1500
	var configured []string
	for i := 1; i <= 910; i++ {
		configured = append(configured, fmt.Sprintf("192.0.%d.%d:53", i/256, i%256))
	}
	cc := cfg.clientConfig(configured)
	if len(cc.Resolvers) != 32 || cc.Discovery.BootstrapConcurrency != 16 || cc.Discovery.BootstrapPace != 20*time.Millisecond || cc.Discovery.Concurrency != 1 || cc.Discovery.Pace != 1500*time.Millisecond {
		t.Fatalf("910-resolver bootstrap: initial=%d bootstrap=%d/%v steady=%d/%v", len(cc.Resolvers), cc.Discovery.BootstrapConcurrency, cc.Discovery.BootstrapPace, cc.Discovery.Concurrency, cc.Discovery.Pace)
	}
}

func TestTCPOnlyDeadPathSignature(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer origin.Close()
	client, cfg := tunnel(t, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
	})
	resolver := client.PathStats()[0].Resolver
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())

	// The resolver speaks UDP only (like the user's list on other engines):
	// transport=only never gets a usable path, so no hello is sent.
	cfg.Soar.Transport = "only"
	dead, err := soar.NewClient(cfg.clientConfig([]string{resolver}))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = startupHTTPS(ctx, dead.DialContext, roots)
	cancel()
	stats := dead.PathStats()
	dead.Close()
	if len(stats) != 1 || stats[0].Up || stats[0].Inflight != 0 || stats[0].Verified {
		t.Fatalf("TCP-only dead path signature changed: %+v", stats)
	}

}
