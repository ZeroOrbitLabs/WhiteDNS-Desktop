// WhiteDNS Soar engine: local SOCKS5 CONNECT, authenticated discovery and scan telemetry.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/getlantern/soar"
)

type options struct {
	Transport            string `json:"transport"`
	Discovery            bool   `json:"discovery"`
	Country              string `json:"country"`
	DiscoveryWant        int    `json:"discoveryWant"`
	DiscoveryConcurrency int    `json:"discoveryConcurrency"`
	DiscoveryPaceMs      int    `json:"discoveryPaceMs"`
	SafeQName            int    `json:"safeQName"`
	MaxQName             int    `json:"maxQName"`
	MaxAnswer            int    `json:"maxAnswer"`
	HoldMs               int    `json:"holdMs"`
	MaxInflight          int    `json:"maxInflight"`
	MaxPathWindow        int    `json:"maxPathWindow"`
	MaxStreams           int    `json:"maxStreams"`
	StreamWindowKiB      int    `json:"streamWindowKiB"`
	SendBufferKiB        int    `json:"sendBufferKiB"`
	SessionIdleSeconds   int    `json:"sessionIdleSeconds"`
	DialTimeoutSeconds   int    `json:"dialTimeoutSeconds"`
}

type config struct {
	Zone            string   `json:"zone"`
	PublicKey       string   `json:"server_public_key"`
	Listen          string   `json:"listen"`
	Username        string   `json:"username"`
	Password        string   `json:"password"`
	SystemResolvers []string `json:"system_resolvers"`
	Soar            options  `json:"soar"`
}

func defaults() config {
	return config{Listen: "127.0.0.1:10886", Soar: options{
		Transport: "auto", Discovery: true, Country: "IR", DiscoveryWant: 16,
		DiscoveryConcurrency: 16, DiscoveryPaceMs: 20, SafeQName: 101, MaxQName: 253,
		MaxAnswer: 1232, HoldMs: 500, MaxInflight: 128, MaxPathWindow: 32, MaxStreams: 128,
		StreamWindowKiB: 256, SendBufferKiB: 64, SessionIdleSeconds: 90, DialTimeoutSeconds: 90,
	}}
}

func (c config) validate() error {
	if len(c.SystemResolvers) > 8 {
		return errors.New("at most eight network DNS servers are supported")
	}
	for _, resolver := range c.SystemResolvers {
		if _, ok := normalizedResolver(resolver); !ok {
			return errors.New("network DNS server must be an IP address")
		}
	}
	ip, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return errors.New("listen must be a loopback IP:port")
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.IsLoopback() || port == "" {
		return errors.New("SOCKS listener must use loopback, for example 127.0.0.1:10886")
	}
	if ap, err := netip.ParseAddrPort(c.Listen); err != nil || ap.Port() == 0 {
		return errors.New("listen port must be between 1 and 65535")
	}
	if c.Zone != strings.ToLower(c.Zone) || len(c.Zone) > 45 || !strings.Contains(c.Zone, ".") {
		return errors.New("use one lowercase ASCII tunnel domain, maximum 45 characters")
	}
	for _, label := range strings.Split(c.Zone, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return errors.New("invalid tunnel domain")
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return errors.New("tunnel domain must use ASCII letters, numbers, dots and hyphens")
			}
		}
	}
	key, err := base64.StdEncoding.DecodeString(c.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("server PUBLIC key must be a base64-encoded 32-byte Ed25519 key")
	}
	if (c.Username == "") != (c.Password == "") || len(c.Username) > 255 || len(c.Password) > 255 {
		return errors.New("SOCKS authentication needs both username and password, each at most 255 bytes")
	}
	o := c.Soar
	if o.Transport != "auto" && o.Transport != "on" && o.Transport != "only" && o.Transport != "off" {
		return errors.New("resolver transport must be auto, on, only or off")
	}
	if len(o.Country) != 0 && (len(o.Country) != 2 || o.Country[0] < 'A' || o.Country[0] > 'Z' || o.Country[1] < 'A' || o.Country[1] > 'Z') {
		return errors.New("country must be a two-letter code or blank")
	}
	for _, bound := range []struct{ value, low, high int }{
		{o.SafeQName, 101, 253}, {o.MaxQName, o.SafeQName, 253}, {o.MaxAnswer, 512, 1232},
		{o.HoldMs, 100, 1500}, {o.MaxInflight, 8, 1024}, {o.MaxPathWindow, 2, 128}, {o.MaxStreams, 8, 256},
		{o.StreamWindowKiB, 64, 1024}, {o.SendBufferKiB, 32, 1024}, {o.SessionIdleSeconds, 15, 110},
		{o.DialTimeoutSeconds, 5, 120}, {o.DiscoveryWant, 1, 32}, {o.DiscoveryConcurrency, 1, 64}, {o.DiscoveryPaceMs, 20, 5000},
	} {
		if bound.value < bound.low || bound.value > bound.high {
			return errors.New("a Soar advanced setting is outside its supported range; reset to the Balanced preset")
		}
	}
	return nil
}

// bootstrapDiscovery floors discovery parallelism while candidates remain.
// A Limited-path profile (concurrency 1, pace 1500ms) with a 910-resolver
// list otherwise probes one candidate at a time: paths stuck at
// initial+1, inflight=0 when those paths are dead TCP/53 dials, and the
// startup budget expires before a working resolver is ever tried. The
// floor only bites until DiscoveryWant healthy paths exist, after which
// discovery stops adding candidates anyway.
func bootstrapDiscovery(o options, candidates int) (concurrency, paceMs int) {
	concurrency, paceMs = o.DiscoveryConcurrency, o.DiscoveryPaceMs
	if o.Discovery && candidates > 0 {
		concurrency = max(concurrency, 16)
		paceMs = min(paceMs, 20)
	}
	return concurrency, paceMs
}

func (c config) clientConfig(resolvers []string) soar.Config {
	key, _ := base64.StdEncoding.DecodeString(c.PublicKey)
	o := c.Soar
	initial, candidates := c.resolverPlan(resolvers)
	concurrency, paceMs := bootstrapDiscovery(o, len(candidates))
	return soar.Config{
		Zone: c.Zone, ServerKey: key, Resolvers: initial, TCP: o.Transport,
		SafeQName: o.SafeQName, MaxQName: o.MaxQName, MaxAnswer: o.MaxAnswer,
		Hold: time.Duration(o.HoldMs) * time.Millisecond, MaxInflight: o.MaxInflight,
		MaxPathWindow: o.MaxPathWindow, MaxStreams: o.MaxStreams,
		StreamWindow: uint64(o.StreamWindowKiB) * 1024, SendBuffer: o.SendBufferKiB * 1024,
		SessionIdle: time.Duration(o.SessionIdleSeconds) * time.Second,
		Discovery: soar.Discovery{Enabled: o.Discovery, Country: o.Country, Candidates: candidates,
			Want: o.DiscoveryWant, Concurrency: o.DiscoveryConcurrency, Pace: time.Duration(o.DiscoveryPaceMs) * time.Millisecond,
			BootstrapConcurrency: concurrency, BootstrapPace: time.Duration(paceMs) * time.Millisecond},
	}
}

func loadResolvers(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("resolver file could not be opened")
	}
	defer f.Close()
	if stat, err := f.Stat(); err != nil || stat.Size() > 16<<20 {
		return nil, errors.New("resolver file exceeds the 16 MiB input limit")
	}
	var out []string
	seen := map[string]bool{}
	s := bufio.NewScanner(io.LimitReader(f, 16<<20))
	for s.Scan() {
		line := strings.TrimSpace(strings.SplitN(s.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		var addr string
		if ip, err := netip.ParseAddr(line); err == nil {
			addr = net.JoinHostPort(ip.String(), "53")
		} else if ap, err := netip.ParseAddrPort(line); err == nil && ap.Port() != 0 {
			addr = ap.String()
		} else {
			return nil, errors.New("resolver file must contain one IP or IP:port per line")
		}
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out, s.Err()
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

// startupHTTPS authenticates the server and verifies real HTTPS before exposing SOCKS.
func startupHTTPS(ctx context.Context, dial dialFunc, roots *x509.CertPool) error {
	transport := &http.Transport{DialContext: dial, DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, TLSHandshakeTimeout: 45 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
	resp, err := client.Do(req)
	if err != nil {
		var certificateError *tls.CertificateVerificationError
		if errors.As(err, &certificateError) {
			return errors.New("startup HTTPS certificate verification failed; check system certificates and device clock")
		}
		var networkError net.Error
		if ctx.Err() != nil || errors.As(err, &networkError) && networkError.Timeout() {
			return errors.New("startup HTTPS timed out; try another resolver, discovery or the Conservative preset")
		}
		return errors.New("startup HTTPS stream failed; try another resolver or the Conservative preset, and check server outbound HTTPS")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return errors.New("startup HTTPS destination returned an unsuccessful status")
	}
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	return err
}

// startupVerify races parallel HTTPS streams over the tunnel and retries
// once, emitting live session progress. A single stream over a lossy DNS
// path can stall until the whole dial timeout with the UI frozen at
// "Starting Soar" and the SOCKS listener still closed; racing streams
// lets the first path that actually carries traffic win.
func startupVerify(ctx context.Context, dial dialFunc, roots *x509.CertPool) error {
	return startupVerifyDiag(ctx, dial, roots, nil)
}

// diag, when set, returns a one-line session/path summary printed while
// startup waits, so a stuck start is visible in the UI log instead of a
// silent "Starting Soar".
func startupVerifyDiag(ctx context.Context, dial dialFunc, roots *x509.CertPool, diag func() string) error {
	const attempts = 3
	var lastErr error
	percent := 90
	started := time.Now()
	for round := 0; round < 2; round++ {
		var roundCtx context.Context
		var cancel context.CancelFunc
		if deadline, ok := ctx.Deadline(); round == 0 && ok {
			// A stalled round must not consume the whole budget:
			// leave the second half for the retry.
			roundCtx, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
		} else {
			roundCtx, cancel = context.WithCancel(ctx)
		}
		results := make(chan error, attempts)
		for range attempts {
			go func() { results <- startupHTTPS(roundCtx, dial, roots) }()
		}
		progress := time.NewTicker(3 * time.Second)
		failed := 0
		for failed < attempts {
			select {
			case err := <-results:
				if err == nil {
					progress.Stop()
					cancel()
					return nil
				}
				lastErr = err
				failed++
			case <-progress.C:
				if percent < 98 {
					percent++
				}
				fmt.Printf("WD_PROGRESS phase=session percent=%d\n", percent)
				if diag != nil {
					fmt.Printf("SOAR_DIAG startup waiting elapsed=%ds %s\n", int(time.Since(started).Seconds()), diag())
				}
			case <-ctx.Done():
				progress.Stop()
				cancel()
				if lastErr != nil {
					return lastErr
				}
				return ctx.Err()
			}
		}
		progress.Stop()
		cancel()
		if ctx.Err() != nil {
			break
		}
		fmt.Printf("WD_PROGRESS phase=session percent=%d\n", percent)
	}
	return lastErr
}

type proxy struct {
	cfg      config
	dial     dialFunc
	upload   atomic.Int64
	download atomic.Int64
}

func (p *proxy) handle(ctx context.Context, local net.Conn) {
	defer local.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = local.Close()
		case <-done:
		}
	}()
	_ = local.SetDeadline(time.Now().Add(15 * time.Second))
	var hello [2]byte
	if _, err := io.ReadFull(local, hello[:]); err != nil || hello[0] != 5 || hello[1] == 0 {
		return
	}
	methods := make([]byte, int(hello[1]))
	if _, err := io.ReadFull(local, methods); err != nil {
		return
	}
	want := byte(0)
	if p.cfg.Username != "" {
		want = 2
	}
	found := false
	for _, method := range methods {
		if method == want {
			found = true
		}
	}
	if !found {
		_, _ = local.Write([]byte{5, 255})
		return
	}
	if _, err := local.Write([]byte{5, want}); err != nil {
		return
	}
	if want == 2 {
		if _, err := io.ReadFull(local, hello[:]); err != nil || hello[0] != 1 || hello[1] == 0 {
			return
		}
		username := make([]byte, int(hello[1]))
		if _, err := io.ReadFull(local, username); err != nil {
			return
		}
		var size [1]byte
		if _, err := io.ReadFull(local, size[:]); err != nil || size[0] == 0 {
			return
		}
		password := make([]byte, int(size[0]))
		if _, err := io.ReadFull(local, password); err != nil {
			return
		}
		if !hmac.Equal(username, []byte(p.cfg.Username)) || !hmac.Equal(password, []byte(p.cfg.Password)) {
			_, _ = local.Write([]byte{1, 1})
			return
		}
		if _, err := local.Write([]byte{1, 0}); err != nil {
			return
		}
	}
	var header [4]byte
	if _, err := io.ReadFull(local, header[:]); err != nil || header[0] != 5 || header[2] != 0 {
		return
	}
	reply := func(code byte) { _, _ = local.Write([]byte{5, code, 0, 1, 127, 0, 0, 1, 0, 0}) }
	if header[1] != 1 {
		reply(7)
		return
	} // BIND and UDP ASSOCIATE are unsupported.
	var host string
	switch header[3] {
	case 1, 4:
		size := 4
		if header[3] == 4 {
			size = 16
		}
		raw := make([]byte, size)
		if _, err := io.ReadFull(local, raw); err != nil {
			return
		}
		host = net.IP(raw).String()
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(local, size[:]); err != nil || size[0] == 0 {
			return
		}
		raw := make([]byte, int(size[0]))
		if _, err := io.ReadFull(local, raw); err != nil {
			return
		}
		host = string(raw)
		if strings.ContainsAny(host, "\x00\r\n") {
			reply(8)
			return
		}
	default:
		reply(8)
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(local, portBytes[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes[:])
	if port == 0 {
		reply(2)
		return
	}
	// The negotiation deadline must not shorten a slow authenticated tunnel dial.
	_ = local.SetDeadline(time.Time{})
	dialCtx, cancel := context.WithTimeout(ctx, time.Duration(p.cfg.Soar.DialTimeoutSeconds)*time.Second)
	remote, err := p.dial(dialCtx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	cancel()
	if err != nil {
		reply(5)
		return
	}
	defer remote.Close()
	go func() {
		select {
		case <-ctx.Done():
			_ = remote.Close()
		case <-done:
		}
	}()
	reply(0)
	_ = local.SetDeadline(time.Time{})
	// Idle relay timeout: a silent connection must not hold a SOCKS slot
	// forever. Ten minutes without bytes in either direction closes it.
	activity := &atomic.Int64{}
	activity.Store(time.Now().UnixNano())
	idleDone := make(chan struct{})
	defer close(idleDone)
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-idleDone:
				return
			case now := <-ticker.C:
				if now.UnixNano()-activity.Load() > int64(10*time.Minute) {
					_ = local.Close()
					_ = remote.Close()
					return
				}
			}
		}
	}()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := io.Copy(&countWriter{writer: remote, count: &p.upload, activity: activity}, local)
		if half, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
		if err != nil {
			_ = remote.Close()
			_ = local.Close()
		}
	}()
	_, err = io.Copy(&countWriter{writer: local, count: &p.download, activity: activity}, remote)
	if half, ok := local.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
	// If the origin ends its response while the app still holds its upload open,
	// close the app connection to avoid retaining the stream forever.
	_ = local.Close()
	if err != nil {
		_ = remote.Close()
	}
	wg.Wait()
}

type countWriter struct {
	writer   io.Writer
	count    *atomic.Int64
	activity *atomic.Int64
}

func (w *countWriter) Write(data []byte) (int, error) {
	n, err := w.writer.Write(data)
	w.count.Add(int64(n))
	if w.activity != nil && n > 0 {
		w.activity.Store(time.Now().UnixNano())
	}
	return n, err
}

func (p *proxy) serve(ctx context.Context, listener net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer listener.Close()
	go func() { <-ctx.Done(); _ = listener.Close() }()
	slots := make(chan struct{}, p.cfg.Soar.MaxStreams)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	for {
		local, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = local.Close()
			continue
		}
		wg.Add(1)
		go func() { defer wg.Done(); defer func() { <-slots }(); p.handle(ctx, local) }()
	}
}

func telemetry(ctx context.Context, p *proxy, client *soar.Client) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var previousUp, previousDown int64
	ticks := 0
	lastResolverLine := ""
	lastResolverAt := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			up, down := p.upload.Load(), p.download.Load()
			fmt.Printf("WD_TRAFFIC %d B/s (Total: %d B) | %d B/s (Total: %d B)\n", up-previousUp, up, down-previousDown, down)
			previousUp, previousDown = up, down
			ticks++
			if ticks%5 == 0 {
				var detail []string
				for _, path := range client.PathStats() {
					if path.Verified && len(detail) < 4 {
						detail = append(detail, fmt.Sprintf("%s/%s rtt=%dms loss=%.0f%% qname=%d answer=%d window=%.1f suspended=%t", path.Resolver, path.Transport, path.RTT.Milliseconds(), path.Loss*100, path.NameLen, path.AnswerLimit, path.Window, path.Suspended))
					}
				}
				if len(detail) > 0 {
					fmt.Println("SOAR_PATHS " + strings.Join(detail, "; "))
				}
			}
			var active, valid []string
			activeTotal, validTotal := 0, 0
			for _, path := range client.PathStats() {
				if path.Verified {
					validTotal++
					if len(valid) < 64 {
						valid = append(valid, path.Resolver)
					}
				}
				if path.Verified && !path.Suspended {
					activeTotal++
					if len(active) < 64 {
						active = append(active, path.Resolver)
					}
				}
			}
			list := func(values []string) string {
				if len(values) == 0 {
					return "-"
				}
				return strings.Join(values, ",")
			}
			line := fmt.Sprintf("WD_RESOLVERS total_count=%d active_count=%d active_sample=%s active_complete=%t standby_count=0 standby_sample=- standby_complete=true valid_count=%d valid_sample=%s valid_complete=%t rejected_count=0 pending_count=0",
				validTotal, activeTotal, list(active), activeTotal == len(active), validTotal, list(valid), validTotal == len(valid))
			if line != lastResolverLine || time.Since(lastResolverAt) >= 30*time.Second {
				fmt.Println(line)
				lastResolverLine = line
				lastResolverAt = time.Now()
			}
		}
	}
}

func probeResolver(ctx context.Context, cfg config, resolver string, roots *x509.CertPool) bool {
	cfg.Soar.Discovery = false // Another resolver must never validate this candidate.
	client, err := soar.NewClient(cfg.clientConfig([]string{resolver}))
	if err != nil {
		return false
	}
	defer client.Close()
	// The session is lazy: it only establishes once a stream dials, so
	// waiting for Established() before dialing deadlocks until timeout
	// and rejects every resolver. Prove real HTTPS transfer directly;
	// ctx bounds dead resolvers.
	return startupHTTPS(ctx, client.DialContext, roots) == nil
}

// scan streams resolvers from disk through a bounded worker pool; memory
// stays flat for multi-million inputs and results are emitted as they
// complete. Progress lines are throttled to the heartbeat.
func scan(ctx context.Context, cfg config, resolverPath string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	file, err := os.Open(resolverPath)
	if err != nil {
		return errors.New("resolver file could not be opened")
	}
	defer file.Close()
	var completed, valid atomic.Int64
	var printLock sync.Mutex
	emit := func(format string, args ...any) {
		printLock.Lock()
		fmt.Printf(format, args...)
		printLock.Unlock()
	}
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				done, ok := completed.Load(), valid.Load()
				emit("WD_PROGRESS phase=probing completed=%d total=0 valid=%d rejected=%d percent=0\n", done, ok, done-ok)
			}
		}
	}()
	workers := min(max(cfg.Soar.DiscoveryConcurrency, 1), 64)
	work := make(chan string, workers*4)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for resolver := range work {
				probeCtx, probeCancel := context.WithTimeout(ctx, time.Duration(min(cfg.Soar.DialTimeoutSeconds, 30))*time.Second)
				accepted := probeResolver(probeCtx, cfg, resolver, nil)
				probeCancel()
				event := "rejected"
				if accepted {
					event = "valid"
					valid.Add(1)
				}
				completed.Add(1)
				emit("WD_SCAN event=%s resolver=%s\n", event, resolver)
			}
		}()
	}
	seen := map[string]struct{}{}
	scanner := bufio.NewScanner(bufio.NewReaderSize(file, 64*1024))
	scanner.Buffer(make([]byte, 1024), 64*1024)
	var feedErr error
feed:
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		addr, ok := normalizedResolver(line)
		if !ok {
			feedErr = errors.New("resolver file must contain one IP or IP:port per line")
			break
		}
		if _, exists := seen[addr]; exists {
			continue
		}
		// Bounded dedup: chunk files from the desktop are already
		// deduplicated; cap the set so a raw huge file cannot grow RAM.
		if len(seen) < 1<<20 {
			seen[addr] = struct{}{}
		}
		select {
		case work <- addr:
		case <-ctx.Done():
			feedErr = ctx.Err()
			break feed
		}
	}
	if feedErr == nil {
		feedErr = scanner.Err()
	}
	close(work)
	wg.Wait()
	cancel()
	<-heartbeatDone
	done, ok := completed.Load(), valid.Load()
	emit("WD_SCAN event=complete total=%d valid=%d rejected=%d\n", done, ok, done-ok)
	return feedErr
}

func run(ctx context.Context, args []string) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	fs := flag.NewFlagSet("whitedns-soar", flag.ContinueOnError)
	configFile := fs.String("config", "", "JSON engine configuration")
	resolverFile := fs.String("resolvers", "", "resolver list file")
	scanOnly := fs.Bool("scan-only", false, "validate each resolver with the Soar server key")
	version := fs.Bool("version", false, "print version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *version {
		fmt.Println("WhiteDNS Soar engine; Soar v0.2.6 + WhiteDNS transport fixes")
		return nil
	}
	if *configFile == "" || *resolverFile == "" || fs.NArg() != 0 {
		return errors.New("-config and -resolvers are required")
	}
	f, err := os.Open(*configFile)
	if err != nil {
		return errors.New("engine configuration could not be opened")
	}
	cfg := defaults()
	decoder := json.NewDecoder(io.LimitReader(f, 65536))
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&cfg)
	if err == nil && decoder.More() {
		err = errors.New("trailing data")
	}
	_ = f.Close()
	if err != nil {
		return errors.New("invalid Soar engine JSON configuration")
	}
	if cfg.Username == "" {
		fmt.Fprintln(os.Stderr, "WARNING: Soar SOCKS listener has no authentication; it is loopback-only, but any local process can use the tunnel. Enable SOCKS authentication in the app settings.")
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	if *scanOnly {
		return scan(ctx, cfg, *resolverFile)
	}
	resolvers, err := loadResolvers(*resolverFile)
	if err != nil {
		return err
	}
	if len(resolvers) == 0 && !cfg.Soar.Discovery {
		return errors.New("add resolvers or enable Soar discovery")
	}
	if len(resolvers) > 128 && !cfg.Soar.Discovery {
		return errors.New("use at most 128 runtime resolvers, or enable discovery for the remaining candidates")
	}
	if len(resolvers) > 8192 {
		return errors.New("runtime list is too large; scan it first and use the working resolvers")
	}
	fmt.Println("WD_PROGRESS phase=session percent=90")
	initial, candidates := cfg.resolverPlan(resolvers)
	concurrency, paceMs := bootstrapDiscovery(cfg.Soar, len(candidates))
	fmt.Printf("SOAR_DIAG start zone=%s configured=%d initial=%d candidates=%d discovery=%t discovery_concurrency=%d discovery_pace_ms=%d transport=%s safe_qname=%d max_answer=%d dial_timeout=%ds\n",
		cfg.Zone, len(resolvers), len(initial), len(candidates), cfg.Soar.Discovery, concurrency, paceMs, cfg.Soar.Transport, cfg.Soar.SafeQName, cfg.Soar.MaxAnswer, cfg.Soar.DialTimeoutSeconds)
	// transport=only is dead on networks whose resolvers refuse TCP/53:
	// every path stays not-up, no hello is ever sent (inflight=0), and
	// discovery rotates candidates that die the same way, while the same
	// resolvers answer the other engines over UDP. Give TCP-only a bounded
	// first attempt; if it cannot establish, retry once with auto
	// (UDP first, TCP fallback) inside the same startup budget instead of
	// failing a profile whose resolvers demonstrably work.
	attempts := []string{cfg.Soar.Transport}
	if cfg.Soar.Transport == "only" {
		attempts = append(attempts, "auto")
	}
	budget := time.Duration(cfg.Soar.DialTimeoutSeconds) * time.Second
	started := time.Now()
	var client *soar.Client
	var p *proxy
	for i, transport := range attempts {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		attemptCfg := cfg
		attemptCfg.Soar.Transport = transport
		client, err = soar.NewClient(attemptCfg.clientConfig(resolvers))
		if err != nil {
			return errors.New("Soar client configuration could not be started")
		}
		p = &proxy{cfg: cfg, dial: client.DialContext}
		attemptCtx, stopTelemetry := context.WithCancel(ctx)
		go telemetry(attemptCtx, p, client)
		diag := func() string {
			verified, suspended, inflight, up, answers, authFail := 0, 0, 0, 0, 0, 0
			rcodes := map[int]int{}
			paths := client.PathStats()
			for _, path := range paths {
				if path.Verified {
					verified++
				}
				if path.Suspended {
					suspended++
				}
				if path.Up {
					up++
				}
				inflight += path.Inflight
				answers += path.Answers
				authFail += path.AuthFail
				if path.LastRcode >= 0 {
					rcodes[path.LastRcode]++
				}
			}
			rcodeSummary := "-"
			if len(rcodes) > 0 {
				parts := make([]string, 0, len(rcodes))
				for _, code := range []int{1, 2, 3, 4, 5} {
					if n := rcodes[code]; n > 0 {
						parts = append(parts, fmt.Sprintf("%d:%d", code, n))
					}
				}
				rcodeSummary = strings.Join(parts, ",")
			}
			return fmt.Sprintf("transport=%s established=%t paths=%d up=%d verified=%d suspended=%d inflight=%d answers=%d auth_fail=%d rcodes=%s",
				transport, client.Established(), len(paths), up, verified, suspended, inflight, answers, authFail, rcodeSummary)
		}
		remaining := budget - time.Since(started)
		if remaining <= 0 {
			stopTelemetry()
			client.Close()
			client = nil
			break
		}
		attemptBudget := remaining
		if i+1 < len(attempts) {
			attemptBudget = min(remaining/3, 25*time.Second)
			attemptBudget = max(attemptBudget, min(remaining, 10*time.Second))
		}
		probeCtx, cancel := context.WithTimeout(ctx, attemptBudget)
		err = startupVerifyDiag(probeCtx, client.DialContext, nil, diag)
		cancel()
		if err == nil {
			defer client.Close()
			defer stopTelemetry()
			break
		}
		if ctx.Err() == nil {
			fmt.Printf("SOAR_DIAG startup failed %s error=%v\n", diag(), err)
		}
		established := client.Established()
		stopTelemetry()
		client.Close()
		client = nil
		if established {
			return err
		}
		if i+1 < len(attempts) && ctx.Err() == nil {
			fmt.Printf("SOAR_DIAG fallback transport=%s reason=no-authenticated-tunnel\n", attempts[i+1])
		}
	}
	if client == nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if cfg.Soar.Transport == "only" {
			return errors.New("no authenticated DNS tunnel over TCP-only or UDP fallback; verify the public key and delegation, or enable discovery/change network resolvers")
		}
		return errors.New("no authenticated DNS tunnel; verify the public key and delegation, or enable discovery/change network resolvers")
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return errors.New("local SOCKS port is unavailable; stop the other connection or choose another proxy port")
	}
	fmt.Println("SOAR_READY authenticated=1 https=1")
	fmt.Println("WD_PROGRESS phase=connected percent=100")
	return p.serve(ctx, listener)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "SOAR_ERROR: "+err.Error())
		os.Exit(1)
	}
}
