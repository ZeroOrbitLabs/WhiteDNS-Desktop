package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"cottendns-go/internal/cottenmax"
)

func (c *Client) runCottenMax(ctx context.Context) error {
	ctx, cancelRuntime := context.WithCancel(ctx)
	defer cancelRuntime()
	defer c.closeSharedEncryptedDNSClient()
	defer c.closeResolverCacheLog()
	if len(c.cfg.Domains) == 0 {
		return fmt.Errorf("cottenmax requires a tunnel domain")
	}
	c.runtimePhase.Store(clientPhaseConnecting)
	defer c.runtimePhase.Store(clientPhaseStopped)
	c.logConnectionProgress("starting", 5, "mode", "cottenmax")
	engine, err := c.newCottenMaxEngine()
	if err != nil {
		return err
	}
	c.cottenMax.Store(engine)
	defer engine.Close()
	c.log.Warnf("Experimental CottenMax: safe startup, held polls, ephemeral keys, byte-range retransmission and implicit upload ACKs; no automatic legacy downgrade")
	go c.runTrafficStatsReporter(ctx)
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c.logResolverRuntimeState()
			}
		}
	}()
	// Start authentication immediately so a client does not wait for a local
	// proxy request before learning its usable DNS paths. The proxy listener
	// still starts immediately; warmup never gates fast startup.
	startupDone := make(chan struct{})
	startupErr := make(chan error, 1)
	go func() {
		defer close(startupDone)
		if err := c.runCottenMaxStartup(ctx, engine); err != nil {
			startupErr <- err
			cancelRuntime()
		}
	}()
	defer func() {
		cancelRuntime()
		<-startupDone
	}()
	listener := NewTCPListener(c, c.cfg.ProtocolType)
	if err := listener.Start(ctx, c.cfg.ListenIP, c.cfg.ListenPort); err != nil {
		return err
	}
	defer listener.Stop()
	if c.cfg.LocalDNSEnabled {
		c.ensureLocalDNSCachePersistence(ctx)
		dns := NewDNSListener(c)
		if err := dns.Start(ctx, c.cfg.LocalDNSIP, c.cfg.LocalDNSPort); err != nil {
			return err
		}
		defer dns.Stop()
	}
	defer c.clearPendingDNSQueries()
	<-ctx.Done()
	select {
	case err := <-startupErr:
		return err
	default:
		return nil
	}
}

type cottenMaxStartup interface {
	Authenticate(context.Context) error
	Probe(context.Context, int) error
}

// Startup failure caps. A single transient failure must not kill startup
// (the pre-1.4.26 behaviour kept retrying and recovered on lossy paths), but
// a persistent incompatibility must still surface as a clear failed state
// instead of an endless connecting retry.
const (
	// cottenMaxFECNotConfirmedLimit bounds consecutive attempts whose probe
	// never confirms download FEC before startup fails permanently.
	cottenMaxFECNotConfirmedLimit = 3
	// cottenMaxProbeResetLimit bounds accumulated authenticated-probe stream
	// resets before startup fails permanently.
	cottenMaxProbeResetLimit = 8
)

// cottenMaxStartupBackoff is the retry delay after the given 1-based failed
// attempt: 1s, 2s, 4s, then capped at 8s.
func cottenMaxStartupBackoff(attempt int) time.Duration {
	return time.Second << min(max(attempt-1, 0), 3)
}

func cottenMaxStartupSleep(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// Apps wait for authenticated transfer proof before enabling device routing.
// Keep retrying without application traffic: a one-shot warmup timeout otherwise
// leaves their local SOCKS listener alive but their VPN waiting forever. Each
// stage gets its own deadline so a slow handshake cannot consume the probe's
// entire budget. The same engine retains its resolver/session recovery state.
func (c *Client) runCottenMaxStartup(ctx context.Context, engine cottenMaxStartup) error {
	return c.runCottenMaxStartupWithSleep(ctx, engine, cottenMaxStartupSleep)
}

func (c *Client) runCottenMaxStartupWithSleep(ctx context.Context, engine cottenMaxStartup, sleep func(context.Context, time.Duration) bool) error {
	fecState := "off"
	if c.cfg.CottenMaxFECDownloadEnabled {
		fecState = "on"
	}
	c.log.Warnf("CottenMax startup: download FEC %s (effective); no automatic FEC downgrade", fecState)
	// Failure counters are only cleared by success. An authenticating or
	// other non-reset failure in between must not erase accumulated probe
	// resets or FEC-not-confirmed attempts, or an alternating failure
	// pattern would retry forever without ever reaching a cap.
	consecutiveResets := 0
	consecutiveFECNotConfirmed := 0
	for attempt := 1; ctx.Err() == nil; attempt++ {
		if c.runtimePhase.Load() == clientPhaseConnected {
			return nil
		}
		stage := "authenticating"
		c.logConnectionProgress(stage, 10, "mode", "cottenmax", "attempt", attempt)
		stageCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := engine.Authenticate(stageCtx)
		cancel()
		if err == nil && ctx.Err() == nil {
			stage = "verifying"
			c.logConnectionProgress(stage, 90, "mode", "cottenmax", "attempt", attempt)
			stageCtx, cancel = context.WithTimeout(ctx, 30*time.Second)
			err = engine.Probe(stageCtx, 32)
			cancel()
		}
		if ctx.Err() != nil {
			return nil
		}
		if err == nil {
			consecutiveResets = 0
			consecutiveFECNotConfirmed = 0
			if c.runtimePhase.Swap(clientPhaseConnected) != clientPhaseConnected {
				c.logConnectionProgress("connected", 100, "mode", "cottenmax")
			}
			return nil
		}
		// A real, confirmed proxy connection can also establish readiness while
		// this diagnostic is running. Never overwrite it with a stale failure.
		if c.runtimePhase.Load() == clientPhaseConnected {
			return nil
		}
		// Permanent configuration/compatibility failures must surface as a
		// clear failed state, not an endless connecting retry — but only
		// once they persist: an FEC echo that never arrives across
		// cottenMaxFECNotConfirmedLimit attempts, or the authenticated
		// probe stream being reset cottenMaxProbeResetLimit times. A
		// single timeout on a lossy path is transient and retries; FEC is
		// never silently downgraded to make the probe pass.
		if errors.Is(err, cottenmax.ErrFECNotConfirmed) {
			consecutiveFECNotConfirmed++
			if consecutiveFECNotConfirmed >= cottenMaxFECNotConfirmedLimit {
				c.log.Warnf("CottenMax %s failed permanently (%v) after %d attempts; not retrying. Update the server or disable download FEC and reconnect.", stage, err, consecutiveFECNotConfirmed)
				return err
			}
		}
		if stage == "verifying" && errors.Is(err, cottenmax.ErrStreamReset) {
			consecutiveResets++
			if consecutiveResets >= cottenMaxProbeResetLimit {
				c.log.Warnf("CottenMax %s failed permanently (%v) after %d resets; not retrying. Check the server build, domain and shared key, or disable download FEC if it is on.", stage, err, consecutiveResets)
				return err
			}
		}
		delay := cottenMaxStartupBackoff(attempt)
		c.log.Warnf("CottenMax %s failed (%v); retrying in %s. Check the resolver path, server build, domain and shared key if this persists.", stage, err, delay)
		c.logConnectionProgress("retry", 10, "mode", "cottenmax", "stage", stage, "attempt", attempt, "retry_ms", delay.Milliseconds())
		if !sleep(ctx, delay) {
			return nil
		}
	}
	return nil
}

// DoT encrypts and authenticates the client-to-resolver hop. The resolver is
// dialed by its configured IP, avoiding a bootstrap lookup through intercepted
// system DNS. Explicit DoT never falls back to a plaintext resolver transport.
func (c *Client) dialCottenMaxDoT(ctx context.Context, network, address string) (net.Conn, error) {
	target := resolverHostWithPort(address, c.cfg.ResolverDoTPort)
	cfg := c.resolverTLSConfig()
	if cfg.ServerName == "" {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		cfg.ServerName = host
	}
	dialer := &tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
	return dialer.DialContext(ctx, network, target)
}

func (c *Client) serveCottenMaxStream(ctx context.Context, local net.Conn, target string, version byte, replyConn net.Conn) {
	defer local.Close()
	active := c.cottenMaxStreams.Add(1)
	defer c.cottenMaxStreams.Add(-1)
	limit := c.cfg.MaxActiveStreams
	if limit <= 0 {
		limit = 64
	}
	var remote net.Conn
	var err error
	if active > int64(min(limit, cottenmax.MaxStreamsLimit)) {
		err = fmt.Errorf("cottenmax: stream limit reached")
	} else {
		dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if version == 0 {
			remote, err = c.cottenMax.Load().DialStream(dialCtx, target)
		} else {
			remote, err = c.cottenMax.Load().Dial(dialCtx, target)
		}
		cancel()
	}
	if err != nil {
		c.streamDialFailures.Add(1)
		c.cottenMaxReply(replyConn, version, false)
		return
	}
	defer remote.Close()
	if c.runtimePhase.Swap(clientPhaseConnected) != clientPhaseConnected {
		c.logConnectionProgress("connected", 100, "mode", "cottenmax")
	}
	if !c.cottenMaxReply(replyConn, version, true) {
		return
	}
	_ = local.SetDeadline(time.Time{})
	// Cancellation closes both directions, including an idle local socket.
	stop := context.AfterFunc(ctx, func() { local.Close(); remote.Close() })
	defer stop()
	uploadDone := make(chan struct{})
	go func() {
		defer close(uploadDone)
		_, copyErr := io.Copy(cottenMaxCounter{remote, &c.txTotalBytes}, local)
		if copyErr != nil {
			remote.Close()
			local.Close()
			return
		}
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, copyErr := io.Copy(cottenMaxCounter{local, &c.rxTotalBytes}, remote)
	if copyErr != nil {
		local.Close()
		remote.Close()
	} else if cw, ok := local.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	<-uploadDone
}

type cottenMaxCounter struct {
	io.Writer
	count *atomic.Uint64
}

func (w cottenMaxCounter) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	w.count.Add(uint64(n))
	return n, err
}

func (c *Client) cottenMaxReply(conn net.Conn, version byte, success bool) bool {
	_ = conn.SetWriteDeadline(time.Now().Add(c.cfg.LocalHandshakeTimeout()))
	defer conn.SetWriteDeadline(time.Time{})
	var err error
	switch version {
	case SOCKS4_VERSION:
		err = c.sendSocks4Reply(conn, success)
	case SOCKS5_VERSION:
		reply := byte(SOCKS5_REPLY_GENERAL_FAILURE)
		if success {
			reply = SOCKS5_REPLY_SUCCESS
		}
		err = c.sendSocksReply(conn, reply, SOCKS5_ATYP_IPV4, net.IPv4zero, 0)
	case httpProxyCONNECT:
		if success {
			_, err = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		} else {
			sendHTTPError(conn, 502)
		}
	case httpProxyPlain:
		if !success {
			sendHTTPError(conn, 502)
		}
	}
	return err == nil
}

// Stream transports can carry padding; never apply it to the plain DNS path.
func cottenMaxEnginePadding(transport string, block int) int {
	if transport == "dot" {
		return block
	}
	return 0 // HTTPS/QUIC adapters pad once, after the engine prepares its query.
}

// newCottenMaxEngine shares the exact runtime configuration with standalone
// authenticated scans; callers may restrict cfg.Resolvers/ResolverTransport.
func (c *Client) newCottenMaxEngine() (*cottenmax.Client, error) {
	if len(c.cfg.Domains) == 0 {
		return nil, fmt.Errorf("cottenmax requires a tunnel domain")
	}
	resolvers := make([]string, 0, len(c.cfg.Resolvers))
	for _, r := range c.cfg.Resolvers {
		if c.cfg.ResolverIPMode == "ipv4" && resolverAddressIsIPv6(r.IP) {
			continue
		}
		if c.cfg.ResolverIPMode == "ipv6" && !resolverAddressIsIPv6(r.IP) {
			continue
		}
		resolvers = append(resolvers, formatResolverEndpoint(r.IP, r.Port))
	}
	tcp := "auto"
	if c.cfg.ResolverTransport == "udp" {
		tcp = "off"
	}
	if c.cfg.ResolverTransport == "tcp" || c.cfg.ResolverTransport == "dot" {
		tcp = "only"
	}
	var dialTCP func(context.Context, string, string) (net.Conn, error)
	var listenPacket func(context.Context, string, string) (net.PacketConn, error)
	if c.cfg.ResolverTransport == "dot" {
		if c.cfg.ResolverTLSInsecureSkipVerify && strings.TrimSpace(c.cfg.ResolverTLSPin) == "" {
			return nil, fmt.Errorf("cottenmax DoT requires certificate verification or RESOLVER_TLS_PIN")
		}
		dialTCP = c.dialCottenMaxDoT
	}
	if c.cfg.ResolverTransport == "doh" || c.cfg.ResolverTransport == "doh3" || c.cfg.ResolverTransport == "doq" {
		listenPacket = c.newCottenMaxEncryptedPacketConn
		tcp = "off"
	}
	if len(resolvers) == 0 && !c.cfg.ResolverDiscoveryEnabled {
		return nil, fmt.Errorf("cottenmax: no resolvers for configured address family")
	}
	// Hard query budgets cannot be applied by blocking Soar's send callback:
	// it holds its session lock while sending. Reject until scheduled pacing
	// can be integrated without stalling answer processing or loss detection.
	if c.cfg.QueryRateLimited() {
		return nil, fmt.Errorf("experimental cottenmax does not yet support hard QUERY_RATE_LIMIT_* budgets; use legacy")
	}
	engine, err := cottenmax.NewClient(cottenmax.ClientConfig{
		FECDownloadEnabled: c.cfg.CottenMaxFECDownloadEnabled, FECDataShards: c.cfg.CottenMaxFECDataShards, FECParityShards: c.cfg.CottenMaxFECParityShards,
		Domain: c.cfg.Domains[0], PublicKey: c.cfg.CottenMaxServerPublicKey,
		Secret: c.cfg.EncryptionKey, Resolvers: resolvers, TCP: tcp,
		Domains:          append(append([]string(nil), c.cfg.Domains[1:]...), c.cfg.StandbyDomains...),
		FailoverAfter:    time.Duration(c.cfg.CottenMaxFailoverAfterMilliseconds) * time.Millisecond,
		QNameLabelLength: c.cfg.QNameLabelLength, QNameLabelJitter: c.cfg.QNameLabelJitter, QNameLossGuard: c.cfg.CottenMaxQNameLossGuard,
		SafeQName: c.cfg.CottenMaxSafeQName, MaxQName: c.cfg.CottenMaxMaxQName, MaxAnswer: c.cfg.CottenMaxMaxAnswer,
		MaxPathWindow: c.cfg.CottenMaxMaxPathWindow, MaxInflight: c.cfg.CottenMaxMaxInflight,
		SessionIdle:                  time.Duration(c.cfg.CottenMaxSessionIdleMilliseconds) * time.Millisecond,
		EncryptedDNSPaddingBlockSize: cottenMaxEnginePadding(c.cfg.ResolverTransport, c.cfg.DNSPaddingBlockSize),
		ListenPacket:                 listenPacket,
		DiscoveryForDomain:           func(domain string) cottenmax.Discovery { return c.cottenMaxDiscoveryForDomain(domain, resolvers) },
		Hold:                         time.Duration(c.cfg.CottenMaxHoldMilliseconds) * time.Millisecond,
		MaxStreams:                   min(c.cfg.MaxActiveStreams, cottenmax.MaxStreamsLimit),
		DialTCP:                      dialTCP,
		Discovery:                    c.cottenMaxDiscovery(resolvers),
	})
	if err != nil {
		return nil, err
	}
	return engine, nil
}
