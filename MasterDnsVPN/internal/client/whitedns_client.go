package client

// WhiteDNS client state initialization preserved from local patches. The
// only client.go changes are the struct fields and one call to
// initWhiteDNSState from New.

import "os"

func (c *Client) initWhiteDNSState() {
	if c == nil {
		return
	}
	c.resolverClass = make(map[string]resolverClassification)
	c.mtuScanControlFile = os.Getenv(mtuScanControlEnv)
	c.fullInitialMTUScan = whitednsBoolEnv(fullInitialMTUScanEnv)
	c.skipInitialMTUScan = whitednsBoolEnv(skipInitialMTUScanEnv)
	c.fastStartEnabled = whitednsBoolEnv(fastStartEnv)
	c.scannerReportPath = os.Getenv(scannerReportEnv)
	c.scannerInputPath = os.Getenv(scannerInputEnv)
	c.scannerReportSeen = make(map[string]struct{})
	c.lastMTUProgressPercent = -1

	cfg := c.cfg
	c.debugf(
		"client config loaded: resolvers=%d domains=%d strategy=%d packet_dup=%d setup_dup=%d mtu_up=%d..%d mtu_down=%d..%d mtu_retries=%d mtu_timeout=%.3gs mtu_parallel=%d full_initial_mtu_scan=%t skip_initial_mtu_scan=%t fast_start=%t startup_loss_enabled=%t startup_loss_samples=%d startup_loss_max=%d startup_loss_candidates=%d mtu_recheck_enabled=%t mtu_recheck_interval=%dm auto_disable=%t auto_disable_window=%.3gs workers=%d process_workers=%d rx_channel=%d socks_udp_timeout=%.3gs ping_intervals=%.3g/%.3g/%.3g/%.3g",
		len(cfg.Resolvers),
		len(cfg.Domains),
		cfg.ResolverBalancingStrategy,
		cfg.PacketDuplicationCount,
		cfg.SetupPacketDuplicationCount,
		cfg.MinUploadMTU,
		cfg.MaxUploadMTU,
		cfg.MinDownloadMTU,
		cfg.MaxDownloadMTU,
		cfg.MTUTestRetries,
		cfg.MTUTestTimeout,
		cfg.EffectiveMTUTestParallelism(),
		c.fullInitialMTUScan,
		c.skipInitialMTUScan,
		c.fastStartEnabled,
		cfg.MTUStartupLossVerifyEnabled,
		cfg.MTUStartupLossVerifySamples,
		cfg.MTUStartupLossVerifyMaxLossPercent,
		cfg.MTUStartupLossVerifyCandidates,
		cfg.MTURecheckEnabled,
		cfg.MTURecheckIntervalMinutes,
		cfg.AutoDisableTimeoutServers,
		cfg.AutoDisableTimeoutWindowSeconds,
		cfg.RX_TX_Workers,
		cfg.TunnelProcessWorkers,
		cfg.EffectiveRXChannelSize(),
		cfg.SOCKSUDPAssociateReadTimeoutSeconds,
		cfg.PingAggressiveIntervalSeconds,
		cfg.PingLazyIntervalSeconds,
		cfg.PingCooldownIntervalSeconds,
		cfg.PingColdIntervalSeconds,
	)
}
