package client

// WhiteDNS initial-MTU logic, preserved from the pre-upstream local patches:
// early start after a small valid target with the remaining probes finishing
// in the background, an optional full scan, and a trusted-MTU skip mode.
// Upstream FastStart/discovery only runs when explicitly enabled; see
// whitedns_faststart.go.

import (
	"context"
	"sync"
	"time"

	"masterdnsvpn-go/internal/logger"
)

type mtuScanResult struct {
	index int
	conn  Connection
}

type mtuDecision struct {
	active        bool
	reason        mtuRejectReason
	rejectValue   int
	uploadBytes   int
	uploadChars   int
	downloadBytes int
	resolveTime   time.Duration
}

// runInitialMTUStage is the entry point used by Client.Run. It preserves the
// local stage diagnostics around whichever initial-MTU path is selected.
func (c *Client) runInitialMTUStage(ctx context.Context) error {
	c.debugf(
		"entering initial MTU stage: total_resolvers=%d active=%d full_initial_mtu_scan=%t skip_initial_mtu_scan=%t fast_start=%t",
		c.balancer.TotalCount(),
		len(c.balancer.ActiveConnections()),
		c.fullInitialMTUScan,
		c.skipInitialMTUScan,
		c.whiteDNSFastStartEnabled(),
	)
	if err := c.RunInitialMTUTests(ctx); err != nil {
		return err
	}
	mtuState := c.mtuStateSnapshot()
	c.debugf(
		"initial MTU stage complete: synced_upload=%d synced_download=%d upload_chars=%d active=%d",
		mtuState.UploadMTU,
		mtuState.DownloadMTU,
		mtuState.UploadChars,
		len(c.balancer.ActiveConnections()),
	)
	return nil
}

// runWhiteDNSInitialMTUTests is the preserved local initial-MTU flow. It is
// used unless upstream FastStart is explicitly enabled (and neither the
// full-scan nor the trusted-skip desktop mode is requested).
func (c *Client) runWhiteDNSInitialMTUTests(ctx context.Context) error {
	if c == nil || c.balancer == nil {
		return ErrNoValidConnections
	}
	if c.balancer.TotalCount() == 0 {
		return ErrNoValidConnections
	}
	if c.skipInitialMTUScan {
		return c.activateTrustedInitialMTUConnections()
	}
	c.debugf(
		"initial MTU tests starting: mode=%s total_resolvers=%d packet_dup=%d setup_dup=%d mtu_parallel=%d timeout=%s",
		map[bool]string{true: "full-scan", false: "early-start"}[c.fullInitialMTUScan],
		c.balancer.TotalCount(),
		c.cfg.PacketDuplicationCount,
		c.cfg.SetupPacketDuplicationCount,
		c.cfg.EffectiveMTUTestParallelism(),
		c.mtuTestTimeout,
	)
	c.resetResolverClassificationsPending(c.balancer.AllConnections())
	if c.fullInitialMTUScan {
		return c.runFullMTUTests(ctx)
	}
	return c.runEarlyStartMTUTests(ctx)
}

func (c *Client) activateTrustedInitialMTUConnections() error {
	connections := c.balancer.AllConnections()
	if len(connections) == 0 {
		return ErrNoValidConnections
	}

	uploadMTU := trustedInitialMTU(c.cfg.MaxUploadMTU, c.cfg.MinUploadMTU)
	downloadMTU := trustedInitialMTU(c.cfg.MaxDownloadMTU, c.cfg.MinDownloadMTU)
	if uploadMTU <= 0 || downloadMTU <= 0 {
		return ErrNoValidConnections
	}
	uploadChars := c.encodedCharsForPayload(uploadMTU)
	if uploadChars <= 0 {
		uploadChars = uploadMTU
	}

	c.debugf(
		"skipping initial MTU scan with trusted resolver state: total=%d upload=%d download=%d upload_chars=%d",
		len(connections),
		uploadMTU,
		downloadMTU,
		uploadChars,
	)
	if c.log != nil {
		c.log.Infof(
			"<green>Skipping initial MTU tests with trusted resolver MTU: upload=<cyan>%d</cyan>, download=<cyan>%d</cyan></green>",
			uploadMTU,
			downloadMTU,
		)
	}

	c.resetResolverClassificationsPending(connections)
	c.prepareMTUSuccessOutputFile()
	c.logConnectionProgress("mtu", 80, "completed", len(connections), "total", len(connections), "valid", len(connections), "rejected", 0)

	active := make([]Connection, 0, len(connections))
	for _, conn := range connections {
		if conn.Key == "" {
			continue
		}
		conn.UploadMTUBytes = uploadMTU
		conn.UploadMTUChars = uploadChars
		conn.DownloadMTUBytes = downloadMTU
		conn.IsValid = true
		_ = c.balancer.ApplyMTUProbeResult(conn.Key, conn.UploadMTUBytes, conn.UploadMTUChars, conn.DownloadMTUBytes, 0, true)
		c.markResolverValid(conn.Key)
		c.appendMTUSuccessLine(&conn)
		active = append(active, conn)
	}
	if len(active) == 0 {
		return ErrNoValidConnections
	}

	c.applySyncedMTUState(uploadMTU, downloadMTU, uploadChars)
	c.appendMTUUsageSeparatorOnce()
	c.logConnectionProgress("selecting", 85, "valid", len(active))
	c.logMTUCompletion(active)
	c.logResolverRuntimeState()
	return nil
}

func trustedInitialMTU(values ...int) int {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 0
}

func pluralSuffix(count int) string {
	if count == 1 {
		return ""
	}
	return "s"
}

func (c *Client) runFullMTUTests(ctx context.Context) error {
	scanConnections := c.balancer.AllConnections()
	if len(scanConnections) == 0 {
		return ErrNoValidConnections
	}

	uploadCaps := c.precomputeUploadCaps()
	workerCount := min(max(1, c.cfg.EffectiveMTUTestParallelism()), len(scanConnections))
	c.debugf("full MTU scan configured: total=%d workers=%d", len(scanConnections), workerCount)
	c.logMTUStart(workerCount)
	c.prepareMTUSuccessOutputFile()

	counters := &mtuScanCounters{}
	c.logMTUProgress(counters, len(scanConnections))
	if workerCount <= 1 {
		for idx := range scanConnections {
			if err := ctx.Err(); err != nil {
				return nil
			}
			if !c.waitIfMTUScanPaused(ctx) {
				return nil
			}
			conn := scanConnections[idx]
			c.runConnectionMTUTest(ctx, conn, idx+1, len(scanConnections), uploadCaps[conn.Domain], counters)
		}
	} else {
		jobs := make(chan int, len(scanConnections))
		var wg sync.WaitGroup
		for range workerCount {
			wg.Go(func() {
				for idx := range jobs {
					if err := ctx.Err(); err != nil {
						return
					}
					if !c.waitIfMTUScanPaused(ctx) {
						return
					}
					conn := scanConnections[idx]
					c.runConnectionMTUTest(ctx, conn, idx+1, len(scanConnections), uploadCaps[conn.Domain], counters)
				}
			})
		}

		for idx := range scanConnections {
			select {
			case <-ctx.Done():
				close(jobs)
				wg.Wait()
				return nil
			case jobs <- idx:
			}
		}
		close(jobs)
		wg.Wait()
	}

	activeConns := c.balancer.ActiveConnections()
	validConns, minUpload, minDownload, minUploadChars := c.optimizeMTUResolvers(activeConns)
	c.logConnectionProgress("selecting", 85, "valid", len(validConns))
	if len(validConns) == 0 {
		if c.log != nil {
			c.log.Errorf("<red>No valid connections found after MTU testing!</red>")
		}
		return ErrNoValidConnections
	}

	c.applySyncedMTUState(minUpload, minDownload, minUploadChars)
	c.appendMTUUsageSeparatorOnce()
	c.logMTUCompletion(validConns)
	c.logResolverRuntimeState()
	c.debugf(
		"full MTU scan complete: %s synced_upload=%d synced_download=%d upload_chars=%d",
		debugConnectionSummary(validConns, 8),
		minUpload,
		minDownload,
		minUploadChars,
	)
	return nil
}

func (c *Client) runEarlyStartMTUTests(ctx context.Context) error {
	scanConnections := c.balancer.AllConnections()
	if len(scanConnections) == 0 {
		return ErrNoValidConnections
	}

	uploadCaps := c.precomputeUploadCaps()
	workerCount := min(max(1, c.cfg.EffectiveMTUTestParallelism()), len(scanConnections))
	c.logMTUStart(workerCount)
	c.prepareMTUSuccessOutputFile()

	counters := &mtuScanCounters{}
	c.logMTUProgress(counters, len(scanConnections))
	results := c.startMTUProbeScan(ctx, scanConnections, uploadCaps, workerCount, counters)
	target := c.initialMTUEarlyStartTarget(len(scanConnections))
	c.debugf(
		"early-start MTU scan configured: total=%d workers=%d early_target=%d packet_dup=%d setup_dup=%d",
		len(scanConnections),
		workerCount,
		target,
		c.cfg.PacketDuplicationCount,
		c.cfg.SetupPacketDuplicationCount,
	)
	validConns := make([]Connection, 0, target)

	for result := range results {
		if result.conn.IsValid {
			validConns = append(validConns, result.conn)
			c.debugf(
				"early-start MTU valid resolver: resolver=%s domain=%s up=%d down=%d valid=%d target=%d",
				result.conn.ResolverLabel,
				result.conn.Domain,
				result.conn.UploadMTUBytes,
				result.conn.DownloadMTUBytes,
				len(validConns),
				target,
			)
		}
		if len(validConns) >= target {
			if err := c.activateInitialMTUSelection(validConns); err != nil {
				return err
			}
			if len(validConns) < len(scanConnections) {
				if c.log != nil {
					c.log.Infof(
						"<green>⚡ Starting after <cyan>%d</cyan> valid resolvers; remaining MTU probes continue in the background</green>",
						len(validConns),
					)
				}
				c.debugf(
					"early-start threshold reached: target=%d selected=%s remaining_probe_count_at_least=%d",
					target,
					debugConnectionSummary(validConns, 8),
					max(0, len(scanConnections)-len(validConns)),
				)
				go c.finishMTUScanInBackground(results)
			}
			return nil
		}
	}

	if len(validConns) == 0 {
		if c.log != nil {
			c.log.Errorf("<red>No valid connections found after MTU testing!</red>")
		}
		return ErrNoValidConnections
	}
	return c.activateInitialMTUSelection(validConns)
}

func (c *Client) startMTUProbeScan(ctx context.Context, scanConnections []Connection, uploadCaps map[string]int, workerCount int, counters *mtuScanCounters) <-chan mtuScanResult {
	total := len(scanConnections)
	results := make(chan mtuScanResult, max(1, workerCount))

	if workerCount <= 1 {
		go func() {
			defer close(results)
			for idx := range scanConnections {
				if ctx.Err() != nil {
					return
				}
				if !c.waitIfMTUScanPaused(ctx) {
					return
				}
				conn := scanConnections[idx]
				scanned := c.runConnectionMTUTestDetached(ctx, conn, idx+1, total, uploadCaps[conn.Domain], counters)
				select {
				case results <- mtuScanResult{index: idx, conn: scanned}:
				case <-ctx.Done():
					return
				}
			}
		}()
		return results
	}

	jobs := make(chan int, mtuJobBufferSize(workerCount, total))
	var wg sync.WaitGroup
	for range workerCount {
		wg.Go(func() {
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				if !c.waitIfMTUScanPaused(ctx) {
					return
				}
				conn := scanConnections[idx]
				scanned := c.runConnectionMTUTestDetached(ctx, conn, idx+1, total, uploadCaps[conn.Domain], counters)
				select {
				case results <- mtuScanResult{index: idx, conn: scanned}:
				case <-ctx.Done():
					return
				}
			}
		})
	}

	go func() {
		defer close(results)
		for idx := range scanConnections {
			select {
			case <-ctx.Done():
				close(jobs)
				wg.Wait()
				return
			case jobs <- idx:
			}
		}
		close(jobs)
		wg.Wait()
	}()

	return results
}

func mtuJobBufferSize(workerCount int, total int) int {
	if total <= 0 {
		return 0
	}
	size := max(1, workerCount*2)
	if size > total {
		return total
	}
	return size
}

func (c *Client) initialMTUEarlyStartTarget(total int) int {
	if total <= 1 {
		return total
	}
	target := c.cfg.PacketDuplicationCount
	if c.cfg.SetupPacketDuplicationCount > target {
		target = c.cfg.SetupPacketDuplicationCount
	}
	if target < 3 {
		target = 3
	}
	if target > 16 {
		target = 16
	}
	if target > total {
		target = total
	}
	return target
}

func (c *Client) activateInitialMTUSelection(validConns []Connection) error {
	selectedConns, minUpload, minDownload, minUploadChars := c.optimizeMTUResolvers(validConns)
	if len(selectedConns) == 0 {
		return ErrNoValidConnections
	}
	c.debugf(
		"activating initial MTU selection: candidates=%d selected=%s synced_upload=%d synced_download=%d upload_chars=%d",
		len(validConns),
		debugConnectionSummary(selectedConns, 8),
		minUpload,
		minDownload,
		minUploadChars,
	)
	selected := make(map[string]struct{}, len(selectedConns))
	for _, conn := range selectedConns {
		selected[conn.Key] = struct{}{}
		uploadChars := conn.UploadMTUChars
		if uploadChars <= 0 {
			uploadChars = c.encodedCharsForPayload(conn.UploadMTUBytes)
		}
		_ = c.balancer.ApplyMTUProbeResult(
			conn.Key,
			conn.UploadMTUBytes,
			uploadChars,
			conn.DownloadMTUBytes,
			conn.MTUResolveTime,
			true,
		)
		c.markResolverValid(conn.Key)
	}
	for _, conn := range validConns {
		if _, ok := selected[conn.Key]; !ok {
			c.storeInactiveMTUConnection(conn)
		}
	}

	c.applySyncedMTUState(minUpload, minDownload, minUploadChars)
	c.appendMTUUsageSeparatorOnce()
	c.logConnectionProgress("selecting", 85, "valid", len(selectedConns))
	c.logMTUCompletion(selectedConns)
	c.logResolverRuntimeState()
	return nil
}

func (c *Client) finishMTUScanInBackground(results <-chan mtuScanResult) {
	if c == nil {
		for range results {
		}
		return
	}
	processed := 0
	activated := 0
	inactive := 0
	invalid := 0
	lowMTU := 0
	c.debugf("background MTU scan started")
	for result := range results {
		processed++
		conn := result.conn
		activate := c.shouldActivateBackgroundMTUConnection(conn)
		if activate {
			activated++
			c.activateBackgroundMTUConnection(conn)
			c.debugf(
				"background MTU resolver activated: resolver=%s domain=%s up=%d down=%d",
				conn.ResolverLabel,
				conn.Domain,
				conn.UploadMTUBytes,
				conn.DownloadMTUBytes,
			)
		} else {
			inactive++
			if !conn.IsValid {
				invalid++
			} else {
				mtuState := c.mtuStateSnapshot()
				if conn.UploadMTUBytes < mtuState.UploadMTU || conn.DownloadMTUBytes < mtuState.DownloadMTU {
					lowMTU++
				}
			}
			c.debugf(
				"background MTU resolver kept inactive: resolver=%s domain=%s valid=%t up=%d down=%d synced=%d/%d",
				conn.ResolverLabel,
				conn.Domain,
				conn.IsValid,
				conn.UploadMTUBytes,
				conn.DownloadMTUBytes,
				c.mtuStateSnapshot().UploadMTU,
				c.mtuStateSnapshot().DownloadMTU,
			)
			c.storeInactiveMTUConnection(conn)
		}
	}
	if processed > 0 {
		c.logResolverRuntimeState()
	}
	c.debugf(
		"background MTU scan finished: processed=%d activated=%d inactive=%d invalid=%d low_mtu=%d active_now=%d",
		processed,
		activated,
		inactive,
		invalid,
		lowMTU,
		len(c.balancer.ActiveConnections()),
	)
}

func (c *Client) shouldActivateBackgroundMTUConnection(conn Connection) bool {
	if c == nil || !conn.IsValid || conn.Key == "" {
		return false
	}
	mtuState := c.mtuStateSnapshot()
	if mtuState.UploadMTU <= 0 || mtuState.DownloadMTU <= 0 {
		return false
	}
	return conn.UploadMTUBytes >= mtuState.UploadMTU && conn.DownloadMTUBytes >= mtuState.DownloadMTU
}

func (c *Client) activateBackgroundMTUConnection(conn Connection) {
	if c == nil || conn.Key == "" {
		return
	}
	uploadChars := conn.UploadMTUChars
	if uploadChars <= 0 {
		uploadChars = c.encodedCharsForPayload(conn.UploadMTUBytes)
	}
	_ = c.balancer.ApplyMTUProbeResult(
		conn.Key,
		conn.UploadMTUBytes,
		uploadChars,
		conn.DownloadMTUBytes,
		conn.MTUResolveTime,
		true,
	)
	c.markResolverValid(conn.Key)
}

func (c *Client) storeInactiveMTUConnection(conn Connection) {
	if c == nil || c.balancer == nil || conn.Key == "" {
		return
	}
	uploadChars := conn.UploadMTUChars
	if uploadChars <= 0 && conn.UploadMTUBytes > 0 {
		uploadChars = c.encodedCharsForPayload(conn.UploadMTUBytes)
	}
	_ = c.balancer.ApplyMTUProbeResult(
		conn.Key,
		conn.UploadMTUBytes,
		uploadChars,
		conn.DownloadMTUBytes,
		conn.MTUResolveTime,
		false,
	)
	if conn.UploadMTUBytes > 0 && conn.DownloadMTUBytes > 0 {
		c.markResolverValid(conn.Key)
	}
}

func (c *Client) runConnectionMTUTestDetached(ctx context.Context, conn Connection, serverID int, total int, maxUploadPayload int, counters *mtuScanCounters) (resultConn Connection) {
	resultConn = conn
	if conn.Key == "" {
		return resultConn
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			resultConn.IsValid = false
			c.markResolverRejected(conn.Key)
			if c.log != nil {
				c.log.Errorf(
					"💥 <red>MTU Probe Worker Panic: <cyan>%v</cyan> (Resolver: <cyan>%s</cyan>)</red>",
					recovered,
					conn.ResolverLabel,
				)
			}

			if counters != nil {
				completed := counters.completed.Add(1)
				rejectedNow := counters.rejectUpload.Add(1) + counters.rejectDownload.Load()
				if c.log != nil && c.log.Enabled(logger.LevelWarn) {
					c.log.Warnf(
						"<red>❌ Rejected (%d/%d): <cyan>%s</cyan> via <cyan>%s</cyan> | reason=<yellow>PANIC</yellow> | totals: valid=<green>%d</green>, rejected=<red>%d</red></red>",
						completed,
						total,
						conn.Domain,
						conn.ResolverLabel,
						counters.valid.Load(),
						rejectedNow,
					)
				}
				c.logMTUProgress(counters, total)
			}
		}
	}()

	if c.log != nil && c.log.Enabled(logger.LevelDebug) {
		c.log.Debugf(
			"<green>Testing Resolver: <cyan>%s</cyan> for Domain: <cyan>%s</cyan> (<cyan>%d / %d</cyan>)</green>",
			conn.ResolverLabel,
			conn.Domain,
			serverID,
			total,
		)
	}

	result, reason := c.runMTUProbe(ctx, conn, maxUploadPayload)
	if counters == nil {
		return resultConn
	}

	decision := buildMTUDecision(result, reason)
	resultConn.UploadMTUBytes = decision.uploadBytes
	resultConn.UploadMTUChars = decision.uploadChars
	resultConn.DownloadMTUBytes = decision.downloadBytes
	resultConn.MTUResolveTime = decision.resolveTime
	resultConn.IsValid = decision.active

	switch reason {
	case mtuRejectUpload:
		c.markResolverRejected(conn.Key)
		completed := counters.completed.Add(1)
		rejectedNow := counters.rejectUpload.Add(1) + counters.rejectDownload.Load()
		if c.log != nil && c.log.Enabled(logger.LevelWarn) {
			c.log.Warnf(
				"<red>❌ Rejected (%d/%d): <cyan>%s</cyan> via <cyan>%s</cyan> | reason=<yellow>UPLOAD_MTU</yellow> | value=<cyan>%d</cyan> | totals: valid=<green>%d</green>, rejected=<red>%d</red></red>",
				completed,
				total,
				conn.Domain,
				conn.ResolverLabel,
				decision.rejectValue,
				counters.valid.Load(),
				rejectedNow,
			)
		}
		c.logMTUProgress(counters, total)
		return resultConn
	case mtuRejectDownload:
		c.markResolverRejected(conn.Key)
		completed := counters.completed.Add(1)
		rejectedNow := counters.rejectUpload.Load() + counters.rejectDownload.Add(1)
		if c.log != nil && c.log.Enabled(logger.LevelWarn) {
			c.log.Warnf(
				"<red>❌ Rejected (%d/%d): <cyan>%s</cyan> via <cyan>%s</cyan> | reason=<yellow>DOWNLOAD_MTU</yellow> | value=<cyan>%d</cyan> | totals: valid=<green>%d</green>, rejected=<red>%d</red></red>",
				completed,
				total,
				conn.Domain,
				conn.ResolverLabel,
				decision.rejectValue,
				counters.valid.Load(),
				rejectedNow,
			)
		}
		c.logMTUProgress(counters, total)
		return resultConn
	}

	completed := counters.completed.Add(1)
	validNow := counters.valid.Add(1)
	rejectedNow := counters.rejectUpload.Load() + counters.rejectDownload.Load()
	if c.log != nil && c.log.Enabled(logger.LevelInfo) {
		c.log.Infof(
			"<green>✅ Accepted (%d/%d): <cyan>%s</cyan> via <cyan>%s</cyan> | upload=<cyan>%d</cyan> | download=<cyan>%d</cyan> | totals: valid=<green>%d</green>, rejected=<red>%d</red></green>",
			completed,
			total,
			conn.Domain,
			conn.ResolverLabel,
			decision.uploadBytes,
			decision.downloadBytes,
			validNow,
			rejectedNow,
		)
	}
	c.recordScannerReportValid(resultConn)
	c.appendMTUSuccessLine(&resultConn)
	c.markResolverValid(resultConn.Key)
	c.logMTUProgress(counters, total)
	return resultConn
}

func (c *Client) runConnectionMTUTest(ctx context.Context, conn Connection, serverID int, total int, maxUploadPayload int, counters *mtuScanCounters) {
	if conn.Key == "" {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			c.applyMTUDecision(conn.Key, mtuDecision{})
			c.markResolverRejected(conn.Key)
			if c.log != nil {
				c.log.Errorf(
					"💥 <red>MTU Probe Worker Panic: <cyan>%v</cyan> (Resolver: <cyan>%s</cyan>)</red>",
					recovered,
					conn.ResolverLabel,
				)
			}

			if counters != nil {
				completed := counters.completed.Add(1)
				rejectedNow := counters.rejectUpload.Add(1) + counters.rejectDownload.Load()
				if c.log != nil && c.log.Enabled(logger.LevelWarn) {
					c.log.Warnf(
						"<red>❌ Rejected (%d/%d): <cyan>%s</cyan> via <cyan>%s</cyan> | reason=<yellow>PANIC</yellow> | totals: valid=<green>%d</green>, rejected=<red>%d</red></red>",
						completed,
						total,
						conn.Domain,
						conn.ResolverLabel,
						counters.valid.Load(),
						rejectedNow,
					)
				}
				c.logMTUProgress(counters, total)
			}
		}
	}()

	if c.log != nil && c.log.Enabled(logger.LevelDebug) {
		c.log.Debugf(
			"<green>Testing Resolver: <cyan>%s</cyan> for Domain: <cyan>%s</cyan> (<cyan>%d / %d</cyan>)</green>",
			conn.ResolverLabel,
			conn.Domain,
			serverID,
			total,
		)
	}

	result, reason := c.runMTUProbe(ctx, conn, maxUploadPayload)
	if counters == nil {
		return
	}

	decision := buildMTUDecision(result, reason)
	c.applyMTUDecision(conn.Key, decision)

	switch reason {
	case mtuRejectUpload:
		c.markResolverRejected(conn.Key)
		completed := counters.completed.Add(1)
		rejectedNow := counters.rejectUpload.Add(1) + counters.rejectDownload.Load()
		if c.log != nil && c.log.Enabled(logger.LevelWarn) {
			c.log.Warnf(
				"<red>❌ Rejected (%d/%d): <cyan>%s</cyan> via <cyan>%s</cyan> | reason=<yellow>UPLOAD_MTU</yellow> | value=<cyan>%d</cyan> | totals: valid=<green>%d</green>, rejected=<red>%d</red></red>",
				completed,
				total,
				conn.Domain,
				conn.ResolverLabel,
				decision.rejectValue,
				counters.valid.Load(),
				rejectedNow,
			)
		}
		c.logMTUProgress(counters, total)
		return
	case mtuRejectDownload:
		c.markResolverRejected(conn.Key)
		completed := counters.completed.Add(1)
		rejectedNow := counters.rejectUpload.Load() + counters.rejectDownload.Add(1)
		if c.log != nil && c.log.Enabled(logger.LevelWarn) {
			c.log.Warnf(
				"<red>❌ Rejected (%d/%d): <cyan>%s</cyan> via <cyan>%s</cyan> | reason=<yellow>DOWNLOAD_MTU</yellow> | value=<cyan>%d</cyan> | totals: valid=<green>%d</green>, rejected=<red>%d</red></red>",
				completed,
				total,
				conn.Domain,
				conn.ResolverLabel,
				decision.rejectValue,
				counters.valid.Load(),
				rejectedNow,
			)
		}
		c.logMTUProgress(counters, total)
		return
	}

	completed := counters.completed.Add(1)
	validNow := counters.valid.Add(1)
	rejectedNow := counters.rejectUpload.Load() + counters.rejectDownload.Load()
	if c.log != nil && c.log.Enabled(logger.LevelInfo) {
		c.log.Infof(
			"<green>✅ Accepted (%d/%d): <cyan>%s</cyan> via <cyan>%s</cyan> | upload=<cyan>%d</cyan> | download=<cyan>%d</cyan> | totals: valid=<green>%d</green>, rejected=<red>%d</red></green>",
			completed,
			total,
			conn.Domain,
			conn.ResolverLabel,
			decision.uploadBytes,
			decision.downloadBytes,
			validNow,
			rejectedNow,
		)
	}
	if acceptedConn, ok := c.balancer.GetConnectionByKey(conn.Key); ok {
		c.recordScannerReportValid(acceptedConn)
		c.appendMTUSuccessLine(&acceptedConn)
	}
	c.markResolverValid(conn.Key)
	c.logMTUProgress(counters, total)
}

func (c *Client) runMTUProbe(ctx context.Context, conn Connection, maxUploadPayload int) (mtuConnectionProbeResult, mtuRejectReason) {
	if c != nil && c.mtuProbeFunc != nil {
		return c.mtuProbeFunc(ctx, conn, maxUploadPayload)
	}
	return c.probeConnectionMTU(ctx, conn, maxUploadPayload)
}

func buildMTUDecision(result mtuConnectionProbeResult, reason mtuRejectReason) mtuDecision {
	decision := mtuDecision{
		active:        reason == mtuRejectNone,
		reason:        reason,
		uploadBytes:   result.UploadBytes,
		uploadChars:   result.UploadChars,
		downloadBytes: result.DownloadBytes,
		resolveTime:   result.ResolveTime,
	}
	switch reason {
	case mtuRejectUpload:
		decision.uploadBytes = 0
		decision.uploadChars = 0
		decision.downloadBytes = 0
		decision.resolveTime = 0
		decision.rejectValue = result.UploadBytes
	case mtuRejectDownload:
		decision.downloadBytes = 0
		decision.resolveTime = 0
		decision.rejectValue = result.DownloadBytes
	}
	return decision
}

func (c *Client) applyMTUDecision(key string, decision mtuDecision) {
	if c == nil || c.balancer == nil || key == "" {
		return
	}
	_ = c.balancer.ApplyMTUProbeResult(
		key,
		decision.uploadBytes,
		decision.uploadChars,
		decision.downloadBytes,
		decision.resolveTime,
		decision.active,
	)
}
