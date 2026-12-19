package client

// WhiteDNS balancer logic preserved from the pre-upstream local patches:
// payload-aware target selection and least-loss selection of an
// MTU-compatible resolver group (so duplicated packets are not capped by a
// single low-MTU resolver). Adapted to the upstream pool-backed Balancer:
// selection helpers now receive the active connection slice instead of
// indexing b.connections/b.activeIDs.

import (
	"sort"
	"time"

	Enums "masterdnsvpn-go/internal/enums"
)

const balancerMTUCompatibilityPercent = 80

func (b *Balancer) SeedResolverStats(serverKey string, sent int, lost int, rttSum time.Duration, rttCount int) {
	stats := b.statsForKey(serverKey)
	if stats == nil || sent <= 0 {
		return
	}
	if lost < 0 {
		lost = 0
	}
	if lost > sent {
		lost = sent
	}
	if rttCount < 0 {
		rttCount = 0
	}

	acked := sent - lost
	stats.sent.Add(uint64(sent))
	stats.acked.Add(uint64(acked))
	stats.lost.Add(uint64(lost))
	if rttSum > 0 && rttCount > 0 {
		stats.rttMicrosSum.Add(uint64(rttSum / time.Microsecond))
		stats.rttCount.Add(uint64(rttCount))
	}
	stats.applyHalfLife()
}

// SelectTargetsForPayload is SelectTargets with a minimum upload MTU: the
// selected resolvers must be able to carry a payload of minUploadMTU bytes
// when such a group exists.
func (b *Balancer) SelectTargetsForPayload(packetType uint8, streamID uint16, requiredCount int, minUploadMTU int) ([]Connection, error) {
	if b == nil || b.pool == nil {
		return nil, ErrNoValidConnections
	}
	b.strategyMu.RLock()
	defer b.strategyMu.RUnlock()
	active := b.pool.ActiveResolvers()

	// 1. Normalize count: 1 <= requiredCount <= len(active)
	requiredCount = normalizeRequiredCount(len(active), requiredCount, 1)
	if requiredCount <= 0 {
		return nil, ErrNoValidConnections
	}

	// 2. Base case: Single target or non-stream packet is ALWAYS dynamic via balancer
	if requiredCount == 1 || streamID == 0 || !isBalancerStreamDataLike(packetType) {
		selected := b.getUniqueConnectionsForUploadLocked(active, requiredCount, minUploadMTU)
		if len(selected) == 0 {
			return nil, ErrNoValidConnections
		}
		return selected, nil
	}

	// 3. Duplication case: Multi-path stream routing (Preferred + Dynamic Others)
	b.mu.RLock()
	state := b.streamRoutes[streamID]
	b.mu.RUnlock()

	if state == nil {
		// No state? Fallback to dynamic balancer
		selected := b.getUniqueConnectionsForUploadLocked(active, requiredCount, minUploadMTU)
		if len(selected) == 0 {
			return nil, ErrNoValidConnections
		}
		return selected, nil
	}

	state.mu.Lock()
	defer state.mu.Unlock()

	if state.PreferredResolverKey == "" && b.strategy == BalancingLeastLoss && requiredCount > 1 && b.hasLossSignalLocked(active) {
		if selected, ok := b.selectLeastLossMTUCompatibleGroupLocked(active, requiredCount, "", minUploadMTU); ok {
			state.PreferredResolverKey = selected[0].Key
			state.ResendStreak = 0
			b.debugf(
				"least-loss MTU group selected for new stream: stream=%d packet=%s required=%d min_upload=%d %s",
				streamID,
				Enums.PacketTypeName(packetType),
				requiredCount,
				minUploadMTU,
				debugConnectionSummary(selected, requiredCount),
			)
			return selected, nil
		}
		b.debugf(
			"least-loss MTU group unavailable for new stream; falling back: stream=%d packet=%s required=%d min_upload=%d active=%d",
			streamID,
			Enums.PacketTypeName(packetType),
			requiredCount,
			minUploadMTU,
			len(active),
		)
	}

	// Get the sticky preferred resolver for the main path
	preferred, ok := b.selectPreferredConnectionForStreamLocked(active, packetType, state)
	if !ok {
		selected := b.getUniqueConnectionsForUploadLocked(active, requiredCount, minUploadMTU)
		if len(selected) == 0 {
			return nil, ErrNoValidConnections
		}
		return selected, nil
	}
	if minUploadMTU > 0 && preferred.UploadMTUBytes > 0 && preferred.UploadMTUBytes < minUploadMTU {
		if selected := b.getUniqueConnectionsForUploadLocked(active, requiredCount, minUploadMTU); len(selected) >= requiredCount {
			b.debugf(
				"sticky preferred resolver below payload MTU; selected alternate group: stream=%d preferred=%s preferred_up=%d min_upload=%d %s",
				streamID,
				preferred.ResolverLabel,
				preferred.UploadMTUBytes,
				minUploadMTU,
				debugConnectionSummary(selected, requiredCount),
			)
			return selected, nil
		}
	}

	// Combine Preferred + Dynamic Others
	if b.strategy == BalancingLeastLoss && requiredCount > 1 && b.hasLossSignalLocked(active) {
		if selected, ok := b.selectLeastLossMTUCompatibleGroupLocked(active, requiredCount, preferred.Key, minUploadMTU); ok {
			if packetType != Enums.PACKET_STREAM_DATA && packetType != Enums.PACKET_STREAM_RESEND {
				b.debugf(
					"least-loss MTU group selected with sticky anchor: stream=%d anchor=%s required=%d min_upload=%d %s",
					streamID,
					preferred.ResolverLabel,
					requiredCount,
					minUploadMTU,
					debugConnectionSummary(selected, requiredCount),
				)
			}
			return selected, nil
		}
	}

	selected := make([]Connection, 0, requiredCount)
	selected = append(selected, preferred)

	if remaining := requiredCount - 1; remaining > 0 {
		others := b.getUniqueConnectionsExcludingForUploadLocked(active, remaining, preferred.Key, minUploadMTU)
		selected = append(selected, others...)
	}
	if requiredCount > 1 && len(selected) < requiredCount {
		b.debugf(
			"resolver duplication underfilled: stream=%d packet=%s required=%d selected=%d min_upload=%d",
			streamID,
			Enums.PacketTypeName(packetType),
			requiredCount,
			len(selected),
			minUploadMTU,
		)
	}

	return selected, nil
}

func (b *Balancer) getUniqueConnectionsForUploadLocked(active []Connection, requiredCount int, minUploadMTU int) []Connection {
	count := normalizeRequiredCount(len(active), requiredCount, 1)
	if count > 1 && b.strategy == BalancingLeastLoss && b.hasLossSignalLocked(active) {
		if selected, ok := b.selectLeastLossMTUCompatibleGroupLocked(active, count, "", minUploadMTU); ok {
			return selected
		}
		if minUploadMTU > 0 {
			if selected := b.selectLeastLossAboveUploadLocked(active, count, minUploadMTU, ""); len(selected) >= count {
				return selected
			}
		}
	}
	return b.getUniqueConnectionsUpstreamLocked(active, requiredCount)
}

func (b *Balancer) getUniqueConnectionsExcludingForUploadLocked(active []Connection, requiredCount int, excludeKey string, minUploadMTU int) []Connection {
	if requiredCount <= 0 || len(active) == 0 {
		return nil
	}

	var excludeEndpoint EndpointKey
	if excludeKey != "" {
		if excludeConn, ok := b.connectionByKeyLocked(excludeKey); ok && excludeConn != nil {
			excludeEndpoint = excludeConn.EndpointKey()
		}
	}

	candidates := make([]Connection, 0, len(active))
	for _, conn := range active {
		if conn.Key == excludeKey {
			continue
		}
		if excludeEndpoint != "" && conn.EndpointKey() == excludeEndpoint {
			continue
		}
		candidates = append(candidates, conn)
	}

	if len(candidates) == 0 {
		return nil
	}

	return b.getUniqueConnectionsForUploadLocked(candidates, requiredCount, minUploadMTU)
}

type mtuLossCandidate struct {
	conn Connection
	loss uint64
}

func (b *Balancer) selectLeastLossMTUCompatibleGroupLocked(active []Connection, count int, anchorKey string, minUploadMTU int) ([]Connection, bool) {
	if count <= 1 || len(active) == 0 {
		return nil, false
	}
	candidates := b.leastLossMTUCandidatesLocked(active, minUploadMTU)
	if len(candidates) < count {
		return nil, false
	}

	if anchorKey != "" {
		for _, candidate := range candidates {
			if candidate.conn.Key == anchorKey {
				return b.buildMTUCompatibleGroupLocked(candidate.conn, candidates, count)
			}
		}
		return nil, false
	}

	for _, candidate := range candidates {
		if group, ok := b.buildMTUCompatibleGroupLocked(candidate.conn, candidates, count); ok {
			return group, true
		}
	}
	return nil, false
}

func (b *Balancer) leastLossMTUCandidatesLocked(active []Connection, minUploadMTU int) []mtuLossCandidate {
	candidates := make([]mtuLossCandidate, 0, len(active))
	for _, conn := range active {
		if !conn.IsValid || conn.UploadMTUBytes <= 0 {
			continue
		}
		if minUploadMTU > 0 && conn.UploadMTUBytes < minUploadMTU {
			continue
		}
		candidates = append(candidates, mtuLossCandidate{
			conn: conn,
			loss: b.lossScoreLocked(conn),
		})
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].loss < candidates[j].loss
	})
	return candidates
}

func (b *Balancer) selectLeastLossAboveUploadLocked(active []Connection, count int, minUploadMTU int, excludeKey string) []Connection {
	if count <= 0 || minUploadMTU <= 0 {
		return nil
	}
	candidates := b.leastLossMTUCandidatesLocked(active, minUploadMTU)
	if len(candidates) == 0 {
		return nil
	}
	selected := make([]Connection, 0, count)
	for _, candidate := range candidates {
		if excludeKey != "" && candidate.conn.Key == excludeKey {
			continue
		}
		selected = append(selected, candidate.conn)
		if len(selected) >= count {
			return selected
		}
	}
	return nil
}

func (b *Balancer) buildMTUCompatibleGroupLocked(anchor Connection, candidates []mtuLossCandidate, count int) ([]Connection, bool) {
	if !anchor.IsValid || anchor.UploadMTUBytes <= 0 {
		return nil, false
	}

	group := make([]Connection, 0, count)
	group = append(group, anchor)
	minMTU := anchor.UploadMTUBytes
	maxMTU := anchor.UploadMTUBytes

	for _, candidate := range candidates {
		conn := candidate.conn
		if conn.Key == anchor.Key {
			continue
		}
		if !conn.IsValid || conn.UploadMTUBytes <= 0 {
			continue
		}
		nextMin := min(minMTU, conn.UploadMTUBytes)
		nextMax := max(maxMTU, conn.UploadMTUBytes)
		if !mtuValuesCompatible(nextMin, nextMax) {
			continue
		}
		group = append(group, conn)
		minMTU = nextMin
		maxMTU = nextMax
		if len(group) >= count {
			return group, true
		}
	}

	return nil, false
}

func mtuValuesCompatible(minMTU int, maxMTU int) bool {
	if minMTU <= 0 || maxMTU <= 0 {
		return false
	}
	return minMTU*100 >= maxMTU*balancerMTUCompatibilityPercent
}

func (b *Balancer) getUniqueConnectionsLocked(active []Connection, requiredCount int) []Connection {
	return b.getUniqueConnectionsForUploadLocked(active, requiredCount, 0)
}
