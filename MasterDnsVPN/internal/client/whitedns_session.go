package client

// WhiteDNS session-init candidate ranking preserved from local patches:
// prefer MTU-compatible resolvers with the fastest MTU resolve time.

import (
	"sort"
)

func (c *Client) sessionInitCandidates(active []Connection) []Connection {
	candidates := make([]Connection, 0, len(active))
	for _, conn := range active {
		if conn.IsValid && conn.Key != "" {
			candidates = append(candidates, conn)
		}
	}
	if len(candidates) < 2 {
		return candidates
	}

	mtuState := c.mtuStateSnapshot()
	sort.SliceStable(candidates, func(i, j int) bool {
		left := candidates[i]
		right := candidates[j]
		leftCompatible := sessionInitMTUCompatible(left, mtuState)
		rightCompatible := sessionInitMTUCompatible(right, mtuState)
		if leftCompatible != rightCompatible {
			return leftCompatible
		}
		if left.MTUResolveTime > 0 && right.MTUResolveTime > 0 && left.MTUResolveTime != right.MTUResolveTime {
			return left.MTUResolveTime < right.MTUResolveTime
		}
		if (left.MTUResolveTime > 0) != (right.MTUResolveTime > 0) {
			return left.MTUResolveTime > 0
		}
		if left.DownloadMTUBytes != right.DownloadMTUBytes {
			return left.DownloadMTUBytes > right.DownloadMTUBytes
		}
		if left.UploadMTUBytes != right.UploadMTUBytes {
			return left.UploadMTUBytes > right.UploadMTUBytes
		}
		return left.Key < right.Key
	})
	return candidates
}

func sessionInitMTUCompatible(conn Connection, mtuState mtuStateSnapshot) bool {
	if mtuState.UploadMTU > 0 && conn.UploadMTUBytes > 0 && conn.UploadMTUBytes < mtuState.UploadMTU {
		return false
	}
	if mtuState.DownloadMTU > 0 && conn.DownloadMTUBytes > 0 && conn.DownloadMTUBytes < mtuState.DownloadMTU {
		return false
	}
	return conn.UploadMTUBytes > 0 && conn.DownloadMTUBytes > 0
}
