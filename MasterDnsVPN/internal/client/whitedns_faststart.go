package client

// WhiteDNS switch for the upstream FastStart / resolver-discovery / pool
// lifecycle rewrite.
//
// Default: OFF. With the switch off, initial MTU uses the preserved local
// early-start flow (whitedns_mtu_early.go), the health loop does not run
// pool optimization, and inactive-resolver rechecks are not gated by a
// micro-burst qualification. This keeps the pre-upstream behaviour that the
// desktop relies on (early start target, background MTU completion, all
// MTU-valid resolvers staying active).
//
// Set WHITEDNS_MASTER_FAST_START=1 (or true/yes/on) to opt in to the
// upstream discovery engine with FastStart enabled. The desktop full-scan
// and trusted-skip modes still take precedence over FastStart.
const fastStartEnv = "WHITEDNS_MASTER_FAST_START"

func (c *Client) whiteDNSFastStartEnabled() bool {
	return c != nil && c.fastStartEnabled
}

// useWhiteDNSInitialMTU reports whether the preserved local initial-MTU flow
// must run instead of the upstream discovery engine.
func (c *Client) useWhiteDNSInitialMTU() bool {
	if c == nil {
		return true
	}
	return c.skipInitialMTUScan || c.fullInitialMTUScan || !c.fastStartEnabled
}
