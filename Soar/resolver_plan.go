package main

import (
	"embed"
	"net"
	"net/netip"
	"strings"
)

// Snapshots from pinned Soar. The Android build verifies their bytes
// against that module. See data/THIRD_PARTY.md for provenance and licensing.
//
//go:embed data/resolvers/*.txt
var resolverSeeds embed.FS

func normalizedResolver(raw string) (string, bool) {
	if ip, err := netip.ParseAddr(raw); err == nil {
		return net.JoinHostPort(ip.String(), "53"), true
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil && ap.Port() != 0 {
		return ap.String(), true
	}
	return "", false
}

func (c config) resolverPlan(configured []string) (initial, candidates []string) {
	// The configured profile comes first: those resolvers were scanned and
	// validated on this network for the other engines, while system DNS on
	// a filtered network and the bundled country/global seeds are untested.
	// Putting system resolvers in the initial set and 277 seeds ahead of
	// the remaining configured resolvers starved a 910-resolver profile:
	// session establishment burned the whole startup budget probing dead
	// seeds before reaching resolvers known to answer.
	seen := make(map[string]bool)
	var all []string
	for _, raw := range configured {
		if resolver, ok := normalizedResolver(strings.TrimSpace(raw)); ok && !seen[resolver] {
			seen[resolver] = true
			all = append(all, resolver)
		}
	}
	if !c.Soar.Discovery {
		return all, nil // A manual-only profile must remain manual-only.
	}
	// 32 initial paths, not 8: with transport=only every path is a TCP/53
	// dial, and resolvers that refuse TCP/53 never become usable, so an
	// 8-path start can sit at inflight=0 while 900 known resolvers wait
	// behind one-at-a-time discovery. 32 parallel dials plus discovery
	// rotation reach a working resolver inside the startup budget.
	if len(all) > 32 {
		initial = all[:32]
	} else {
		initial = append([]string(nil), all...)
		for _, raw := range c.SystemResolvers {
			if len(initial) >= 8 {
				break
			}
			if resolver, ok := normalizedResolver(strings.TrimSpace(raw)); ok && !seen[resolver] {
				seen[resolver] = true
				initial = append(initial, resolver)
			}
		}
	}
	seen = make(map[string]bool)
	for _, resolver := range initial {
		seen[resolver] = true
	}
	add := func(raw string) {
		if resolver, ok := normalizedResolver(strings.TrimSpace(raw)); ok && !seen[resolver] {
			seen[resolver] = true
			candidates = append(candidates, resolver)
		}
	}
	for _, resolver := range all {
		add(resolver)
	}
	for _, country := range []string{strings.ToLower(c.Soar.Country), "global"} {
		if data, err := resolverSeeds.ReadFile("data/resolvers/" + country + ".txt"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				add(line)
			}
		}
	}
	for _, resolver := range c.SystemResolvers {
		add(resolver)
	}
	return initial, candidates
}
