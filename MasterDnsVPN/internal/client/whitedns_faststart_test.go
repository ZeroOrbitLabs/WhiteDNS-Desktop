package client

import (
	"testing"

	"masterdnsvpn-go/internal/config"
)

func TestWhiteDNSFastStartSwitchDefaultsOff(t *testing.T) {
	t.Setenv(fastStartEnv, "")
	c := New(config.ClientConfig{RecheckInactiveServersEnabled: true}, nil, nil)
	if c.whiteDNSFastStartEnabled() {
		t.Fatal("FastStart must default off")
	}
	if !c.useWhiteDNSInitialMTU() {
		t.Fatal("local early-MTU flow must run by default")
	}
	if c.newDiscoveryConfig().FastStart {
		t.Fatal("discovery FastStart must default off regardless of RecheckInactiveServersEnabled")
	}
}

func TestWhiteDNSFastStartSwitchOptIn(t *testing.T) {
	t.Setenv(fastStartEnv, "1")
	c := New(config.ClientConfig{}, nil, nil)
	if !c.whiteDNSFastStartEnabled() {
		t.Fatal("WHITEDNS_MASTER_FAST_START=1 must enable FastStart")
	}
	if c.useWhiteDNSInitialMTU() {
		t.Fatal("upstream discovery must run when FastStart is on")
	}
	if !c.newDiscoveryConfig().FastStart {
		t.Fatal("discovery FastStart must follow the switch")
	}

	// Desktop full-scan / trusted-skip modes still take precedence.
	c.fullInitialMTUScan = true
	if !c.useWhiteDNSInitialMTU() {
		t.Fatal("full-scan mode must override FastStart")
	}
	c.fullInitialMTUScan = false
	c.skipInitialMTUScan = true
	if !c.useWhiteDNSInitialMTU() {
		t.Fatal("trusted-skip mode must override FastStart")
	}
}
