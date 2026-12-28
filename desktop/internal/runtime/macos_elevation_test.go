package runtime

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestValidateMacOSProxyMutation(t *testing.T) {
	valid := [][]string{
		{"-setwebproxy", "Wi-Fi", "127.0.0.1", "10886"},
		{"-setwebproxy", "Wi-Fi", "127.0.0.1", "10886", "on", "user", "pass"},
		{"-setsecurewebproxystate", "Wi-Fi", "off"},
	}
	for _, args := range valid {
		if err := validateMacOSProxyMutation(args); err != nil {
			t.Fatalf("expected valid %v: %v", args, err)
		}
	}
	invalid := [][]string{
		{"-setdnsservers", "Wi-Fi", "1.1.1.1"},
		{"-setwebproxy", "Wi-Fi", "127.0.0.1", "99999"},
		{"-setwebproxystate", "Wi-Fi", "maybe"},
		{"-setwebproxy", "Wi-Fi", "127.0.0.1", "10886", "off", "user", "pass"},
	}
	for _, args := range invalid {
		if err := validateMacOSProxyMutation(args); err == nil {
			t.Fatalf("expected invalid %v", args)
		}
	}
}

func TestMacOSSudoersRuleIsNarrow(t *testing.T) {
	rule, err := macOSSudoersRule("modenbh")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(rule, "NOPASSWD") != 1 || strings.Contains(rule, "ALL=(ALL)") || strings.Contains(rule, "*") || !strings.Contains(rule, macOSProxyHelperPath) {
		t.Fatalf("rule too broad:\n%s", rule)
	}
	if _, err := macOSSudoersRule("bad;rm"); err == nil {
		t.Fatal("expected invalid username to fail")
	}
}

func TestMacOSElevatingRunnerInstallsOnceThenUsesSudo(t *testing.T) {
	installed := false
	installs := 0
	base := func(_ context.Context, name string, args ...string) (string, error) {
		if name == "sudo" {
			if !installed {
				return "", errors.New("sudo: a password is required")
			}
			return "", nil
		}
		return "", errors.New("exit status 14")
	}
	r := &macOSElevatingRunner{base: base, install: func(context.Context) error {
		installs++
		installed = true
		return nil
	}}
	for i := 0; i < 2; i++ {
		if _, err := r.run(context.Background(), "networksetup", "-setwebproxy", "Wi-Fi", "127.0.0.1", "10886", "on", "user", "pass"); err != nil {
			t.Fatal(err)
		}
	}
	if installs != 1 {
		t.Fatalf("expected one install, got %d", installs)
	}
	// Non-allowlisted commands never elevate.
	if _, err := r.run(context.Background(), "networksetup", "-setdnsservers", "Wi-Fi", "1.1.1.1"); err == nil {
		t.Fatal("expected plain failure for non-allowlisted command")
	}
}

func TestMacOSGuardApplyIncludesCredentials(t *testing.T) {
	var commands [][]string
	runner := func(_ context.Context, name string, args ...string) (string, error) {
		commands = append(commands, append([]string{name}, args...))
		switch args[0] {
		case "-listallnetworkservices":
			return "Wi-Fi\n", nil
		default:
			return "Enabled: No\nServer: \nPort: 0\n", nil
		}
	}
	guard, err := newMacOSSystemProxyGuardWithAuth(context.Background(), runner, "127.0.0.1", 10886, "mixed", "user", "pass")
	if err != nil {
		t.Fatal(err)
	}
	commands = nil
	if err := guard.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, cmd := range commands {
		joined := strings.Join(cmd, " ")
		if strings.Contains(joined, "-setwebproxy Wi-Fi 127.0.0.1 10886 on user pass") ||
			strings.Contains(joined, "-setsecurewebproxy Wi-Fi 127.0.0.1 10886 on user pass") ||
			strings.Contains(joined, "-setsocksfirewallproxy Wi-Fi 127.0.0.1 10886 on user pass") {
			found++
		}
	}
	// Mixed must claim the SOCKS slot too, or a pre-existing SOCKS proxy
	// would keep carrying traffic outside the tunnel.
	if found != 3 {
		t.Fatalf("expected credentials on web+secure+socks proxy, commands=%v", commands)
	}
}

func TestMacOSElevatingRunnerReusesHealthyHelperAcrossRestarts(t *testing.T) {
	old := macOSProxyHelperHealthy
	macOSProxyHelperHealthy = func() bool { return true }
	defer func() { macOSProxyHelperHealthy = old }()
	installs := 0
	base := func(_ context.Context, name string, args ...string) (string, error) {
		if name == "sudo" {
			return "", nil
		}
		return "", errors.New("exit status 14")
	}
	// Two separate runners simulate disconnect + app restart.
	for i := 0; i < 2; i++ {
		r := &macOSElevatingRunner{base: base, install: func(context.Context) error { installs++; return nil }}
		if _, err := r.run(context.Background(), "networksetup", "-setwebproxystate", "Wi-Fi", "on"); err != nil {
			t.Fatal(err)
		}
	}
	if installs != 0 {
		t.Fatalf("healthy helper must not prompt again, installs=%d", installs)
	}
}

func TestMacOSElevatingRunnerRepairsUnhealthyHelper(t *testing.T) {
	old := macOSProxyHelperHealthy
	healthy := false
	macOSProxyHelperHealthy = func() bool { return healthy }
	defer func() { macOSProxyHelperHealthy = old }()
	installs := 0
	sudoCalls := 0
	base := func(_ context.Context, name string, args ...string) (string, error) {
		if name == "sudo" {
			sudoCalls++
			return "", nil
		}
		return "", errors.New("exit status 14")
	}
	r := &macOSElevatingRunner{base: base, install: func(context.Context) error {
		installs++
		healthy = true
		return nil
	}}
	if _, err := r.run(context.Background(), "networksetup", "-setwebproxystate", "Wi-Fi", "on"); err != nil {
		t.Fatal(err)
	}
	if installs != 1 || sudoCalls != 1 {
		t.Fatalf("unhealthy helper must repair once then sudo, installs=%d sudo=%d", installs, sudoCalls)
	}
}
