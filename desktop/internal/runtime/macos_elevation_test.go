package runtime

import (
	"context"
	"encoding/base64"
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
			if !healthy {
				return "", errors.New("sudo: a password is required")
			}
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
	if installs != 1 || sudoCalls != 2 {
		t.Fatalf("sudo failure must repair once then retry sudo, installs=%d sudo=%d", installs, sudoCalls)
	}
}

// Regression: an installed helper whose health check is false (e.g. script
// from an older build) must not prompt when sudo itself succeeds. Two
// separate runners simulate disconnect + app restart.
func TestMacOSElevatingRunnerUnhealthyHelperButSudoWorksNeverInstalls(t *testing.T) {
	old := macOSProxyHelperHealthy
	macOSProxyHelperHealthy = func() bool { return false }
	defer func() { macOSProxyHelperHealthy = old }()
	installs := 0
	base := func(_ context.Context, name string, args ...string) (string, error) {
		if name == "sudo" {
			return "", nil
		}
		return "", errors.New("exit status 14")
	}
	for i := 0; i < 2; i++ {
		r := &macOSElevatingRunner{base: base, install: func(context.Context) error { installs++; return nil }}
		if _, err := r.run(context.Background(), "networksetup", "-setwebproxystate", "Wi-Fi", "on"); err != nil {
			t.Fatal(err)
		}
	}
	if installs != 0 {
		t.Fatalf("health must not gate sudo; expected no install prompt, installs=%d", installs)
	}
}

// Sudo failure earns exactly one install, then a successful sudo retry, and
// the reason plus health result are logged without command arguments.
func TestMacOSElevatingRunnerSudoFailureInstallsOnceAndLogs(t *testing.T) {
	oldHealth := macOSProxyHelperHealthy
	macOSProxyHelperHealthy = func() bool { return false }
	defer func() { macOSProxyHelperHealthy = oldHealth }()
	oldLog := macOSElevationLog
	var logged []string
	macOSElevationLog = func(line string) { logged = append(logged, line) }
	defer func() { macOSElevationLog = oldLog }()
	installed := false
	installs, sudoCalls := 0, 0
	base := func(_ context.Context, name string, args ...string) (string, error) {
		if name == "sudo" {
			sudoCalls++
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
	if _, err := r.run(context.Background(), "networksetup", "-setwebproxy", "Wi-Fi", "127.0.0.1", "10886", "on", "user", "secretpass"); err != nil {
		t.Fatal(err)
	}
	if installs != 1 || sudoCalls != 2 {
		t.Fatalf("expected exactly one install and sudo retry, installs=%d sudo=%d", installs, sudoCalls)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "a password is required") || !strings.Contains(logged[0], "healthy=false") {
		t.Fatalf("sudo failure reason and health must be logged, got %v", logged)
	}
	if strings.Contains(logged[0], "secretpass") {
		t.Fatalf("log must not contain command arguments: %s", logged[0])
	}
}

// Restore (disconnect) must never remove the helper: it stays installed so
// reconnecting does not ask for the password again.
func TestMacOSRestoreNeverRemovesHelper(t *testing.T) {
	var commands [][]string
	runner := func(_ context.Context, name string, args ...string) (string, error) {
		commands = append(commands, append([]string{name}, args...))
		return "", nil
	}
	guard := &macOSSystemProxyGuard{
		runner: runner,
		snapshot: systemProxySnapshot{Values: map[string]string{
			"Wi-Fi|web": "Enabled: No\nServer: \nPort: 0\n",
		}},
	}
	if err := guard.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(commands) == 0 {
		t.Fatal("restore issued no commands")
	}
	for _, cmd := range commands {
		if strings.Contains(strings.Join(cmd, " "), "--remove-self") {
			t.Fatalf("restore must never remove the helper, commands=%v", commands)
		}
	}
}

// The install script transfers helper and rule as base64 payloads that
// decode byte-for-byte to the intended contents, and verifies owner, mode
// and content of the installed files.
func TestMacOSHelperInstallScriptPayloadRoundTrip(t *testing.T) {
	rule, err := macOSSudoersRule("modenbh")
	if err != nil {
		t.Fatal(err)
	}
	script := macOSHelperInstallScript(rule)
	payloads := macOSInstallPayloads(t, script)
	if len(payloads) == 0 {
		t.Fatalf("no base64 payloads in install script:\n%s", script)
	}
	seenHelper, seenRule := false, false
	for _, payload := range payloads {
		raw, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			t.Fatalf("payload does not decode: %v", err)
		}
		switch string(raw) {
		case macOSProxyHelperScript:
			seenHelper = true
		case rule:
			seenRule = true
		default:
			t.Fatalf("unexpected payload content %q", raw)
		}
	}
	if !seenHelper || !seenRule {
		t.Fatalf("install script must carry helper and rule payloads, helper=%v rule=%v", seenHelper, seenRule)
	}
	for _, want := range []string{
		"stat -f %Lp " + macOSProxyHelperPath,
		"cmp -s - " + macOSProxyHelperPath,
		"stat -f %Lp " + macOSSudoersPath,
		"cmp -s - " + macOSSudoersPath,
		"visudo -cf",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("install script missing verification %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "<<") {
		t.Fatalf("install script must not use heredocs:\n%s", script)
	}
}

func macOSInstallPayloads(t *testing.T, script string) []string {
	t.Helper()
	var payloads []string
	for _, part := range strings.Split(script, "printf %s '")[1:] {
		end := strings.Index(part, "'")
		if end < 0 {
			t.Fatalf("unterminated payload in script:\n%s", script)
		}
		payloads = append(payloads, part[:end])
	}
	return payloads
}
