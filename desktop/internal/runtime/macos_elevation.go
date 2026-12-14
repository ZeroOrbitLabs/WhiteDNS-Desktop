package runtime

import (
	"context"
	"fmt"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// macOS requires administrator rights for networksetup proxy changes on many
// systems; the plain call fails with exit status 14 and no prompt. WhiteDNS
// asks once: a single administrator prompt installs a narrow sudoers rule
// that allows only the six networksetup proxy subcommands, after which
// connect/disconnect/restore run through `sudo -n` with no further prompt.
var macOSProxyMutatingCommands = map[string]bool{
	"-setwebproxy":              true,
	"-setwebproxystate":         true,
	"-setsecurewebproxy":        true,
	"-setsecurewebproxystate":   true,
	"-setsocksfirewallproxy":    true,
	"-setsocksfirewallproxystate": true,
}

var macOSUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func validateMacOSProxyMutation(args []string) error {
	if len(args) < 3 || !macOSProxyMutatingCommands[args[0]] {
		return fmt.Errorf("not an allowed macOS proxy command")
	}
	service := args[1]
	if service == "" || strings.ContainsAny(service, "\n\r\x00") {
		return fmt.Errorf("invalid network service")
	}
	if strings.HasSuffix(args[0], "state") {
		if len(args) != 3 || (args[2] != "on" && args[2] != "off") {
			return fmt.Errorf("invalid proxy state command")
		}
		return nil
	}
	// -set<type>proxy service host port [on user password]
	if len(args) != 4 && len(args) != 7 {
		return fmt.Errorf("invalid proxy set command")
	}
	if args[2] == "" || strings.ContainsAny(args[2], " \t\n\r\x00") {
		return fmt.Errorf("invalid proxy host")
	}
	port, err := strconv.Atoi(args[3])
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid proxy port")
	}
	if len(args) == 7 && args[4] != "on" {
		return fmt.Errorf("invalid proxy authentication flag")
	}
	return nil
}

func macOSSudoersRule(username string) (string, error) {
	if !macOSUsernamePattern.MatchString(username) {
		return "", fmt.Errorf("invalid username for sudoers rule")
	}
	var b strings.Builder
	b.WriteString("# Installed once by WhiteDNS Desktop: proxy settings only.\n")
	for _, cmd := range []string{
		"-setwebproxy", "-setwebproxystate",
		"-setsecurewebproxy", "-setsecurewebproxystate",
		"-setsocksfirewallproxy", "-setsocksfirewallproxystate",
	} {
		fmt.Fprintf(&b, "%s ALL=(root) NOPASSWD: /usr/sbin/networksetup %s *\n", username, cmd)
	}
	return b.String(), nil
}

type macOSElevatingRunner struct {
	base    SystemProxyCommandRunner
	install func(ctx context.Context) error
	once    sync.Once
	instErr error
}

func newMacOSElevatingRunner(base SystemProxyCommandRunner) SystemProxyCommandRunner {
	r := &macOSElevatingRunner{base: base}
	r.install = func(ctx context.Context) error { return installMacOSSudoersRule(ctx, base) }
	return r.run
}

func (r *macOSElevatingRunner) run(ctx context.Context, name string, args ...string) (string, error) {
	output, err := r.base(ctx, name, args...)
	if err == nil || name != "networksetup" || validateMacOSProxyMutation(args) != nil {
		return output, err
	}
	// Plain call failed (typically exit status 14). Try the one-time rule.
	sudoArgs := append([]string{"-n", "/usr/sbin/networksetup"}, args...)
	if out, sudoErr := r.base(ctx, "sudo", sudoArgs...); sudoErr == nil {
		return out, nil
	}
	r.once.Do(func() { r.instErr = r.install(ctx) })
	if r.instErr != nil {
		return output, fmt.Errorf("%v (administrator approval for one-time proxy access was not granted: %w)", err, r.instErr)
	}
	return r.base(ctx, "sudo", sudoArgs...)
}

func installMacOSSudoersRule(ctx context.Context, runner SystemProxyCommandRunner) error {
	current, err := user.Current()
	if err != nil {
		return err
	}
	rule, err := macOSSudoersRule(current.Username)
	if err != nil {
		return err
	}
	// Write via a temp file + visudo validation, atomically moved into place.
	script := "set -e; " +
		"tmp=$(mktemp /tmp/whitedns-sudoers.XXXXXX); " +
		"cat > \"$tmp\" <<'WHITEDNS_RULE'\n" + rule + "WHITEDNS_RULE\n" +
		"/usr/sbin/visudo -cf \"$tmp\" >/dev/null; " +
		"install -o root -g wheel -m 440 \"$tmp\" /etc/sudoers.d/whitedns-proxy; " +
		"rm -f \"$tmp\""
	appleScript := "do shell script " + strconv.Quote(script) + " with administrator privileges with prompt \"WhiteDNS needs one-time administrator approval to manage the system proxy.\""
	_, err = runner(ctx, "osascript", "-e", appleScript)
	return err
}
