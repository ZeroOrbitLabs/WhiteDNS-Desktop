package runtime

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// macOS requires administrator rights for networksetup proxy changes on many
// systems; the plain call fails with exit status 14 and no prompt. WhiteDNS
// asks once: a single administrator prompt installs a root-owned
// validating wrapper plus a sudoers rule naming exactly that wrapper (no
// wildcard arguments). The wrapper only forwards the allowlisted proxy
// subcommands after strict argument validation. The helper stays installed
// across disconnects and app restarts so reconnecting does not ask for the
// password again; it is removed only explicitly (--remove-self). The order
// is: plain networksetup, then sudo -n through the installed helper, and
// only if sudo fails one install/repair prompt followed by a retry. The
// helper's content/mode health is logged on sudo failure for diagnosis but
// never gates the sudo attempt: gating on it asked for the password on
// every reopen whenever the installed helper differed from the current
// build's script, even though sudo itself would have succeeded.
const (
	macOSProxyHelperPath = "/Library/PrivilegedHelperTools/whitedns-proxy-helper"
	macOSSudoersPath     = "/etc/sudoers.d/whitedns-proxy"
)

var macOSProxyMutatingCommands = map[string]bool{
	"-setwebproxy":                true,
	"-setwebproxystate":           true,
	"-setsecurewebproxy":          true,
	"-setsecurewebproxystate":     true,
	"-setsocksfirewallproxy":      true,
	"-setsocksfirewallproxystate": true,
	"-setproxybypassdomains":      true,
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
	if args[0] == "-setproxybypassdomains" {
		if len(args) < 3 || len(args) > 64 {
			return fmt.Errorf("invalid proxy bypass command")
		}
		for _, domain := range args[2:] {
			if domain == "" || strings.ContainsAny(domain, " \t\n\r\x00") {
				return fmt.Errorf("invalid proxy bypass domain")
			}
		}
		return nil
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
	return fmt.Sprintf("# Installed by WhiteDNS Desktop; narrow proxy helper, removed only explicitly.\n%s ALL=(root) NOPASSWD: %s\n", username, macOSProxyHelperPath), nil
}

// macOSProxyHelperScript is the root-owned wrapper the sudoers rule names.
// It re-validates every argument before exec'ing networksetup, and supports
// exactly one extra operation: removing itself and the sudoers rule.
const macOSProxyHelperScript = `#!/bin/sh
set -eu
if [ "${1:-}" = "--remove-self" ]; then
  [ "$#" -eq 1 ] || exit 64
  rm -f /etc/sudoers.d/whitedns-proxy /Library/PrivilegedHelperTools/whitedns-proxy-helper /usr/local/libexec/whitedns-proxy-helper
  exit 0
fi
case "${1:-}" in
  -setwebproxy|-setsecurewebproxy|-setsocksfirewallproxy)
    case "$#" in 4|7) ;; *) exit 64 ;; esac
    case "$4" in ''|*[!0-9]*) exit 64 ;; esac
    [ "$4" -ge 1 ] && [ "$4" -le 65535 ] || exit 64
    if [ "$#" -eq 7 ]; then [ "$5" = "on" ] || exit 64; fi
    ;;
  -setwebproxystate|-setsecurewebproxystate|-setsocksfirewallproxystate)
    [ "$#" -eq 3 ] || exit 64
    case "$3" in on|off) ;; *) exit 64 ;; esac
    ;;
  -setproxybypassdomains)
    [ "$#" -ge 3 ] && [ "$#" -le 64 ] || exit 64
    ;;
  *) exit 64 ;;
esac
for arg in "$@"; do
  case "$arg" in *"
"*|*"	"*) exit 64 ;; esac
done
exec /usr/sbin/networksetup "$@"
`

// removeMacOSSudoersRule asks the wrapper to delete the rule and itself.
// Best effort: if it was never installed there is nothing to remove.
func removeMacOSSudoersRule(ctx context.Context, runner SystemProxyCommandRunner) {
	if runner == nil {
		runner = runSystemProxyCommand
	}
	_, _ = runner(ctx, "sudo", "-n", macOSProxyHelperPath, "--remove-self")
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

// macOSElevationLog records why elevation fell through to an install
// prompt. It must never receive command arguments: proxy mutations can
// carry credentials.
var macOSElevationLog = func(line string) {
	fmt.Fprintln(os.Stderr, line)
}

func (r *macOSElevatingRunner) run(ctx context.Context, name string, args ...string) (string, error) {
	output, err := r.base(ctx, name, args...)
	if err == nil || name != "networksetup" || validateMacOSProxyMutation(args) != nil {
		return output, err
	}
	// Plain call failed (typically exit status 14). Try the installed
	// helper via sudo -n first, without a health gate; only a sudo
	// failure earns the one install/repair prompt.
	sudoArgs := append([]string{"-n", macOSProxyHelperPath}, args...)
	out, sudoErr := r.base(ctx, "sudo", sudoArgs...)
	if sudoErr == nil {
		return out, nil
	}
	macOSElevationLog(fmt.Sprintf("macOS proxy helper: sudo -n failed (%v), helper healthy=%v; installing/repairing once", sudoErr, macOSProxyHelperHealthy()))
	r.once.Do(func() { r.instErr = r.install(ctx) })
	if r.instErr != nil {
		return output, fmt.Errorf("%v (administrator approval to install the narrow proxy helper was not granted: %w)", err, r.instErr)
	}
	return r.base(ctx, "sudo", sudoArgs...)
}

// macOSProxyHelperHealthy reports whether the installed helper is a regular
// non-symlink file with mode 0555 and byte-identical current contents. It is
// diagnostic only (logged when sudo fails); it never gates the sudo attempt.
var macOSProxyHelperHealthy = func() bool {
	info, err := os.Lstat(macOSProxyHelperPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o555 {
		return false
	}
	raw, err := os.ReadFile(macOSProxyHelperPath)
	return err == nil && string(raw) == macOSProxyHelperScript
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
	script := macOSHelperInstallScript(rule)
	appleScript := "do shell script " + strconv.Quote(script) + " with administrator privileges with prompt \"WhiteDNS needs administrator approval once to install a narrow helper that only changes system proxy settings. It stays installed so reconnecting does not ask again.\""
	_, err = runner(ctx, "osascript", "-e", appleScript)
	return err
}

// macOSHelperInstallScript builds the root shell script run via AppleScript.
// Helper and rule payloads travel base64-encoded so the installed files are
// byte-for-byte the intended contents regardless of quoting through
// AppleScript, and the script verifies owner, mode and content of both
// installed files before succeeding. Payloads are plain base64 (no quotes
// or shell metacharacters), safe inside single quotes.
func macOSHelperInstallScript(rule string) string {
	helperB64 := base64.StdEncoding.EncodeToString([]byte(macOSProxyHelperScript))
	ruleB64 := base64.StdEncoding.EncodeToString([]byte(rule))
	return "set -e; " +
		"mkdir -p /Library/PrivilegedHelperTools; chown root:wheel /Library/PrivilegedHelperTools; chmod 755 /Library/PrivilegedHelperTools; " +
		"if [ -L " + macOSProxyHelperPath + " ]; then rm -f " + macOSProxyHelperPath + "; fi; " +
		"htmp=$(mktemp /tmp/whitedns-helper.XXXXXX); " +
		"printf %s '" + helperB64 + "' | /usr/bin/base64 -D > \"$htmp\"; " +
		"install -o root -g wheel -m 555 \"$htmp\" " + macOSProxyHelperPath + "; rm -f \"$htmp\"; " +
		"tmp=$(mktemp /tmp/whitedns-sudoers.XXXXXX); " +
		"printf %s '" + ruleB64 + "' | /usr/bin/base64 -D > \"$tmp\"; " +
		"/usr/sbin/visudo -cf \"$tmp\" >/dev/null; " +
		"install -o root -g wheel -m 440 \"$tmp\" " + macOSSudoersPath + "; " +
		"rm -f \"$tmp\"; " +
		"[ \"$(stat -f %Su " + macOSProxyHelperPath + ")\" = root ]; " +
		"[ \"$(stat -f %Lp " + macOSProxyHelperPath + ")\" = 555 ]; " +
		"printf %s '" + helperB64 + "' | /usr/bin/base64 -D | cmp -s - " + macOSProxyHelperPath + "; " +
		"[ \"$(stat -f %Su " + macOSSudoersPath + ")\" = root ]; " +
		"[ \"$(stat -f %Lp " + macOSSudoersPath + ")\" = 440 ]; " +
		"printf %s '" + ruleB64 + "' | /usr/bin/base64 -D | cmp -s - " + macOSSudoersPath
}
