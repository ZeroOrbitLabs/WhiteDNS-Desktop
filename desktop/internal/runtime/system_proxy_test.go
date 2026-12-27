package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestWindowsProxyRefreshesBrowsersAndRestoresPACAndExclusions(t *testing.T) {
	values := map[string]string{"ProxyEnable": "0", "ProxyServer": "old:8080", "ProxyOverride": "*.example.com", "AutoConfigURL": "https://pac.example.org/config"}
	original := map[string]string{}
	for k, v := range values {
		original[k] = v
	}
	refreshes := 0
	runner := func(_ context.Context, name string, args ...string) (string, error) {
		if name == "powershell.exe" {
			if !strings.Contains(args[len(args)-1], "InternetSetOption") {
				t.Fatal("unexpected Windows side effect")
			}
			refreshes++
			return "", nil
		}
		if name != "reg" || len(args) < 2 {
			t.Fatal("unexpected command")
		}
		switch args[0] {
		case "query":
			// Whole-key query: list every present value, omit absent ones.
			lines := []string{`HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings`}
			for _, name := range []string{"ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"} {
				v, ok := values[name]
				if !ok {
					continue
				}
				kind := "REG_SZ"
				if name == "ProxyEnable" {
					kind = "REG_DWORD"
				}
				lines = append(lines, fmt.Sprintf("    %s    %s    %s", name, kind, v))
			}
			return strings.Join(lines, "\n"), nil
		case "add":
			values[args[3]] = args[7]
		case "delete":
			delete(values, args[3])
		default:
			t.Fatal("unexpected registry action")
		}
		return "", nil
	}
	guard, err := newWindowsSystemProxyGuard(context.Background(), runner, "127.0.0.1", 10886, "http")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(values, original) {
		t.Fatal("capturing settings modified them")
	}
	if err := guard.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if values["AutoConfigURL"] != "" || values["ProxyOverride"] == original["ProxyOverride"] || refreshes != 1 {
		t.Fatal("old PAC or exclusions still override the VPN")
	}
	if err := guard.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(values, original) || refreshes != 2 {
		t.Fatalf("Windows settings not fully restored: %v", values)
	}
}

func TestLinuxSystemProxyGuardGNOMERestoresSnapshot(t *testing.T) {
	t.Setenv("XDG_CURRENT_DESKTOP", "GNOME")
	runner := newFakeSystemProxyRunner()
	runner.seedGNOME()
	runner.gsettings["org.gnome.system.proxy|mode"] = "'none'"
	runner.gsettings["org.gnome.system.proxy.http|host"] = "'old.proxy'"
	runner.gsettings["org.gnome.system.proxy.http|port"] = "8080"

	guard, err := newLinuxSystemProxyGuard(context.Background(), runner.run, "127.0.0.1", 1088)
	if err != nil {
		t.Fatal(err)
	}
	runner.gsettings["org.gnome.system.proxy|mode"] = "'manual'"
	for _, schema := range []string{"http", "https", "socks"} {
		runner.gsettings["org.gnome.system.proxy."+schema+"|host"] = "'127.0.0.1'"
		runner.gsettings["org.gnome.system.proxy."+schema+"|port"] = "1088"
	}
	if err := guard.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := guard.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}

	if runner.gsettings["org.gnome.system.proxy|mode"] != "'none'" {
		t.Fatalf("expected GNOME mode to be restored, got %q", runner.gsettings["org.gnome.system.proxy|mode"])
	}
	if runner.gsettings["org.gnome.system.proxy.http|host"] != "'old.proxy'" {
		t.Fatalf("expected GNOME host to be restored, got %q", runner.gsettings["org.gnome.system.proxy.http|host"])
	}
	if runner.gsettings["org.gnome.system.proxy.http|port"] != "8080" {
		t.Fatalf("expected GNOME port to be restored, got %q", runner.gsettings["org.gnome.system.proxy.http|port"])
	}
}

func TestLinuxSystemProxyGuardKDERestoresSnapshot(t *testing.T) {
	t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
	runner := newFakeSystemProxyRunner()
	runner.seedKDE()
	runner.kde["ProxyType"] = "0"
	runner.kde["httpProxy"] = "http://old.proxy:8080"

	guard, err := newLinuxSystemProxyGuard(context.Background(), runner.run, "127.0.0.1", 1088)
	if err != nil {
		t.Fatal(err)
	}
	runner.kde["ProxyType"] = "1"
	runner.kde["httpProxy"] = "http://127.0.0.1:1088"
	runner.kde["httpsProxy"] = "http://127.0.0.1:1088"
	runner.kde["socksProxy"] = "socks://127.0.0.1:1088"
	runner.kde["ftpProxy"] = "http://127.0.0.1:1088"
	if err := guard.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := guard.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}

	if runner.kde["ProxyType"] != "0" {
		t.Fatalf("expected KDE proxy type to be restored, got %q", runner.kde["ProxyType"])
	}
	if runner.kde["httpProxy"] != "http://old.proxy:8080" {
		t.Fatalf("expected KDE HTTP proxy to be restored, got %q", runner.kde["httpProxy"])
	}
}

func TestPrepareSystemProxyGuardRejectsUnsupportedLinuxDesktop(t *testing.T) {
	manager := NewManager(Options{
		SystemProxyPlatform: "linux",
		SystemProxyRunner: func(context.Context, string, ...string) (string, error) {
			return "", errors.New("missing command")
		},
	}, Callbacks{})

	_, err := manager.prepareSystemProxyGuard(context.Background(), true, "socks", "127.0.0.1", 1088)
	if err == nil {
		t.Fatal("expected unsupported desktop error")
	}
}

func TestRestoreSystemProxySnapshotFileRestoresLinuxSnapshot(t *testing.T) {
	runner := newFakeSystemProxyRunner()
	runner.seedGNOME()
	snapshot := systemProxySnapshot{
		Platform: "linux",
		Backend:  "gnome",
		Values: map[string]string{
			"org.gnome.system.proxy|mode":      "'none'",
			"org.gnome.system.proxy.http|host": "'old.proxy'",
			"org.gnome.system.proxy.http|port": "8080",
		},
	}
	path := filepath.Join(t.TempDir(), "snapshot.json")
	raw := []byte(`{"platform":"linux","backend":"gnome","values":{"org.gnome.system.proxy|mode":"'none'","org.gnome.system.proxy.http|host":"'old.proxy'","org.gnome.system.proxy.http|port":"8080"}}`)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	runner.gsettings["org.gnome.system.proxy|mode"] = "'manual'"
	runner.gsettings["org.gnome.system.proxy.http|host"] = "'127.0.0.1'"
	runner.gsettings["org.gnome.system.proxy.http|port"] = "1088"

	if err := restoreSystemProxySnapshotFile(context.Background(), path, "linux", runner.run); err != nil {
		t.Fatal(err)
	}
	for key, value := range snapshot.Values {
		if got := runner.gsettings[key]; got != value {
			t.Fatalf("expected %s=%q, got %q", key, value, got)
		}
	}
}

func TestPrepareSystemProxyGuardSkipsWhenDisabled(t *testing.T) {
	manager := NewManager(Options{SystemProxyPlatform: "linux"}, Callbacks{})
	guard, err := manager.prepareSystemProxyGuard(context.Background(), false, "socks", "127.0.0.1", 1088)
	if err != nil {
		t.Fatal(err)
	}
	if guard != nil {
		t.Fatalf("expected disabled system proxy to skip guard, got %#v", guard)
	}
}

func TestMixedSystemProxyClaimsHTTPAndSOCKS(t *testing.T) {
	if got := normalizeSystemProxyProtocol("mixed"); got != "mixed" {
		t.Fatalf("expected mixed system proxy protocol to stay mixed, got %q", got)
	}
	if server := windowsProxyServerValue("127.0.0.1", 1088, normalizeSystemProxyProtocol("mixed")); !strings.Contains(server, "socks=127.0.0.1:1088") {
		t.Fatalf("expected mixed Windows proxy value to include socks, got %q", server)
	}

	var commands []string
	guard := macOSSystemProxyGuard{
		runner: func(_ context.Context, _ string, args ...string) (string, error) {
			commands = append(commands, strings.Join(args, " "))
			return "", nil
		},
		expectedHost: "127.0.0.1",
		expectedPort: 1088,
		protocol:     normalizeSystemProxyProtocol("mixed"),
		services:     []string{"Wi-Fi"},
	}
	if err := guard.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(commands, "\n")
	for _, want := range []string{"-setwebproxy", "-setsecurewebproxy", "-setsocksfirewallproxy", "-setsocksfirewallproxystate Wi-Fi on"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("mixed macOS proxy must claim %s, commands:\n%s", want, joined)
		}
	}
}

func TestSystemProxyCaptureFailureFailsClosed(t *testing.T) {
	// macOS: a failed -get* must abort capture, not snapshot "no proxy".
	macRunner := func(_ context.Context, _ string, args ...string) (string, error) {
		if args[0] == "-listallnetworkservices" {
			return "Wi-Fi\n", nil
		}
		return "", errors.New("networksetup failed")
	}
	if _, err := newMacOSSystemProxyGuard(context.Background(), macRunner, "127.0.0.1", 1088, "mixed"); err == nil {
		t.Fatal("macOS capture failure must fail closed")
	}
	// Windows: any whole-key query failure must abort capture.
	winRunner := func(_ context.Context, _ string, args ...string) (string, error) {
		return "", errors.New("access denied")
	}
	if _, err := newWindowsSystemProxyGuard(context.Background(), winRunner, "127.0.0.1", 1088, "mixed"); err == nil {
		t.Fatal("Windows capture failure must fail closed")
	}
	// Absent values simply do not appear in the whole-key output; this is
	// locale-independent, unlike reg.exe's localized error text.
	missingRunner := func(_ context.Context, _ string, args ...string) (string, error) {
		return "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\n    ProxyEnable    REG_DWORD    0x0\n", nil
	}
	guard, err := newWindowsSystemProxyGuard(context.Background(), missingRunner, "127.0.0.1", 1088, "mixed")
	if err != nil {
		t.Fatalf("missing registry values are a valid snapshot: %v", err)
	}
	if _, _, exists := parseWindowsRegValue(guard.Snapshot().Values["AutoConfigURL"], "AutoConfigURL"); exists {
		t.Fatal("absent AutoConfigURL must snapshot as absent")
	}
}

func TestGNOMEVerifyRejectsStaleSOCKSProxy(t *testing.T) {
	runner := newFakeSystemProxyRunner()
	runner.seedGNOME()
	runner.gsettings["org.gnome.system.proxy|mode"] = "'manual'"
	for _, schema := range []string{"http", "https"} {
		runner.gsettings["org.gnome.system.proxy."+schema+"|host"] = "'127.0.0.1'"
		runner.gsettings["org.gnome.system.proxy."+schema+"|port"] = "1088"
	}
	runner.gsettings["org.gnome.system.proxy.socks|host"] = "'old.proxy'"
	runner.gsettings["org.gnome.system.proxy.socks|port"] = "9050"
	guard := &linuxSystemProxyGuard{runner: runner.run, expectedHost: "127.0.0.1", expectedPort: 1088, protocol: "mixed", snapshot: systemProxySnapshot{Backend: "gnome"}}
	if err := guard.Verify(context.Background()); err == nil {
		t.Fatal("verify must reject a stale SOCKS proxy outside the tunnel")
	}
}

type fakeSystemProxyRunner struct {
	gsettings map[string]string
	kde       map[string]string
	calls     []string
}

func newFakeSystemProxyRunner() *fakeSystemProxyRunner {
	return &fakeSystemProxyRunner{
		gsettings: map[string]string{},
		kde:       map[string]string{},
	}
}

func (r *fakeSystemProxyRunner) seedGNOME() {
	for _, key := range gnomeSystemProxyKeys {
		r.gsettings[key] = defaultGSettingsValue(key)
	}
}

func (r *fakeSystemProxyRunner) seedKDE() {
	for _, key := range kdeSystemProxyKeys {
		r.kde[key] = ""
	}
}

func (r *fakeSystemProxyRunner) run(_ context.Context, name string, args ...string) (string, error) {
	r.calls = append(r.calls, name)
	switch name {
	case "gsettings":
		if len(args) < 3 {
			return "", errors.New("invalid gsettings call")
		}
		key := args[1] + "|" + args[2]
		switch args[0] {
		case "get":
			if len(args) != 3 {
				return "", errors.New("invalid gsettings get call")
			}
			value, ok := r.gsettings[key]
			if !ok {
				return "", errors.New("missing gsettings key")
			}
			return value, nil
		case "set":
			if len(args) != 4 {
				return "", errors.New("invalid gsettings set call")
			}
			r.gsettings[key] = args[3]
			return "", nil
		default:
			return "", errors.New("invalid gsettings action")
		}
	case "kreadconfig6", "kreadconfig5":
		key, ok := kdeConfigKey(args)
		if !ok {
			return "", errors.New("invalid kreadconfig call")
		}
		value, ok := r.kde[key]
		if !ok {
			return "", errors.New("missing kde key")
		}
		return value, nil
	case "kwriteconfig6", "kwriteconfig5":
		key, ok := kdeConfigKey(args)
		if !ok || len(args) == 0 {
			return "", errors.New("invalid kwriteconfig call")
		}
		r.kde[key] = args[len(args)-1]
		return "", nil
	default:
		return "", errors.New("missing command")
	}
}

func defaultGSettingsValue(key string) string {
	switch {
	case key == "org.gnome.system.proxy|mode":
		return "'none'"
	case key == "org.gnome.system.proxy|ignore-hosts":
		return "@as []"
	case key == "org.gnome.system.proxy.http|enabled":
		return "false"
	case key == "org.gnome.system.proxy.http|port" ||
		key == "org.gnome.system.proxy.https|port" ||
		key == "org.gnome.system.proxy.socks|port":
		return "0"
	case key == "org.gnome.system.proxy.http|use-authentication":
		return "false"
	default:
		return "''"
	}
}

func kdeConfigKey(args []string) (string, bool) {
	for idx := 0; idx < len(args)-1; idx++ {
		if args[idx] == "--key" {
			return args[idx+1], true
		}
	}
	return "", false
}

func TestKDEAndMacVerifyRejectStaleSOCKSProxy(t *testing.T) {
	kde := newFakeSystemProxyRunner()
	kde.seedKDE()
	kde.kde["ProxyType"] = "1"
	kde.kde["httpProxy"] = "http://127.0.0.1:1088"
	kde.kde["httpsProxy"] = "http://127.0.0.1:1088"
	kde.kde["ftpProxy"] = "http://127.0.0.1:1088"
	kde.kde["socksProxy"] = "socks://old.proxy:9050"
	kdeGuard := &linuxSystemProxyGuard{runner: kde.run, expectedHost: "127.0.0.1", expectedPort: 1088, protocol: "mixed", snapshot: systemProxySnapshot{Backend: "kde", Version: "6"}}
	if err := kdeGuard.Verify(context.Background()); err == nil {
		t.Fatal("KDE verify must reject a stale SOCKS proxy")
	}

	macGuard := &macOSSystemProxyGuard{
		runner: func(_ context.Context, _ string, args ...string) (string, error) {
			if args[0] == "-getsocksfirewallproxy" && args[1] == "Ethernet" {
				return "Enabled: Yes\nServer: old.proxy\nPort: 9050\n", nil
			}
			return "Enabled: Yes\nServer: 127.0.0.1\nPort: 1088\n", nil
		},
		expectedHost: "127.0.0.1",
		expectedPort: 1088,
		protocol:     "mixed",
		services:     []string{"Wi-Fi", "Ethernet"},
	}
	if err := macGuard.Verify(context.Background()); err == nil {
		t.Fatal("macOS verify must reject a stale SOCKS proxy on any service")
	}
	macGuard.services = nil
	if err := macGuard.Verify(context.Background()); err == nil {
		t.Fatal("macOS verify with no services must not pass")
	}
}

func TestHTTPOnlyProxyClearsAndRejectsStaleSOCKS(t *testing.T) {
	gnome := newFakeSystemProxyRunner()
	gnome.seedGNOME()
	gnome.gsettings["org.gnome.system.proxy|mode"] = "'manual'"
	for _, schema := range []string{"http", "https"} {
		gnome.gsettings["org.gnome.system.proxy."+schema+"|host"] = "'127.0.0.1'"
		gnome.gsettings["org.gnome.system.proxy."+schema+"|port"] = "1088"
	}
	gnome.gsettings["org.gnome.system.proxy.socks|host"] = "'old.proxy'"
	gnome.gsettings["org.gnome.system.proxy.socks|port"] = "9050"
	gnomeGuard := &linuxSystemProxyGuard{runner: gnome.run, expectedHost: "127.0.0.1", expectedPort: 1088, protocol: "http", snapshot: systemProxySnapshot{Backend: "gnome"}}
	if err := gnomeGuard.Verify(context.Background()); err == nil {
		t.Fatal("GNOME http verify must reject a stale SOCKS proxy")
	}
	if err := gnomeGuard.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := gnomeGuard.Verify(context.Background()); err != nil {
		t.Fatalf("GNOME http apply must clear the SOCKS slot: %v", err)
	}

	macGuard := &macOSSystemProxyGuard{
		runner: func(_ context.Context, _ string, args ...string) (string, error) {
			if args[0] == "-getsocksfirewallproxy" {
				return "Enabled: Yes\nServer: old.proxy\nPort: 9050\n", nil
			}
			return "Enabled: Yes\nServer: 127.0.0.1\nPort: 1088\n", nil
		},
		expectedHost: "127.0.0.1", expectedPort: 1088, protocol: "http", services: []string{"Wi-Fi"},
	}
	if err := macGuard.Verify(context.Background()); err == nil {
		t.Fatal("macOS http verify must reject an enabled stale SOCKS proxy")
	}
}
