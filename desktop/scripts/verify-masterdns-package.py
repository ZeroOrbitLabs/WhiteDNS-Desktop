"""Verify the exact MasterDNS helper embedded in a desktop app.

The helper file in desktop/clients must be a Go binary for the target
GOOS/GOARCH with the expected module path, and its exact bytes must occur
in the built app binary.
"""
import pathlib
import subprocess
import sys

repo = pathlib.Path(__file__).resolve().parents[2]
goos, arch = sys.argv[1:3]
name = "masterdns-client-" + goos + "-" + arch + (".exe" if goos == "windows" else "")
helper = repo / "desktop/clients" / name
if not helper.is_file():
    raise SystemExit("Missing MasterDNS helper: " + str(helper))
metadata = subprocess.check_output(["go", "version", "-m", str(helper)], text=True)
required = {"\tpath\tmasterdnsvpn-go/cmd/client", "\tbuild\tGOOS=" + goos, "\tbuild\tGOARCH=" + arch}
if not required.issubset(set(metadata.splitlines())):
    raise SystemExit("MasterDNS helper has the wrong build target: " + metadata)
raw = helper.read_bytes()
app_dir = repo / "desktop/build/bin"
if goos == "darwin":
    app = app_dir / "WhiteDNS Desktop.app/Contents/MacOS/WhiteDNS Desktop"
elif goos == "windows":
    app = app_dir / "WhiteDNS Desktop.exe"
else:
    app = app_dir / "WhiteDNS Desktop"
if raw not in app.read_bytes():
    raise SystemExit("Desktop app does not embed the freshly built MasterDNS helper " + name)
print("Verified embedded MasterDNS helper:", name, "in", app)
