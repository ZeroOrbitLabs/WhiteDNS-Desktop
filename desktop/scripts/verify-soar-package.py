"""Verify the exact Soar helper embedded in a desktop app.

Stronger than a substring check: the helper file in desktop/clients must be a
Go binary for the target GOOS/GOARCH with the expected module path, and its
exact bytes must occur in the built app binary.
"""
import pathlib
import subprocess
import sys

repo = pathlib.Path(__file__).resolve().parents[2]
goos, arch = sys.argv[1:3]
name = "soar-client-" + goos + "-" + arch + (".exe" if goos == "windows" else "")
helper = repo / "desktop/clients" / name
if not helper.is_file():
    raise SystemExit("Missing Soar helper: " + str(helper))
metadata = subprocess.check_output(["go", "version", "-m", str(helper)], text=True)
required = {"\tpath\twhitedns-soar", "\tbuild\tGOOS=" + goos, "\tbuild\tGOARCH=" + arch}
if not required.issubset(set(metadata.splitlines())):
    raise SystemExit("Soar helper has the wrong build target: " + metadata)
raw = helper.read_bytes()
if b"WhiteDNS Soar engine" not in raw:
    raise SystemExit("Soar helper lacks the pinned engine marker")
app_dir = repo / "desktop/build/bin"
if goos == "darwin":
    app = app_dir / "WhiteDNS Desktop.app/Contents/MacOS/WhiteDNS Desktop"
elif goos == "windows":
    app = app_dir / "WhiteDNS Desktop.exe"
else:
    app = app_dir / "WhiteDNS Desktop"
if raw not in app.read_bytes():
    raise SystemExit("Desktop app does not embed the freshly built Soar helper " + name)
print("Verified embedded Soar helper:", name, "in", app)
