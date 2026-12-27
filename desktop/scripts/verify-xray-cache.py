"""Verify cached/extracted Xray files against the hashes pinned in vendor/xray.json.

Usage: verify-xray-cache.py <goos> <goarch> <dir> <version>
Exit 0 only if the pinned version matches and every extracted file for the
target (core binary, geoip.dat, geosite.dat, wintun.dll on Windows) exists
in <dir> with exactly the pinned SHA-256. The extracted hashes were recorded
from the official release archives after those archives matched their pinned
SHA-256 (see install-xray-core.sh), so a tampered or stale cache is rejected
instead of trusted.
"""
import hashlib
import json
import pathlib
import sys

goos, goarch, directory, version = sys.argv[1:5]
repo = pathlib.Path(__file__).resolve().parents[2]
pin = json.loads((repo / "vendor/xray.json").read_text())
if pin["version"] != version:
    raise SystemExit(f"Xray version {version} has no pinned hashes (pinned: {pin['version']})")
target = f"{goos}/{goarch}"
expected = pin.get("extracted_sha256", {}).get(target)
if not expected:
    raise SystemExit(f"No pinned extracted Xray hashes for {target}")
root = pathlib.Path(directory)
for name, want in sorted(expected.items()):
    path = root / name
    if not path.is_file():
        raise SystemExit(f"Missing cached Xray file: {path}")
    got = hashlib.sha256(path.read_bytes()).hexdigest()
    if got != want:
        raise SystemExit(f"Cached Xray file hash mismatch for {path}: got {got} want {want}")
print(f"Verified cached Xray {version} for {target} in {directory}")
