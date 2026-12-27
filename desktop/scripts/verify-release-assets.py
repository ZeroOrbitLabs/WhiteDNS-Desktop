"""Fail unless a release directory holds exactly the expected asset set.

Usage: verify-release-assets.py <dir> <version>
The expected set is the 12 platform assets of the release matrix plus
SHA256SUMS.txt (13 files). This runs after checksum generation and before
attestation so an incomplete or version-mismatched set is never attested
or published.
"""
import pathlib
import sys

directory, version = pathlib.Path(sys.argv[1]), sys.argv[2]
prefix = f"WhiteDNS-Desktop-{version}-"
expected = {
    prefix + name
    for name in (
        "macos-universal.zip",
        "macos-universal.dmg",
        "windows-x64.zip",
        "windows-arm64-windows-on-arm.zip",
        "linux-amd64.tar.gz",
        "linux-amd64.deb",
        "linux-amd64.rpm",
        "linux-amd64.AppImage",
        "linux-arm64.tar.gz",
        "linux-arm64.deb",
        "linux-arm64.rpm",
    )
}
# The Arch package name carries the version but not the WhiteDNS-Desktop
# prefix: whitedns-desktop-<version>-1-x86_64.pkg.tar.zst
# Arch pkgver cannot contain hyphens; package-linux-dist.sh maps them to _
arch_version = version.replace("-", "_")
arch = f"whitedns-desktop-{arch_version}-1-x86_64.pkg.tar.zst"
expected.add(arch)
expected.add("SHA256SUMS.txt")

actual = {p.name for p in directory.iterdir()}
missing = sorted(expected - actual)
extra = sorted(actual - expected)
if missing or extra:
    if missing:
        print("Missing release assets:", *missing, sep="\n  ", file=sys.stderr)
    if extra:
        print("Unexpected release assets:", *extra, sep="\n  ", file=sys.stderr)
    raise SystemExit(1)
empty = sorted(name for name in expected if (directory / name).stat().st_size == 0)
if empty:
    print("Empty release assets:", *empty, sep="\n  ", file=sys.stderr)
    raise SystemExit(1)
print(f"Verified complete release asset set: {len(expected)} files for {version}")
