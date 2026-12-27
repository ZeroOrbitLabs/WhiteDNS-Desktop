"""Verify vendor/*.json pins against the tree and the build scripts.

Checks, per pin file: valid JSON, pinned commit/version formats, the pinned
directory exists, cross-references agree (CottenDNS snapshot commit, Soar
version in go.mod and THIRD_PARTY_NOTICES, Xray version and archive/extracted
hashes in install-xray-core.sh and desktop/Makefile), and the recorded
local_tree_sha256 matches the vendored tree.

Tree hash algorithm (recorded in each pin as local_tree_hash_algorithm):
SHA-256 over the sorted repo-relative paths of tracked plus untracked
non-ignored files under the pinned directory, feeding
"<path>\\0<sha256-of-content-hex>\\n" per file, with CRLF normalized to LF in content. After any change inside a
vendored directory, refresh the recorded hashes with:
  python3 desktop/scripts/verify-vendor-pins.py --update-tree-hashes
"""
import hashlib
import json
import pathlib
import re
import subprocess
import sys

repo = pathlib.Path(__file__).resolve().parents[2]
ALGORITHM = "sha256(sorted repo-relative path + NUL + sha256(content, CRLF normalized to LF for text files without NUL bytes) hex + LF) over tracked and untracked non-ignored files"
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
problems = []


def tree_hash(directory):
    out = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", directory],
        cwd=repo,
    ).decode()
    files = sorted(f for f in out.split("\0") if f)
    if not files:
        problems.append(f"{directory}: no files found for tree hash")
        return ""
    digest = hashlib.sha256()
    for name in files:
        if not (repo / name).is_file():
            # In update mode an unstaged deletion is part of the new tree.
            if "--update-tree-hashes" not in sys.argv:
                problems.append(f"{directory}: tracked file missing from working tree: {name}")
            continue
        content = (repo / name).read_bytes()
        if b"\0" not in content:  # text file: normalize line endings
            content = content.replace(b"\r\n", b"\n")
        digest.update(name.encode() + b"\0" + hashlib.sha256(content).hexdigest().encode() + b"\n")
    return digest.hexdigest()


pins = {}
for name in ("cottendns", "masterdns", "stormdns", "soar", "xray"):
    path = repo / "vendor" / f"{name}.json"
    try:
        pins[name] = json.loads(path.read_text(encoding="utf-8"))
    except Exception as error:  # noqa: BLE001 - report and fail below
        problems.append(f"vendor/{name}.json is not valid JSON: {error}")
        pins[name] = {}

for name in ("cottendns", "masterdns", "stormdns", "soar"):
    pin = pins[name]
    directory = pin.get("directory", "")
    if not directory or not (repo / directory).is_dir():
        problems.append(f"vendor/{name}.json: pinned directory {directory!r} does not exist")
        continue
    for field in ("commit", "base_commit", "server_commit", "wrapper_commit"):
        if field in pin and not COMMIT.match(pin.get(field, "")):
            problems.append(f"vendor/{name}.json: {field} is not a full 40-hex SHA")
    if "commit" not in pin:
        problems.append(f"vendor/{name}.json: commit missing")
    if "--update-tree-hashes" not in sys.argv and pin.get("local_tree_hash_algorithm") != ALGORITHM:
        problems.append(f"vendor/{name}.json: local_tree_hash_algorithm missing or outdated; run --update-tree-hashes")
    recorded = pin.get("local_tree_sha256", "")
    if "--update-tree-hashes" in sys.argv:
        pass
    elif not SHA256.match(recorded):
        problems.append(f"vendor/{name}.json: local_tree_sha256 is not a SHA-256")
    elif "--update-tree-hashes" not in sys.argv and tree_hash(directory) != recorded:
        problems.append(
            f"vendor/{name}.json: {directory} tree differs from recorded local_tree_sha256; "
            "if the change is intended, run verify-vendor-pins.py --update-tree-hashes and review the diff"
        )

cotten = pins["cottendns"]
snapshot_path = repo / cotten.get("source_snapshot", "")
if not snapshot_path.is_file():
    problems.append("vendor/cottendns.json: source_snapshot file missing")
elif json.loads(snapshot_path.read_text(encoding="utf-8")).get("commit") != cotten.get("commit"):
    problems.append("CottenDNS vendor pin and COTTEN_CORE_SNAPSHOT.json commit disagree")

soar = pins["soar"]
if not COMMIT.match(soar.get("wrapper_commit", "")):
    problems.append("vendor/soar.json: wrapper_commit is not a full 40-hex SHA")
soar_gomod = (repo / "Soar/go.mod").read_text(encoding="utf-8")
if not re.search(r"github\.com/getlantern/soar " + re.escape(soar.get("version", "")) + r"(\s|$)", soar_gomod):
    problems.append("vendor/soar.json version does not match Soar/go.mod")
notices = (repo / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
if soar.get("commit", "") not in notices or soar.get("version", "") not in notices:
    problems.append("vendor/soar.json commit/version not reflected in THIRD_PARTY_NOTICES.md")

xray = pins["xray"]
install_script = (repo / "desktop/scripts/install-xray-core.sh").read_text(encoding="utf-8")
makefile = (repo / "desktop/Makefile").read_text(encoding="utf-8")
if not re.search(r"^XRAY_CORE_VERSION \?= " + re.escape(xray.get("version", "")) + r"\s*$", makefile, re.M):
    problems.append("vendor/xray.json version does not match desktop/Makefile XRAY_CORE_VERSION")
if not re.search(r'if \[ "\$version" != "' + re.escape(xray.get("version", "")) + r'" \]', install_script):
    problems.append("vendor/xray.json version not pinned in install-xray-core.sh")
# Parse the install script's per-target mapping and compare by key, so a
# digest swapped between assets/architectures cannot pass.
script_targets = {}
for match in re.finditer(
    r"^\s*(darwin|windows|linux)/(amd64|arm64)\) asset_name=\"([^\"]+)\"; asset_sha256=\"([0-9a-f]{64})\"; core_sha256=\"([0-9a-f]{64})\"(?:; wintun_sha256=\"([0-9a-f]{64})\")?",
    install_script, re.M,
):
    goos, arch, asset, archive_hash, core_hash, wintun_hash = match.groups()
    script_targets[f"{goos}/{arch}"] = (asset, archive_hash, core_hash, wintun_hash)
if set(script_targets) != {"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64"}:
    problems.append("install-xray-core.sh target mapping could not be parsed for all 6 targets")
geo_hashes = dict(re.findall(r'^(geoip|geosite)_sha256="([0-9a-f]{64})"', install_script, re.M))
archive_pins = xray.get("archive_sha256", {})
if len(archive_pins) != 6:
    problems.append("vendor/xray.json must pin all 6 Xray archive hashes")
extracted = xray.get("extracted_sha256", {})
if set(extracted) != set(script_targets):
    problems.append("vendor/xray.json extracted_sha256 must cover all 6 targets")
for target, (asset, archive_hash, core_hash, wintun_hash) in script_targets.items():
    if archive_pins.get(asset) != archive_hash:
        problems.append(f"Xray archive hash for {target} ({asset}) disagrees between vendor/xray.json and install-xray-core.sh")
    files = extracted.get(target, {})
    core_name = f"xray-{target.replace('/', '-')}" + (".exe" if target.startswith("windows/") else "")
    if files.get(core_name) != core_hash:
        problems.append(f"Xray core hash for {target} disagrees between vendor/xray.json and install-xray-core.sh")
    if not geo_hashes.get("geoip") or not geo_hashes.get("geosite") or files.get("geoip.dat") != geo_hashes.get("geoip") or files.get("geosite.dat") != geo_hashes.get("geosite"):
        problems.append(f"Xray geo data hashes for {target} disagree between vendor/xray.json and install-xray-core.sh")
    if target.startswith("windows/") and (not wintun_hash or files.get("wintun.dll") != wintun_hash):
        problems.append(f"Xray wintun hash for {target} disagrees between vendor/xray.json and install-xray-core.sh")

if "--update-tree-hashes" in sys.argv:
    unreadable = [name for name in ("cottendns", "masterdns", "stormdns", "soar")
                  if not pins[name].get("directory") or not (repo / pins[name]["directory"]).is_dir()]
    if unreadable:
        raise SystemExit("Refusing to update tree hashes; unreadable pins: " + ", ".join(unreadable))
    computed = {name: tree_hash(pins[name]["directory"])
                for name in ("cottendns", "masterdns", "stormdns", "soar")}
    if not problems:
        for name, digest in computed.items():
            pin = pins[name]
            pin["local_tree_sha256"] = digest
            pin["local_tree_hash_algorithm"] = ALGORITHM
            import datetime
            pin["local_tree_recorded"] = f"{datetime.date.today().isoformat()} verify-vendor-pins.py --update-tree-hashes"
            (repo / "vendor" / f"{name}.json").write_text(json.dumps(pin, indent=2) + "\n", encoding="utf-8")
            print(f"Updated vendor/{name}.json local_tree_sha256")

if problems:
    raise SystemExit("Vendor pin verification failed:\n  " + "\n  ".join(problems))
print("Verified vendor pins: cottendns, masterdns, stormdns, soar, xray")
