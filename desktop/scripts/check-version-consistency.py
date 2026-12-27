"""Fail if the version sources that feed non-tag builds disagree.

Single source of truth: desktop/frontend/package.json. The root Makefile and
desktop/Makefile derive their default version from it and app-version.py
reads it, so the remaining drift risk is package-lock.json (and, on a tag
build, the tag itself). Usage: check-version-consistency.py [--ref <ref>]
"""
import argparse
import json
import pathlib
import re

repo = pathlib.Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument("--ref", default="")
parser.add_argument("--ref-type", default="")
args = parser.parse_args()

package = json.loads((repo / "desktop/frontend/package.json").read_text())
lock = json.loads((repo / "desktop/frontend/package-lock.json").read_text())
version = package["version"]
problems = []
if lock.get("version") != version:
    problems.append(f"package-lock.json version {lock.get('version')} != package.json {version}")
root_entry = lock.get("packages", {}).get("", {})
if root_entry.get("version") != version:
    problems.append(
        f"package-lock.json packages[''] version {root_entry.get('version')} != package.json {version}"
    )
for makefile in ("Makefile", "desktop/Makefile"):
    text = (repo / makefile).read_text()
    if re.search(r"^DEFAULT_VERSION\s*[:?]*=\s*[0-9]", text, re.M):
        problems.append(f"{makefile} hardcodes DEFAULT_VERSION instead of deriving it from package.json")
import subprocess
resolved = subprocess.run(
    ["python3", str(repo / "desktop/scripts/app-version.py")],
    capture_output=True, text=True,
)
if resolved.returncode != 0 or resolved.stdout.strip() != version:
    problems.append(
        f"app-version.py default {resolved.stdout.strip()!r} != package.json {version}"
    )
if args.ref.startswith("desktop-v") and args.ref_type in ("", "tag"):
    tag_version = args.ref.removeprefix("desktop-v")
    if tag_version != version:
        problems.append(f"tag version {tag_version} != package.json {version}; bump package.json and package-lock.json before tagging")
if problems:
    raise SystemExit("Version inconsistency:\n  " + "\n  ".join(problems))
print(f"Version sources agree: {version}")
