#!/bin/sh
set -eu

version="${XRAY_CORE_VERSION:-v26.3.27}"
os_name="${TARGET_GOOS:-$(go env GOOS)}"
arch_name="${TARGET_GOARCH:-$(go env GOARCH)}"
dest_dir="${XRAY_DEST_DIR:-cores}"

# Pinned SHA-256 of each release archive, taken from the official
# .zip.dgst files published with Xray-core v26.3.27. Bumping the version
# requires updating every hash here; an unverified archive is never used.
case "$os_name/$arch_name" in
  darwin/amd64) asset_name="Xray-macos-64.zip"; asset_sha256="f5b0471d3459eff1b82e48af0aeac186abcc3298210070afbbbd8437a4e8b203" ;;
  darwin/arm64) asset_name="Xray-macos-arm64-v8a.zip"; asset_sha256="2e93a67e8aa1936ecefb307e120830fcbd4c643ab9b1c46a2d0838d5f8409eaf" ;;
  windows/amd64) asset_name="Xray-windows-64.zip"; asset_sha256="d004c39288ce9ada487c6f398c7c545f7d749e44bdfdd59dbc9f865afba4e1ad" ;;
  windows/arm64) asset_name="Xray-windows-arm64-v8a.zip"; asset_sha256="35d4ed6ec21224fb22b07c2c3f672e2350cd536f2c74d309150175a76365ea88" ;;
  linux/amd64) asset_name="Xray-linux-64.zip"; asset_sha256="23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae" ;;
  linux/arm64) asset_name="Xray-linux-arm64-v8a.zip"; asset_sha256="4d30283ae614e3057f730f67cd088a42be6fdf91f8639d82cb69e48cde80413c" ;;
  *)
    printf 'Unsupported Xray target: %s/%s\n' "$os_name" "$arch_name" >&2
    exit 1
    ;;
esac

core_name="xray-${os_name}-${arch_name}"
binary_name="xray"
if [ "$os_name" = "windows" ]; then
  core_name="${core_name}.exe"
  binary_name="xray.exe"
fi

cd "$(dirname "$0")/.."
mkdir -p "$dest_dir"

tmp_dir="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp_dir"
}
trap cleanup EXIT INT TERM

archive="$tmp_dir/$asset_name"
url="https://github.com/XTLS/Xray-core/releases/download/${version}/${asset_name}"
curl -fL "$url" -o "$archive"

if [ "$version" != "v26.3.27" ]; then
  printf 'XRAY_CORE_VERSION %s has no pinned checksums; refusing unverified download\n' "$version" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  actual_sha256="$(sha256sum "$archive" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  actual_sha256="$(shasum -a 256 "$archive" | awk '{print $1}')"
else
  printf 'sha256sum or shasum is required to verify the Xray archive\n' >&2
  exit 1
fi
if [ "$actual_sha256" != "$asset_sha256" ]; then
  printf 'Xray archive checksum mismatch for %s: got %s want %s\n' "$asset_name" "$actual_sha256" "$asset_sha256" >&2
  exit 1
fi
printf '%s  %s\n' "$asset_sha256" "$asset_name" > "$dest_dir/.xray-archive.sha256"

extract_dir="$tmp_dir/extract"
mkdir -p "$extract_dir"
unzip -q "$archive" -d "$extract_dir"

binary_path="$(find "$extract_dir" -type f -name "$binary_name" | head -n 1)"
if [ -z "$binary_path" ]; then
  printf 'Downloaded archive did not contain %s\n' "$binary_name" >&2
  exit 1
fi

cp "$binary_path" "$dest_dir/$core_name"
chmod 755 "$dest_dir/$core_name"

for asset in geoip.dat geosite.dat; do
  asset_path="$(find "$extract_dir" -type f -name "$asset" | head -n 1)"
  if [ -z "$asset_path" ]; then
    printf 'Downloaded archive did not contain %s\n' "$asset" >&2
    exit 1
  fi
  cp "$asset_path" "$dest_dir/$asset"
done

if [ "$os_name" = "windows" ]; then
  wintun_path="$(find "$extract_dir" -type f -name "wintun.dll" | head -n 1)"
  if [ -z "$wintun_path" ]; then
    printf 'Downloaded archive did not contain wintun.dll\n' >&2
    exit 1
  fi
  cp "$wintun_path" "$dest_dir/wintun.dll"
  chmod 644 "$dest_dir/wintun.dll"
fi

printf 'Installed Xray core %s to %s\n' "$version" "$dest_dir/$core_name"
