#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
app="$PWD/target/apps/Orbsi.app"
core="$app/Contents/Resources/core/mihomo"
icon_tmp=""
cleanup() {
    rm -f "$core.next"
    [ -n "$icon_tmp" ] && rm -rf "$icon_tmp"
}
trap cleanup EXIT
mkdir -p "$app/Contents/MacOS" "$(dirname "$core")"
digest=e857cbdb74f02008fd21c023a11460c12fce78088c492408d7c2474723fc0a90
verify() { printf '%s  %s\n' "$digest" "$1" | shasum -a 256 -c - >/dev/null; }
if ! test -f "$core" || ! verify "$core"; then
    if test -n "${ORBSI_MIHOMO_MACOS:-}"; then
        verify "$ORBSI_MIHOMO_MACOS"
        install -m 0755 "$ORBSI_MIHOMO_MACOS" "$core"
    else
        python3 scripts/build-mihomo.py darwin "$core.next"
        verify "$core.next"
        chmod 0755 "$core.next"
        mv "$core.next" "$core"
    fi
fi
# Build from the reviewed Concord revision. Pin the final signed bytes in both
# the app and the privileged helper, never a digest loaded from the install.
unset ORBSI_ENGINE_SHA256
python3 scripts/build-engine.py build --release
engine="$app/Contents/Resources/core/orbsi-engine"
install -m 0755 target/orbsi-engine/release/orbsi-engine "$engine"
codesign --force --sign - "$engine"
ORBSI_ENGINE_SHA256=$(shasum -a 256 "$engine" | cut -d' ' -f1)
export ORBSI_ENGINE_SHA256
profile=quick-release
no_open=0
for arg in "$@"; do
    case "$arg" in
        --release) profile=release ;;
        --no-open) no_open=1 ;;
    esac
done
cargo build -p orbsi-ui --bin orbsi -p orbsi-helper --bin orbsi-helper --profile "$profile" --locked
target_dir="${CARGO_TARGET_DIR:-$PWD/target}/$profile"
install -m 0755 "$target_dir/orbsi" "$app/Contents/MacOS/Orbsi"
strip -x "$app/Contents/MacOS/Orbsi"
helper="$app/Contents/Resources/core/orbsi-helper"
install -m 0755 "$target_dir/orbsi-helper" "$helper"
strip -x "$helper"
icon_tmp=$(mktemp -d)
iconset="$icon_tmp/Orbsi.iconset"
mkdir "$iconset"
for size in 16 32 128 256; do
    sips -z "$size" "$size" assets/orbsi-256.png --out "$iconset/icon_${size}x${size}.png" >/dev/null
done
cp "$iconset/icon_32x32.png" "$iconset/icon_16x16@2x.png"
cp "$iconset/icon_256x256.png" "$iconset/icon_128x128@2x.png"
iconutil -c icns "$iconset" -o "$app/Contents/Resources/Orbsi.icns"
app_version=$(sed -nE 's/^version[[:space:]]*=[[:space:]]*"([^"]+)"/\1/p' Cargo.toml | head -n 1)
app_build=$(sed -nE 's/^[[:space:]]*"build":[[:space:]]*([0-9]+).*/\1/p' crates/orbsi-ui/nsh.json | head -n 1)
: "${app_version:?Failed to read version from Cargo.toml}"
: "${app_build:?Failed to read build from crates/orbsi-ui/nsh.json}"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.lingcore.orbsi</string>
<key>CFBundleName</key><string>Orbsi</string>
<key>CFBundleExecutable</key><string>Orbsi</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>Orbsi.icns</string>
<key>CFBundleShortVersionString</key><string>${app_version}</string>
<key>CFBundleVersion</key><string>${app_build}</string>
<key>CFBundleURLTypes</key>
<array>
  <dict>
    <key>CFBundleURLName</key><string>dev.lingcore.orbsi.subscription</string>
    <key>CFBundleURLSchemes</key>
    <array>
      <string>orbsi</string>
      <string>clash</string>
    </array>
  </dict>
</array>
</dict></plist>
PLIST
codesign --force --sign - "$helper"
codesign --force --sign - "$app/Contents/MacOS/Orbsi"
codesign --force --sign - "$app"
if [[ "$profile" != release && "$no_open" -eq 0 ]]; then open "$app"; fi
