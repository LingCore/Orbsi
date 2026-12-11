#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
app="$PWD/target/apps/Orbsi.app"
core="$app/Contents/Resources/core/mihomo"
mkdir -p "$app/Contents/MacOS" "$(dirname "$core")"
digest=a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34
verify() { printf '%s  %s\n' "$digest" "$1" | shasum -a 256 -c - >/dev/null; }
if ! test -f "$core" || ! verify "$core"; then
    if test -n "${ORBSI_MIHOMO_MACOS:-}"; then
        verify "$ORBSI_MIHOMO_MACOS"
        install -m 0755 "$ORBSI_MIHOMO_MACOS" "$core"
    else
        archive=$(mktemp)
        trap 'rm -f "$archive" "$core.next"' EXIT
        curl --fail --location --retry 3 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-darwin-arm64-v1.19.34.gz' -o "$archive"
        gzip -dc "$archive" > "$core.next"
        verify "$core.next"
        chmod 0755 "$core.next"
        mv "$core.next" "$core"
    fi
fi
profile=quick-release
if [[ "${1:-}" == "--release" ]]; then profile=release; fi
cargo build -p orbsi-ui --bin orbsi --profile "$profile" --locked
install -m 0755 "${CARGO_TARGET_DIR:-$PWD/target}/$profile/orbsi" "$app/Contents/MacOS/Orbsi"
strip -x "$app/Contents/MacOS/Orbsi"
iconset=$(mktemp -d)/Orbsi.iconset
mkdir "$iconset"
for size in 16 32 128 256; do
    sips -z "$size" "$size" assets/orbsi-256.png --out "$iconset/icon_${size}x${size}.png" >/dev/null
done
cp "$iconset/icon_32x32.png" "$iconset/icon_16x16@2x.png"
cp "$iconset/icon_256x256.png" "$iconset/icon_128x128@2x.png"
iconutil -c icns "$iconset" -o "$app/Contents/Resources/Orbsi.icns"
rm -r "$(dirname "$iconset")"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.lingcore.orbsi</string>
<key>CFBundleName</key><string>Orbsi</string>
<key>CFBundleExecutable</key><string>Orbsi</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>Orbsi.icns</string>
<key>CFBundleShortVersionString</key><string>0.2.4</string>
<key>CFBundleVersion</key><string>6</string>
</dict></plist>
PLIST
codesign --force --sign - "$app/Contents/MacOS/Orbsi"
codesign --force --sign - "$app"
if [[ "$profile" != release ]]; then open "$app"; fi
