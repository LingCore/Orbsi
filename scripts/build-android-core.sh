#!/bin/bash
# Keep the standalone controller API. Android owns the routes of a VpnService descriptor.
set -eu
destination="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
patch_file="$(cd "$(dirname "$0")/../core/patches" && pwd)/android-vpn-fd.patch"
export GOTOOLCHAIN=go1.27.4 GOWORK=off
module=github.com/metacubex/mihomo@v1.19.34
metadata=$(go mod download -json "$module")
source_dir=$(python3 -c '
import json, sys
module = json.load(sys.stdin)
if module.get("Sum") != "h1:+nkzw4xRehvk2ldLHMelXszd0ES1ysE/ArL92KPfQno=":
    sys.exit("Mihomo 源码校验失败")
print(module["Dir"])
' <<< "$metadata")
ndk="${ANDROID_NDK_HOME:-${ANDROID_HOME:?请设置 ANDROID_HOME}/ndk/27.2.12479018}"
case "$(uname -s)" in
    Darwin) host=darwin-x86_64 ;;
    Linux) host=linux-x86_64 ;;
    *) echo "请在 macOS 或 Linux 上运行 Android 构建脚本" >&2; exit 1 ;;
esac
export CC="$ndk/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android26-clang"
test -x "$CC"
export CGO_LDFLAGS="-Wl,-z,max-page-size=16384"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$source_dir/." "$work/"
chmod -R u+w "$work"
cd "$work"
patch -s -p1 -i "$patch_file"
GOOS=android GOARCH=arm64 GOARM64=v8.0 CGO_ENABLED=1 go build -mod=readonly -trimpath -buildvcs=false \
    -tags 'with_gvisor' \
    -ldflags '-s -w -buildid= -X github.com/metacubex/mihomo/constant.Version=v1.19.34' \
    -o "$destination" .
