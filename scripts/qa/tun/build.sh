#!/bin/bash
# Test-only APK, never an app release. Run from the Orbsi checkout.
set -euo pipefail
cd "$(dirname "$0")/../../.."
root="$PWD"
qa="$root/scripts/qa/tun"
ndk="${ANDROID_NDK_HOME:?}/toolchains/llvm/prebuilt/darwin-x86_64"
platform="${ANDROID_HOME:?}/platforms/android-35/android.jar"
bt="$ANDROID_HOME/build-tools/35.0.0"
out="$root/target/tun-qa.apk"
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
previous="${QA_PREVIOUS:-}"
if [[ "${SUITE:-base}" == paired* && -z "$previous" ]]; then
    echo "paired needs QA_PREVIOUS for its six controlled rounds" >&2
    exit 1
fi
if [[ -n "$previous" && "$previous" != /* ]]; then
    previous="$root/$previous"
fi
cd "$work"
mkdir -p lib/arm64-v8a classes dex
abi="$work/lib/arm64-v8a"
cp "$root/target/orbsi-engine/aarch64-linux-android/release/examples/tun_qa" "$abi/librust.so"
if [[ "${SUITE:-base}" == service ]]; then
    cp "$root/target/orbsi-engine/aarch64-linux-android/release/orbsi-engine" "$abi/liborbsi_engine.so"
fi
if [[ -n "$previous" ]]; then
    cp "$previous" "$abi/libprevious.so"
    previous=yes
fi
cp "$ndk/sysroot/usr/lib/aarch64-linux-android/libc++_shared.so" "$abi/"
cp "$root/crates/orbsi-ui/.nsh/orbsi-android/library/jni/arm64-v8a/libmihomo.so" "$abi/"
printf '%s  %s\n' "$(cat "$root/core/android-arm64.sha256")" "$abi/libmihomo.so" | shasum -a 256 -c -
"$ndk/bin/aarch64-linux-android28-clang" -O2 -shared -fPIC -Wl,-z,max-page-size=16384 "$qa/runner.c" -o "$abi/librunner.so"
GOOS=android GOARCH=arm64 CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local go build -trimpath -ldflags "-X main.suite=${SUITE:-base} -X main.previous=$previous" -o "$abi/libbench.so" "$qa/bench.go" "$qa/transports.go" "$qa/faults.go" "$qa/tail.go"
"$JAVA_HOME/bin/javac" -encoding UTF-8 --release 8 -classpath "$platform" -d classes "$qa"/*.java
"$JAVA_HOME/bin/jar" cf classes.jar -C classes .
"$bt/d8" --lib "$platform" --min-api 28 --output dex classes.jar
"$bt/aapt2" link -I "$platform" --manifest "$qa/AndroidManifest.xml" -o probe.apk
(cd dex && zip -q ../probe.apk classes.dex)
zip -q -0 probe.apk lib/arm64-v8a/*.so
"$JAVA_HOME/bin/keytool" -genkeypair -keystore qa.jks -storepass test-only -keypass test-only -alias qa -dname "CN=Ephemeral QA" -keyalg RSA -validity 2
"$bt/apksigner" sign --ks qa.jks --ks-pass pass:test-only probe.apk
"$bt/apksigner" verify probe.apk
mv probe.apk "$out"
