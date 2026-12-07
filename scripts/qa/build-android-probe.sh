#!/bin/bash
# Builds only the isolated QA client. Never includes a profile or the Orbsi VPN.
set -euo pipefail
qa=$(cd "$(dirname "$0")" && pwd)
: "${ANDROID_HOME:?}" "${JAVA_HOME:?}" "${1:?Pass an output APK path}"
out="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
tmp=$(mktemp -d)
trap 'rm -r "$tmp"' EXIT
bt="$ANDROID_HOME/build-tools/${ANDROID_BUILD_TOOLS:-35.0.0}"
platform="$ANDROID_HOME/platforms/android-35/android.jar"
if [[ -n "${QA_DUEL_DIR:-}" ]]; then
    QA_DUEL_DIR=$(cd "$QA_DUEL_DIR" && pwd)
fi
cd "$tmp"
mkdir -p lib/arm64-v8a classes dex
# Optional isolated comparison. Configs and credentials never enter the APK.
if [[ -n "${QA_DUEL_DIR:-}" ]]; then
    cp "$QA_DUEL_DIR"/{libmihomo,libxray}.so lib/arm64-v8a/
fi
export GOOS=android GOARCH=arm64 CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local
go build -trimpath -o lib/arm64-v8a/libfixture.so "$qa/transfer_fixture.go"
go build -trimpath -o lib/arm64-v8a/libstream.so "$qa/stream/main.go" "$qa/stream/pair.go"
"$JAVA_HOME/bin/javac" -encoding UTF-8 --release 8 -classpath "$platform" -d classes "$qa"/android/*.java
"$JAVA_HOME/bin/jar" cf classes.jar -C classes .
"$bt/d8" --lib "$platform" --min-api 28 --output dex classes.jar
"$bt/aapt2" link -I "$platform" --manifest "$qa/android/AndroidManifest.xml" -o probe.apk
(cd dex && zip -q ../probe.apk classes.dex)
zip -q probe.apk lib/arm64-v8a/*.so
"$JAVA_HOME/bin/keytool" -genkeypair -keystore qa.jks -storepass test-only -keypass test-only \
    -alias qa -dname "CN=Ephemeral QA" -keyalg RSA -validity 2
"$bt/apksigner" sign --ks qa.jks --ks-pass pass:test-only probe.apk
"$bt/apksigner" verify probe.apk
mv probe.apk "$out"
