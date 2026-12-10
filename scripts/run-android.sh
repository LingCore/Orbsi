#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
: "${ANDROID_HOME:?请设置 ANDROID_HOME}"
: "${JAVA_HOME:?请设置 JAVA_HOME}"
ui="$PWD/crates/orbsi-ui"
out="$ui/.nsh/orbsi-android"
platform="$ANDROID_HOME/platforms/android-35/android.jar"
mkdir -p "$out/classes" "$out/library/jni/arm64-v8a"
core="$out/library/jni/arm64-v8a/libmihomo.so"
digest=$(cat core/android-arm64.sha256)
verify() { printf '%s  %s\n' "$digest" "$1" | shasum -a 256 -c - >/dev/null; }
if ! test -f "$core" || ! verify "$core"; then
    if test -n "${ORBSI_MIHOMO_ANDROID:-}"; then
        verify "$ORBSI_MIHOMO_ANDROID"
        cp "$ORBSI_MIHOMO_ANDROID" "$core"
    elif [[ -r "$ui/.nsh/out/Orbsi.apk" ]] &&
         unzip -p "$ui/.nsh/out/Orbsi.apk" lib/arm64-v8a/libmihomo.so > "$core.next" &&
         verify "$core.next"; then
        mv "$core.next" "$core"
    else
        scripts/build-android-core.sh "$core.next"
        verify "$core.next"
        mv "$core.next" "$core"
    fi
fi
"$JAVA_HOME/bin/javac" -encoding UTF-8 --release 8 -classpath "$platform" -d "$out/classes" "$ui"/android/src/dev/lingcore/orbsi/*.java
"$JAVA_HOME/bin/jar" cf "$out/library/classes.jar" -C "$out/classes" .
cp "$ui/android/AndroidManifest.xml" "$out/library/"
rm -rf "$out/library/res"
cp -R "$ui/android/res" "$out/library/res"
cat > "$out/library/R.txt" <<'EOF'
int drawable ic_orbsi_tile 0x0
EOF
(cd "$out/library" && zip -q -r "$out/orbsi-vpn.aar" AndroidManifest.xml classes.jar jni res R.txt)
# Use the project-local Java fix only with the runtime it patches.
if [[ "$(nsh --version)" == "nsh 0.8.1 "* ]]; then
    runtime=$(mktemp -d)
    trap 'rm -rf "$runtime"' EXIT
    scripts/build-android-ui-runtime.sh "$runtime"
    export NSH_RUNTIME="$runtime"
fi
cd "$ui"
args=(package --target android --abi arm64-v8a)
if [[ "${1:-}" == "--release" ]]; then
    : "${ORBSI_KEYSTORE:?}" "${ORBSI_KEY_ALIAS:?}" "${NSH_KEYSTORE_PASSWORD:?}"
    args+=(--keystore "$ORBSI_KEYSTORE" --key-alias "$ORBSI_KEY_ALIAS")
elif [[ "${1:-}" != "--build-only" ]]; then
    args+=(--run)
fi
nsh "${args[@]}"
