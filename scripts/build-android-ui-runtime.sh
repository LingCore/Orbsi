#!/bin/bash
# Backport scroll-host disposal to the Java half of the pinned NSH 0.8.1 runtime.
# NSH builds Orbsi's own arm64 JNI library; it takes the Java classes from this directory.
set -eu
runtime="$1/android/release"
platform="$ANDROID_HOME/platforms/android-35/android.jar"
patch_file="$(dirname "$0")/../crates/orbsi-ui/android/patches/nsh-0.8.1-scroll-disposal.patch"
crate=nsh-platform-android-0.8.1
digest=dc90e23e10811585b36e438df51260cd1ffe7190bb2962bd56884c83bf9fb967
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for archive in "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$crate.crate"; do
    if [[ -f "$archive" ]]; then break; fi
done
if [[ ! -f "$archive" ]]; then
    archive="$work/$crate.crate"
    curl --fail --location --retry 3 "https://static.crates.io/crates/nsh-platform-android/$crate.crate" -o "$archive"
fi
printf '%s  %s\n' "$digest" "$archive" | shasum -a 256 -c - >/dev/null
tar -xzf "$archive" -C "$work" "$crate/java"
patch -s -d "$work/$crate" -p1 < "$patch_file"
mkdir -p "$work/classes" "$runtime/lib/arm64-v8a"
(
    cd "$work/$crate"
    find java -name '*.java' > "$work/sources"
    "$JAVA_HOME/bin/javac" --release 17 -encoding UTF-8 -classpath "$platform" -d "$work/classes" @"$work/sources"
)
"$JAVA_HOME/bin/jar" cf "$work/runtime.jar" -C "$work/classes" .
PATH="$JAVA_HOME/bin:$PATH" "$ANDROID_HOME/build-tools/35.0.0/d8" --min-api 26 --lib "$platform" --output "$runtime" "$work/runtime.jar"
