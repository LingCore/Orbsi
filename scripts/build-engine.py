#!/usr/bin/env python3
"""Build the isolated Rust engine against the reviewed FlClash v0.9.7 Concord revision."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target"
REV = "75f4014f32e149732979cf167485820199263400"
SHA256 = "77dce45b5015edd70fdeb62511e36641fb21ece9098a469c989c13e1458c433f"
SOURCE = TARGET / "concord-src"
ARCHIVE = TARGET / f"concord-{REV[:8]}.tar.gz"


def tree(base):
    files = {}
    for file in base.rglob("*"):
        if file.is_symlink():
            raise SystemExit("Unexpected symlink in Concord source")
        if file.is_file():
            files[file.relative_to(base)] = hashlib.sha256(file.read_bytes()).digest()
    return files


def prepare():
    TARGET.mkdir(exist_ok=True)
    if not ARCHIVE.exists():
        url = f"https://codeload.github.com/concord-net/concord/tar.gz/{REV}"
        with urllib.request.urlopen(url, timeout=90) as response:
            data = response.read(32 * 1024 * 1024)
        if hashlib.sha256(data).hexdigest() != SHA256:
            raise SystemExit("Concord source download checksum mismatch")
        ARCHIVE.write_bytes(data)
    if hashlib.sha256(ARCHIVE.read_bytes()).hexdigest() != SHA256:
        raise SystemExit(f"Concord archive checksum mismatch: {ARCHIVE}")
    # The archive is pinned, and an existing tree is verified before reuse.
    with tempfile.TemporaryDirectory(dir=TARGET) as tmp, tarfile.open(ARCHIVE) as archive:
        root = Path(tmp) / f"concord-{REV}"
        for entry in archive:
            path = Path(entry.name)
            if path.parts[0] != root.name or ".." in path.parts or not (entry.isdir() or entry.isfile()):
                raise SystemExit("Unexpected Concord archive layout")
            if not entry.isfile():
                continue
            dest = Path(tmp) / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(entry) as src, dest.open("xb") as out:
                shutil.copyfileobj(src, out)
            if entry.mode & 0o111:
                dest.chmod(0o755)
        if SOURCE.is_symlink():
            raise SystemExit("Unexpected Concord source symlink")
        cached = tree(SOURCE) if SOURCE.exists() else None
        for name in (
            "concord-lifecycle.patch",
            "concord-udp-roam.patch",
            "concord-stalls.patch",
            "concord-fast-recovery.patch",
            "concord-orbsi.patch",
        ):
            patch = ["git", "apply", "--no-index", "--whitespace=error",
                     str(ROOT / "core/patches" / name)]
            # Migrate only a byte-for-byte match of a known earlier stage.
            migrate = cached is not None and cached == tree(root)
            subprocess.run(patch, cwd=root, check=True)
            if migrate:
                subprocess.run(patch, cwd=SOURCE, check=True)
                cached = tree(SOURCE)
        if cached is None:
            root.rename(SOURCE)
        elif tree(root) != cached:
            raise SystemExit(f"Concord source changed, inspect {SOURCE} before rebuilding")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "test", "clippy"], nargs="?", default="build")
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--android", action="store_true", help="cross-build for Android ARM64 with the NDK")
    parser.add_argument("--tun-qa", action="store_true", help="Android test-only VPN host")
    args = parser.parse_args()
    if args.tun_qa and not args.android:
        parser.error("--tun-qa requires --android")
    prepare()
    env = os.environ.copy()
    env.pop("ORBSI_ENGINE_SHA256", None)
    env["PATH"] = str(TARGET / "engine-tools/bin") + os.pathsep + env["PATH"]
    # Orbsi does not admit mesh adapters. Keep their optional Go bridge out.
    env["GO"] = str(TARGET / "disabled-go")
    cmd = ["cargo", "+" + env.get("ORBSI_RUST_TOOLCHAIN", "stable"), args.action,
           "--locked", "--manifest-path", "crates/orbsi-engine/Cargo.toml",
           "--target-dir", "target/orbsi-engine"]
    if args.android:
        import platform
        ndk = Path(env["ANDROID_NDK_HOME"]).resolve()
        host = {"Darwin":"darwin-x86_64", "Linux":"linux-x86_64"}[platform.system()]
        tools = ndk / "toolchains/llvm/prebuilt" / host / "bin"
        cc = str(tools / "aarch64-linux-android28-clang")
        env.update(ANDROID_NDK_HOME=str(ndk), CC_aarch64_linux_android=str(tools/"clang"),
                   CFLAGS_aarch64_linux_android="--target=aarch64-linux-android28 -DNDEBUG",
                   CXXFLAGS_aarch64_linux_android="--target=aarch64-linux-android28 -DNDEBUG",
                   CXX_aarch64_linux_android=str(tools/"clang++"), AR_aarch64_linux_android=str(tools/"llvm-ar"),
                   CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=cc,
                   CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-lc++_static -C link-arg=-lc++abi",
                   BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--sysroot="+str(tools.parent/"sysroot")+" --target=aarch64-linux-android28")
        cmd.extend(["--target", "aarch64-linux-android"])
    if args.tun_qa:
        cmd.extend(["--example", "tun_qa"])
    if args.release:
        cmd.append("--release")
    if args.action == "clippy":
        cmd.extend(["--all-targets", "--no-deps", "--", "-D", "warnings"])
    raise SystemExit(subprocess.run(cmd, cwd=ROOT, env=env).returncode)


if __name__ == "__main__":
    main()
