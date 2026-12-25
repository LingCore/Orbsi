#!/usr/bin/env python3
"""Rebuild Orbsi's pinned Mihomo fork in a disposable module directory."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODULE = "github.com/metacubex/mihomo"
VERSION = "v1.19.34"
SUM = "h1:+nkzw4xRehvk2ldLHMelXszd0ES1ysE/ArL92KPfQno="


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=["darwin", "windows", "android", "test"])
    parser.add_argument("output", nargs="?", type=Path)
    args = parser.parse_args()
    if args.target != "test" and not args.output:
        parser.error("an output file is required")
    env = dict(os.environ, GOTOOLCHAIN="go1.27.4", GOWORK="off", GOFLAGS="", GOENV="off")
    metadata = json.loads(subprocess.check_output(
        ["go", "mod", "download", "-json", f"{MODULE}@{VERSION}"], env=env))
    if metadata.get("Sum") != SUM:
        raise SystemExit("Mihomo source checksum mismatch")
    with tempfile.TemporaryDirectory() as work:
        source = Path(work) / "mihomo"
        shutil.copytree(metadata["Dir"], source, copy_function=shutil.copyfile)
        for folder, _, _ in os.walk(source):
            Path(folder).chmod(0o755)

        def run(*command):
            subprocess.run(command, cwd=source, env=env, check=True)

        def apply(name):
            run("git", "apply", "--no-index", "--whitespace=error", str(ROOT / "core/patches" / name))

        apply("transport-epoch.patch")
        apply("claude-guard.patch")
        if args.target == "test":
            run("go", "test", "-mod=readonly", "-race", "-tags=with_gvisor", "-timeout=60s",
                "./transport/anytls/session", "./transport/gun", "./transport/xhttp", "./tunnel", "-run", "TestOrbsi")
            return

        env.update(GOOS=args.target, GOARCH="amd64" if args.target == "windows" else "arm64",
                   GOAMD64="v1", GOARM64="v8.0", CGO_ENABLED="0")
        if args.target == "android":
            apply("android-vpn-fd.patch")
            ndk = os.getenv("ANDROID_NDK_HOME") or Path(os.environ["ANDROID_HOME"]) / "ndk/27.2.12479018"
            host = {"Darwin": "darwin-x86_64", "Linux": "linux-x86_64"}[platform.system()]
            cc = Path(ndk) / "toolchains/llvm/prebuilt" / host / "bin/aarch64-linux-android26-clang"
            env.update(CC=str(cc.resolve().parent / cc.name), CGO_ENABLED="1",
                       CGO_LDFLAGS="-Wl,-z,max-page-size=16384")
        run("go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-tags=with_gvisor",
            "-ldflags", f"-s -w -buildid= -X {MODULE}/constant.Version={VERSION}",
            "-o", str(args.output.resolve()), ".")


if __name__ == "__main__":
    main()
