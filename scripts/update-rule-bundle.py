#!/usr/bin/env python3
"""Rebuild the offline MRS snapshot with a pinned upstream commit, bsdtar and Mihomo."""
import argparse
import os
from datetime import datetime
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "crates/orbsi-core"
SOURCE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/"
REVISION = "c553b50afc57bf5f5acac6d4ac5005bd01d8f506"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mihomo", type=Path, default=ROOT / "target/apps/Orbsi.app/Contents/Resources/core/mihomo")
    parser.add_argument("--revision", default=REVISION)
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.revision):
        parser.error("Supply a full commit hash")
    spec = (CORE / "src/global_rules.rs").read_text(encoding="utf-8")
    paths = sorted(set(re.findall(re.escape(SOURCE) + r"meta/geo/((?:geoip|geosite)/[\w@!-]+\.mrs)", spec)))
    if not paths:
        raise ValueError("No rule sources found")
    api = "https://api.github.com/repos/MetaCubeX/meta-rules-dat/commits/"
    commit = json.loads(subprocess.check_output(["curl", "-fsSL", "--max-time", "30", api + args.revision]))
    date = commit["commit"]["committer"]["date"]
    commit_time = datetime.fromisoformat(date.replace("Z", "+00:00")).timestamp()
    with tempfile.TemporaryDirectory(dir=CORE / "rules") as tmp:
        work = Path(tmp)
        for path in paths:
            item = work / path
            item.parent.mkdir(exist_ok=True)
            subprocess.run(["curl", "-fsSL", "--retry", "3", "--max-time", "60",
                            f"{SOURCE}{args.revision}/geo/{path}", "-o", item], check=True)
            behavior = "ipcidr" if path.startswith("geoip/") else "domain"
            decoded = item.with_suffix(".txt")
            subprocess.run([args.mihomo, "convert-ruleset", behavior, "mrs", item, decoded], check=True)
            if not decoded.stat().st_size:
                raise ValueError(f"Empty provider: {path}")
            os.utime(item, (commit_time, commit_time))
        archive = work / "BundleMRS.7z"
        subprocess.run([shutil.which("bsdtar") or "tar", "--format=7zip",
                        "--options", "7zip:compression=store", "-cf", archive, *paths], cwd=work, check=True)
        archive.replace(CORE / "rules" / archive.name)
        print(f"Bundled {len(paths)} providers from {args.revision}")


if __name__ == "__main__":
    main()
