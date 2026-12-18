#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "==> [1/4] Checking version & core manifest consistency"
python3 - <<'PY'
import json, pathlib, re, sys

root = pathlib.Path(".")
cargo_toml = (root / "Cargo.toml").read_text(encoding="utf-8")
m_ver = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo_toml)
assert m_ver, "Failed to read workspace version from Cargo.toml"
ws_ver = m_ver.group(1)

nsh = json.loads((root / "crates/orbsi-ui/nsh.json").read_text(encoding="utf-8"))
assert nsh.get("version") == ws_ver, f"nsh.json version ({nsh.get('version')}) != Cargo.toml ({ws_ver})"

manifest = json.loads((root / "core/core-manifest.json").read_text(encoding="utf-8"))
win_sha = manifest["sha256"].lower()
assert len(win_sha) == 64, "core/core-manifest.json sha256 invalid"

core_binary = (root / "crates/orbsi-core/src/core_binary.rs").read_text(encoding="utf-8")
m_mac = re.search(r'MACOS_MIHOMO_SHA256:\s*&str\s*=\s*"([0-9a-fA-F]{64})"', core_binary)
assert m_mac, "MACOS_MIHOMO_SHA256 not found in core_binary.rs"
mac_sha = m_mac.group(1).lower()

m_win = re.search(r'WINDOWS_MIHOMO_SHA256:\s*&str\s*=\s*"([0-9a-fA-F]{64})"', core_binary)
if m_win:
    assert m_win.group(1).lower() == win_sha, (
        f"WINDOWS_MIHOMO_SHA256 ({m_win.group(1)}) != core-manifest.json ({win_sha})"
    )

run_macos = (root / "scripts/run-macos.sh").read_text(encoding="utf-8")
assert mac_sha in run_macos.lower(), "scripts/run-macos.sh digest differs from MACOS_MIHOMO_SHA256"

android_sha = (root / "core/android-arm64.sha256").read_text(encoding="utf-8").strip().lower()
assert re.fullmatch(r"[0-9a-f]{64}", android_sha), "core/android-arm64.sha256 invalid"

print(f"    version={ws_ver} win_sha={win_sha[:12]}.. mac_sha={mac_sha[:12]}.. android_sha={android_sha[:12]}.. OK")
PY

echo "==> [2/4] Running cargo check --locked --workspace --all-targets"
cargo check --locked --workspace --all-targets

echo "==> [3/4] Running cargo test --locked --workspace"
if [[ "$(uname -s)" == "Darwin" ]]; then
    # Ensure macos_helper integration test exercises the latest helper binary.
    cargo build --locked -p orbsi-helper
    if [[ -f "target/apps/Orbsi.app/Contents/Resources/core/mihomo" ]]; then
        export ORBSI_REQUIRE_LIVE_CORE="${ORBSI_REQUIRE_LIVE_CORE:-1}"
    fi
elif [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* || "$(uname -s)" == CYGWIN* ]]; then
    cargo build --locked -p orbsi-helper
    if [[ -f "core/mihomo.exe" ]]; then
        export ORBSI_REQUIRE_LIVE_CORE="${ORBSI_REQUIRE_LIVE_CORE:-1}"
    fi
fi
cargo test --locked --workspace

echo "==> [4/4] Running clippy (if installed)"
if cargo clippy --version >/dev/null 2>&1; then
    cargo clippy --locked --workspace --all-targets -- -D warnings
else
    echo "    [skip] cargo-clippy not installed for active toolchain (enforced in CI)"
fi

echo "==> All verification checks passed."
