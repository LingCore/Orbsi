# Orbsi Agent Guide

Orbsi is a three-platform (Windows x64, macOS Apple Silicon, Android ARM64) pure-TUN proxy client built with Rust, Native Shell (`nsh 0.8.1`), and Mihomo (`v1.19.34`).

## Repository Map

- `crates/orbsi-core/`: Shared subscription/URI parser, global & custom routing rules, DNS/sniffer hardening, Mihomo lifecycle & hot-reload, diagnostics, and updater logic.
- `crates/orbsi-helper/`: Privileged TUN helper daemon (Windows LocalSystem service / macOS LaunchDaemon).
- `crates/orbsi-updater/`: Standalone Win32 atomic swap & rollback updater binary.
- `crates/orbsi-ui/`: Native Shell (`nsh 0.8.1`) UI (`desktop::Orbsi` root), tray, mini speed bar, and platform bridges.
- `core/`: Mihomo core manifests, SHA-256 digests, and Android VPN FD patch.
- `scripts/`: Build, packaging, QA probes, and `./scripts/verify.sh`.

## Security & Privacy Boundaries (Never Weaken)

1. **Pure TUN, zero system-proxy mutation**: Never modify OS system proxy settings (read-only conflict detection only).
2. **Privileged helper containment (`orbsi-helper`)**:
   - Fail closed on identity/path checks: verify peer UID/PID (`getpeereid` + `LOCAL_PEERPID`) over Unix domain sockets on macOS, and kernel Protected SDDL DACL (`D:P(A;;GA;;;SY)(A;;GRGW;;;<owner_sid>)`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`) + `GetNamedPipeClientProcessId` + token SID verification over Named Pipe `\\.\pipe\OrbsiTunHelper` on Windows; reject missing owner identity or profile root.
   - Never follow symlinks, hardlinks, or NTFS reparse points as root/LocalSystem. Use `openat(..., O_NOFOLLOW)` + `fstat` (`S_ISREG && st_nlink == 1 && st_uid == 0`) + `fchown` on macOS; verify `FILE_ATTRIBUTE_REPARSE_POINT`, `GetFinalPathNameByHandleW`, and `nNumberOfLinks == 1` on Windows.
   - Serialize `start_core` / `stop_core` so concurrent requests cannot orphan a privileged Mihomo process, and always verify Mihomo SHA-256 against compiled-in pins before install and spawn.
   - Never trust `ProgramFiles` env vars when elevated (use `SHGetKnownFolderPath`) and strictly validate Windows SID syntax before writing SCM service commands.
3. **Untrusted subscription & update isolation**:
   - Remote subscriptions feed a privileged Mihomo core: enforce an explicit top-level YAML allowlist (strip `tls`, `ntp`, `external-doh-server`, `authentication`, `listeners`, `tunnels`, `iptables`, `interface-name`, etc.), rewrite HTTP `rule-providers.*.path` under `./ruleset/`, and reject `type: file` rule-providers from remote subscriptions.
   - Cap HTTP subscription downloads (`16 MiB`), update metadata (`1 MiB`), and ZIP Deflate extraction (`Read::take` bounded to declared size + global cap); reject trailing-dot/space path segments (`data.`) and reserved names.
   - Gate `ORBSI_UPDATE_FEED` / loopback HTTP overrides to debug/test builds only; enforce HTTPS in release.
4. **Zero secret or traffic leakage**:
   - Never log, export in diagnostic ZIPs, or surface in UI error banners: subscription URLs, credentials, node names, server IPs/domains, visited hosts, or raw Mihomo logs.
   - Write `runtime/config.yaml` and state files atomically (`0o600` on Unix) with a CSPRNG controller secret. Never commit keystores, certificates, or `.p12`/`.jks` files.

## Architecture Invariants

- **Locked dependencies**: Keep `Cargo.lock` reproducible; build and test with `--locked`.
- **Single source of truth for versions & digests**:
  - Workspace version lives in root `Cargo.toml` (keep `crates/orbsi-ui/nsh.json` in sync; scripts read dynamically).
  - Core SHA-256 pins (`core/core-manifest.json`, `core_binary.rs`, `orbsi-helper`, `core/android-arm64.sha256`, `scripts/run-macos.sh`) must match; unit tests and `verify.sh` assert consistency.
- **Hot reload (`mihomo.rs`)**: `PUT /configs?force=true` applies `mixed-port` and `allow-lan` updates while Mihomo preserves unchanged TUN and unchanged listeners without dropping active sessions.
- **Async UI state (`orbsi-ui`)**:
  - Guard every async flow (connect, hot-reload, failover, outlet IP verification, update download, delay batches) with generation counters invalidated on user overrides or disconnect.
  - Never mount an active `input()` or `scroll()` container inside a `dynamic(...)` invalidated by periodic polls, row selection, or delay ticks (hoist inputs and scroll containers outside, or use `virtual_list` / `Memo` / `dyn_text`).
  - Gate hidden-window canvas repaints (`visible || mini`) and isolate tray menu recomputation behind an explicit revision counter.
  - On Android, `Lifecycle::Background` stops UI polling — never treat normal app background duration as OS deep-sleep wake recovery.
- **Cross-platform `#[cfg]` care**: When editing `#[cfg(windows)]` or `#[cfg(target_os = "android")]` code from macOS, verify exact FFI/crate symbols against installed crate sources and preserve parity across all three targets.

## Verification (`VERIFY`)

Run before reporting any change complete:

```bash
./scripts/verify.sh
```

`verify.sh` runs:
1. Version and core SHA-256 manifest consistency checks.
2. `cargo test --locked --workspace` (unit tests across all 4 crates + live Mihomo routing, hot-reload, subscription, provider, and macOS helper integration tests).
3. `cargo check --locked --workspace --all-targets`.
4. `cargo clippy --locked --workspace --all-targets` (when installed).

Additional checks by change area:
- **macOS UI / helper / bundle**: `scripts/run-macos.sh --no-open` (verifies `quick-release` build, strip, `Info.plist`, and ad-hoc signing).
- **Routing / DNS / rules**: `cargo test --locked -p orbsi-core --test routing -- --nocapture`.
- **Layout / visual changes**: Inspect actual rendered output on target platform(s) and update `scripts/test-windows-navigation.ps1` / `scripts/test-android-scroll-disposal.py` if accessibility labels change.

## Working Style

- Evaluate pushback on the merits: defend reasoning when code or test evidence supports it, investigate when unsure, and name and fix the exact mistake when wrong.
- When an approach hits an obstacle inside task scope, change approach and keep going; stop only for user direction, security/policy boundaries, or a true external dependency.
- On long multi-step tasks, give concise progress updates at natural milestones; if one part is blocked, finish all unblocked parts and report exactly what remains and why.
