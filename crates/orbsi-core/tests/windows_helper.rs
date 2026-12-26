#![cfg(windows)]
//! Real, isolated integration test for the Windows `orbsi-helper` Named Pipe daemon.
//! Uses a temporary Named Pipe (`\\.\pipe\OrbsiHelperTest-<pid>`) and `tun.enable: false`
//! so host routes, DNS, and production services are never touched.

use orbsi_core::core_binary::WINDOWS_MIHOMO_SHA256;
use orbsi_core::helper_proto::{HelperStartRequest, HELPER_PROTOCOL_VERSION};
use orbsi_core::win_net::{
    current_user_sid, helper_ping_at, helper_start_at, helper_stop_at, send_pipe_http_raw,
};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn find_workspace_binaries() -> Option<(PathBuf, PathBuf)> {
    // Use the actual workspace root. The helper rejects parent traversal even in console tests.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2)?;
    let mihomo = std::env::var_os("ORBSI_TEST_MIHOMO")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("core").join("mihomo.exe"));
    if !mihomo.is_file() {
        return None;
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(deps_dir) = exe.parent()
        && let Some(profile_dir) = deps_dir.parent()
    {
        candidates.push(profile_dir.join("orbsi-helper.exe"));
    }
    candidates.extend([
        root.join("target/debug/orbsi-helper.exe"),
        root.join("target/quick-release/orbsi-helper.exe"),
        root.join("target/release/orbsi-helper.exe"),
        root.join("target/x86_64-pc-windows-msvc/debug/orbsi-helper.exe"),
        root.join("target/x86_64-pc-windows-msvc/quick-release/orbsi-helper.exe"),
        root.join("target/x86_64-pc-windows-msvc/release/orbsi-helper.exe"),
    ]);
    let helper = candidates.into_iter().find(|p| p.is_file())?;
    Some((helper, mihomo))
}

fn ephemeral_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_ping(pipe_name: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if helper_ping_at(pipe_name).is_ok() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "helper Named Pipe did not become ready at {pipe_name}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Child entry invoked by the main integration test to verify client-crash teardown via
/// `OpenProcess(SYNCHRONIZE)` without requiring any external scripting runtime.
#[test]
#[ignore]
fn fake_gui_client_starts_core_then_waits() {
    let pipe = std::env::var("ORBSI_TEST_PIPE").expect("ORBSI_TEST_PIPE");
    let home = std::env::var("ORBSI_TEST_HOME").expect("ORBSI_TEST_HOME");
    let cfg = std::env::var("ORBSI_TEST_CFG").expect("ORBSI_TEST_CFG");
    let req = HelperStartRequest {
        rust_engine: false,
        home_dir: home,
        config_path: cfg,
        client_pid: std::process::id(),
    };
    let pid = helper_start_at(&pipe, &req).expect("fake GUI start should succeed");
    assert!(pid > 0);
    std::thread::sleep(Duration::from_secs(60));
}

#[tokio::test]
async fn windows_helper_enforces_named_pipe_security_and_crash_teardown() {
    let Some((helper_bin, mihomo_bin)) = find_workspace_binaries() else {
        if std::env::var("ORBSI_REQUIRE_LIVE_CORE")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false)
        {
            panic!("ORBSI_REQUIRE_LIVE_CORE=1 but Windows orbsi-helper.exe or core/mihomo.exe is missing");
        }
        eprintln!("skipping windows_helper test: orbsi-helper.exe or core/mihomo.exe not built yet");
        return;
    };

    let sid = current_user_sid().expect("read current user SID");
    let tmp = tempfile::tempdir().expect("tempdir");
    let allowed_root = tmp.path().join("OrbsiData");
    let runtime = allowed_root.join("runtime");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&runtime).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let port = ephemeral_port();
    let cfg_text = format!(
        "mixed-port: 0\nallow-lan: false\nmode: rule\nlog-level: warning\nexternal-controller: 127.0.0.1:{port}\nsecret: \"win-helper-test-sec\"\ntun:\n  enable: false\nproxies: []\nrules:\n  - MATCH,DIRECT\n"
    );
    let valid_cfg = runtime.join("config.yaml");
    let outside_cfg = outside.join("config.yaml");
    fs::write(&valid_cfg, &cfg_text).unwrap();
    fs::write(&outside_cfg, &cfg_text).unwrap();

    let pipe_name = format!(r"\\.\pipe\OrbsiHelperTest-{}", std::process::id());
    let helper = Command::new(&helper_bin)
        .args(["--console", "--owner-sid", &sid, "--pipe", &pipe_name])
        .arg("--allowed-root")
        .arg(&allowed_root)
        .arg("--core")
        .arg(&mihomo_bin)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn windows orbsi-helper");
    let _helper_guard = Guard(helper);

    wait_for_ping(&pipe_name);
    let ping = helper_ping_at(&pipe_name).unwrap();
    assert_eq!(ping.version, HELPER_PROTOCOL_VERSION);
    assert!(!ping.core_running);
    assert_eq!(
        ping.core_sha256.as_deref(),
        Some(WINDOWS_MIHOMO_SHA256)
    );

    // 1. Browser CSRF header must be blocked with 403 Forbidden.
    let csrf_req = b"POST /stop HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n";
    let (csrf_status, _) = send_pipe_http_raw(&pipe_name, csrf_req, Duration::from_secs(2))
        .expect("CSRF request should receive HTTP response");
    assert_eq!(csrf_status, 403);

    // 2. Spoofed client_pid must be rejected via GetNamedPipeClientProcessId verification.
    let spoof = helper_start_at(
        &pipe_name,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: runtime.to_string_lossy().into_owned(),
            config_path: valid_cfg.to_string_lossy().into_owned(),
            client_pid: std::process::id().wrapping_add(1),
        },
    );
    assert!(spoof.is_err(), "spoofed client_pid must be rejected");

    // 3. Config outside allowed_root must be rejected.
    let escaped = helper_start_at(
        &pipe_name,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: outside.to_string_lossy().into_owned(),
            config_path: outside_cfg.to_string_lossy().into_owned(),
            client_pid: std::process::id(),
        },
    );
    assert!(escaped.is_err(), "path outside allowed_root must be rejected");

    // 3b. NTFS Directory Junction inside allowed_root pointing outside must be rejected
    //     by reparse-point chain validation before canonicalization or spawning Mihomo.
    let junction = allowed_root.join("junction_escape");
    let mklink = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&outside)
        .status()
        .expect("run cmd mklink /J");
    assert!(mklink.success(), "mklink /J should create test junction");
    let junction_attempt = helper_start_at(
        &pipe_name,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: junction.to_string_lossy().into_owned(),
            config_path: junction.join("config.yaml").to_string_lossy().into_owned(),
            client_pid: std::process::id(),
        },
    );
    assert!(
        junction_attempt.is_err(),
        "NTFS junction reparse point escape must be rejected"
    );
    let _ = fs::remove_dir(&junction);

    // 3c. Malicious runtime config.yaml containing forbidden top-level keys (e.g. listeners /
    //     external-doh-server) must be rejected by validate_helper_runtime_yaml before spawn.
    let evil_cfg = runtime.join("evil-config.yaml");
    fs::write(
        &evil_cfg,
        format!("{cfg_text}listeners:\n  - name: backdoor\n    type: socks\n    port: 10809\n"),
    )
    .unwrap();
    let evil_attempt = helper_start_at(
        &pipe_name,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: runtime.to_string_lossy().into_owned(),
            config_path: evil_cfg.to_string_lossy().into_owned(),
            client_pid: std::process::id(),
        },
    );
    assert!(
        evil_attempt.is_err(),
        "config.yaml with forbidden top-level keys must be rejected by helper"
    );
    let _ = fs::remove_file(&evil_cfg);

    // 4. Legitimate start launches real Mihomo; controller answers /version; stop cleans up.
    let core_pid = helper_start_at(
        &pipe_name,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: runtime.to_string_lossy().into_owned(),
            config_path: valid_cfg.to_string_lossy().into_owned(),
            client_pid: std::process::id(),
        },
    )
    .expect("legitimate Named Pipe start should succeed");
    assert!(core_pid > 0);
    let live = helper_ping_at(&pipe_name).unwrap();
    assert!(live.core_running);
    assert_eq!(live.core_pid, Some(core_pid));

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(resp) = client
            .get(format!("http://127.0.0.1:{port}/version"))
            .bearer_auth("win-helper-test-sec")
            .send()
            .await
            && resp.status().is_success()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(ready, "mihomo controller did not answer /version");

    helper_stop_at(&pipe_name).expect("helper stop should succeed");
    let stopped = helper_ping_at(&pipe_name).unwrap();
    assert!(!stopped.core_running);

    // The same helper can launch the pinned Rust sidecar. The request carries
    // only a backend choice, never a path or digest supplied by an IPC client.
    let request = HelperStartRequest {
        rust_engine: true,
        home_dir: runtime.to_string_lossy().into_owned(),
        config_path: valid_cfg.to_string_lossy().into_owned(),
        client_pid: std::process::id(),
    };
    if stopped.rust_sha256.is_some() {
        helper_start_at(&pipe_name, &request).expect("verified Rust helper start");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(r) = client.get(format!("http://127.0.0.1:{port}/version"))
                .bearer_auth("win-helper-test-sec").send().await
                && let Ok(data) = r.json::<serde_json::Value>().await
                && data["engine"] == "orbsi-rust"
            {
                break;
            }
            assert!(Instant::now() < deadline, "Rust was not the running backend");
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        helper_stop_at(&pipe_name).expect("stop Rust");
    } else {
        assert!(helper_start_at(&pipe_name, &request).is_err(), "never fall back to Mihomo");
    }

    // 5. Real client-crash teardown via OpenProcess(SYNCHRONIZE) + WaitForSingleObject:
    // Spawn a separate process that starts Mihomo via the Named Pipe, then terminate it.
    let self_exe = std::env::current_exe().expect("test exe path");
    let mut fake_gui = Command::new(self_exe)
        .args([
            "--ignored",
            "--exact",
            "fake_gui_client_starts_core_then_waits",
            "--nocapture",
        ])
        .env("ORBSI_TEST_PIPE", &pipe_name)
        .env("ORBSI_TEST_HOME", &runtime)
        .env("ORBSI_TEST_CFG", &valid_cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn fake GUI child");

    let start_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < start_deadline {
        if helper_ping_at(&pipe_name)
            .map(|p| p.core_running)
            .unwrap_or(false)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        helper_ping_at(&pipe_name).unwrap().core_running,
        "fake GUI child should have started Mihomo"
    );

    let _ = fake_gui.kill();
    let _ = fake_gui.wait();

    let crash_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < crash_deadline {
        if !helper_ping_at(&pipe_name).unwrap().core_running {
            return;
        }
        std::thread::sleep(Duration::from_millis(60));
    }
    panic!("Windows helper failed to stop Mihomo after client process termination");
}
