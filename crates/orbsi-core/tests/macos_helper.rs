#![cfg(target_os = "macos")]
//! Real, isolated integration test for the macOS `orbsi-helper` Unix-socket daemon.
//! Uses a temporary Unix socket and `tun.enable: false` so host routes and DNS are never touched.

use orbsi_core::helper_proto::{HelperStartRequest, HELPER_PROTOCOL_VERSION};
use orbsi_core::macos::{helper_ping_at, helper_start_at, helper_stop_at};
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::symlink;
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
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mihomo = std::env::var_os("ORBSI_TEST_MIHOMO")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/apps/Orbsi.app/Contents/Resources/core/mihomo"));
    if !mihomo.is_file() {
        return None;
    }
    let helper = [
        root.join("target/debug/orbsi-helper"),
        root.join("target/quick-release/orbsi-helper"),
        root.join("target/release/orbsi-helper"),
        root.join("target/apps/Orbsi.app/Contents/Resources/core/orbsi-helper"),
    ]
    .into_iter()
    .find(|p| p.is_file())?;
    Some((helper, mihomo))
}

fn ephemeral_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_ping(sock: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if helper_ping_at(sock).is_ok() {
            return;
        }
        assert!(Instant::now() < deadline, "helper did not become ready at {}", sock.display());
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test]
async fn macos_helper_enforces_security_boundaries_and_kqueue_crash_teardown() {
    let Some((helper_bin, mihomo_bin)) = find_workspace_binaries() else {
        if std::env::var("ORBSI_REQUIRE_LIVE_CORE")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false)
        {
            panic!("ORBSI_REQUIRE_LIVE_CORE=1 but macOS orbsi-helper or mihomo binary is missing");
        }
        eprintln!("Skipping macos_helper integration test (build orbsi-helper and bundle mihomo first)");
        return;
    };

    // Unix socket paths must stay short (<104 bytes on macOS), so stage under /tmp.
    let tmp = tempfile::Builder::new()
        .prefix("orbsi-hlp-")
        .tempdir_in("/tmp")
        .unwrap();
    let sock = tmp.path().join("h.sock");
    let allowed = tmp.path().join("allowed");
    let runtime = allowed.join("runtime");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&runtime).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let port = ephemeral_port();
    let valid_cfg = runtime.join("config.yaml");
    let yaml = format!(
        "external-controller: 127.0.0.1:{port}\nsecret: helper-test-sec\nmode: rule\ntun:\n  enable: false\nproxies:\n  - {{name: p1, type: http, server: 127.0.0.1, port: 1}}\nrules:\n  - MATCH,DIRECT\n"
    );
    fs::write(&valid_cfg, &yaml).unwrap();
    let outside_cfg = outside.join("evil.yaml");
    fs::write(&outside_cfg, &yaml).unwrap();
    let symlink_cfg = runtime.join("link.yaml");
    symlink(&outside_cfg, &symlink_cfg).unwrap();

    let _daemon = Guard(
        Command::new(&helper_bin)
            .args(["--console", "--allowed-root"])
            .arg(&allowed)
            .arg("--core")
            .arg(&mihomo_bin)
            .arg("--socket")
            .arg(&sock)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn orbsi-helper"),
    );

    wait_for_ping(&sock);
    let ping = helper_ping_at(&sock).unwrap();
    assert_eq!(ping.version, HELPER_PROTOCOL_VERSION);
    assert!(!ping.core_running);

    // 1. Reject spoofed client PID (mismatching LOCAL_PEERPID)
    let spoof = helper_start_at(
        &sock,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: runtime.to_string_lossy().into_owned(),
            config_path: valid_cfg.to_string_lossy().into_owned(),
            client_pid: 1,
        },
    );
    assert!(spoof.is_err(), "spoofed PID must be rejected");

    // 2. Reject config outside allowed_root
    let escaped = helper_start_at(
        &sock,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: outside.to_string_lossy().into_owned(),
            config_path: outside_cfg.to_string_lossy().into_owned(),
            client_pid: std::process::id(),
        },
    );
    assert!(escaped.is_err(), "path outside allowed_root must be rejected");

    // 3. Reject symlink escape inside allowed_root
    let sym = helper_start_at(
        &sock,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: runtime.to_string_lossy().into_owned(),
            config_path: symlink_cfg.to_string_lossy().into_owned(),
            client_pid: std::process::id(),
        },
    );
    assert!(sym.is_err(), "symlink config must be rejected");

    // 3b. Reject malicious YAML attempting root-level config injection (ntp/0.0.0.0/tailscale)
    let evil_yaml_cfg = runtime.join("evil-keys.yaml");
    fs::write(
        &evil_yaml_cfg,
        format!("external-controller: 127.0.0.1:{port}\nsecret: helper-test-sec\nntp:\n  write-to-system: true\n"),
    )
    .unwrap();
    let evil_res = helper_start_at(
        &sock,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: runtime.to_string_lossy().into_owned(),
            config_path: evil_yaml_cfg.to_string_lossy().into_owned(),
            client_pid: std::process::id(),
        },
    );
    assert!(evil_res.is_err(), "malicious YAML keys must be rejected by helper");

    // 4. Valid start spawns real Mihomo, serves controller, and stops cleanly
    let core_pid = helper_start_at(
        &sock,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: runtime.to_string_lossy().into_owned(),
            config_path: valid_cfg.to_string_lossy().into_owned(),
            client_pid: std::process::id(),
        },
    )
    .expect("valid helper start should succeed");
    assert!(core_pid > 0);

    let live = helper_ping_at(&sock).unwrap();
    assert!(live.core_running);
    assert_eq!(live.core_pid, Some(core_pid));

    // Verify Mihomo controller answers /version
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
            .bearer_auth("helper-test-sec")
            .send()
            .await
            && resp.status().is_success() {
                ready = true;
                break;
            }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(ready, "mihomo controller did not answer /version");

    helper_stop_at(&sock).expect("helper stop should succeed");
    let stopped = helper_ping_at(&sock).unwrap();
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
        helper_start_at(&sock, &request).expect("verified Rust helper start");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(r) = client.get(format!("http://127.0.0.1:{port}/version"))
                .bearer_auth("helper-test-sec").send().await
                && let Ok(data) = r.json::<serde_json::Value>().await
                && data["engine"] == "orbsi-rust"
            {
                break;
            }
            assert!(Instant::now() < deadline, "Rust was not the running backend");
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        helper_stop_at(&sock).expect("stop Rust");
    } else {
        assert!(helper_start_at(&sock, &request).is_err(), "never fall back to Mihomo");
    }

    // 5. Real kqueue EVFILT_PROC NOTE_EXIT crash-teardown test:
    // Spawn a separate child process that calls POST /start with its own PID, then SIGKILL it.
    let py = r#"
import json, os, socket, sys, time
sock_path, home_dir, cfg_path = sys.argv[1], sys.argv[2], sys.argv[3]
body = json.dumps({"home_dir": home_dir, "config_path": cfg_path, "client_pid": os.getpid()}).encode()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock_path)
req = (f"POST /start HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
s.sendall(req)
resp = s.recv(4096)
s.close()
assert b'"ok":true' in resp, resp
print("STARTED", flush=True)
time.sleep(60)
"#;
    let mut fake_gui = Command::new("/usr/bin/python3")
        .args(["-c", py])
        .arg(&sock)
        .arg(&runtime)
        .arg(&valid_cfg)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn python fake gui");
    {
        use std::io::{BufRead, BufReader};
        let mut line = String::new();
        let mut reader = BufReader::new(fake_gui.stdout.take().unwrap());
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "STARTED");
    }
    assert!(helper_ping_at(&sock).unwrap().core_running);

    // Simulate hard GUI crash (SIGKILL)
    let _ = fake_gui.kill();
    let _ = fake_gui.wait();

    // kqueue watcher must tear down Mihomo automatically well within 3 seconds
    let crash_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < crash_deadline {
        if !helper_ping_at(&sock).unwrap().core_running {
            return;
        }
        std::thread::sleep(Duration::from_millis(60));
    }
    panic!("kqueue watcher failed to stop Mihomo after client SIGKILL");
}
