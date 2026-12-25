#![cfg(target_os = "macos")]
//! Isolated live subscription verification harness (manual, env-gated via `ORBSI_LIVE_SUB_URL`).
//! Uses `orbsi-helper --console` + real Mihomo v1.19.34 with `tun.enable: false` and an ephemeral
//! loopback `mixed-port`, so host routes, DNS, and existing proxy clients are NEVER modified.

use orbsi_core::{
    config::{AppPaths, ProxyMode},
    global_rules::DEFAULT_GLOBAL_RULES_YAML,
    helper_proto::HelperStartRequest,
    macos::{helper_ping_at, helper_start_at, helper_stop_at},
    mihomo::ProxyEngine,
    parser::{
        AiOutletConfig, RuntimeConfigOptions, build_runtime_config, is_info_placeholder_node,
        pick_default_node,
    },
    providers::{self, LocalFiles, ResolveMode},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ephemeral_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn find_binaries() -> (PathBuf, PathBuf) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mihomo = root.join("target/apps/Orbsi.app/Contents/Resources/core/mihomo");
    assert!(mihomo.is_file(), "missing {}", mihomo.display());
    let helper = [
        root.join("target/apps/Orbsi.app/Contents/Resources/core/orbsi-helper"),
        root.join("target/debug/orbsi-helper"),
    ]
    .into_iter()
    .find(|p| p.is_file())
    .expect("missing orbsi-helper binary");
    (helper, mihomo)
}

fn socks5_udp_associate(port: u16) -> (TcpStream, u16) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream.write_all(&[5, 1, 0]).unwrap();
    let mut auth = [0; 2];
    stream.read_exact(&mut auth).unwrap();
    assert_eq!(auth, [5, 0]);
    stream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    (stream, u16::from_be_bytes([reply[8], reply[9]]))
}

fn check_udp_decision(relay: u16, log: &Path, host: &str, port: u16, expected_substr: &str) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut packet = vec![0, 0, 0, 3, host.len() as u8];
    packet.extend(host.as_bytes());
    packet.extend(port.to_be_bytes());
    packet.extend(b"quic-probe");
    let start = fs::metadata(log).map(|m| m.len() as usize).unwrap_or(0);
    socket.send_to(&packet, ("127.0.0.1", relay)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    let target = format!("--> {host}:{port} ");
    loop {
        let output = fs::read(log).unwrap_or_default();
        let lines = String::from_utf8_lossy(&output[start.min(output.len())..]);
        if let Some(line) = lines
            .lines()
            .find(|l| l.contains("[UDP]") && l.contains(&target) && l.contains(" using "))
        {
            assert!(
                line.contains(expected_substr),
                "unexpected UDP route for {host}:{port}: {line}"
            );
            eprintln!("[UDP] {host}:{port} => OK ({expected_substr})");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timeout waiting for UDP log of {target}; tail:\n{lines}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Manual live subscription check; requires ORBSI_LIVE_SUB_URL env var"]
async fn live_subscription_isolated_verification() {
    let Ok(sub_url) = std::env::var("ORBSI_LIVE_SUB_URL") else {
        eprintln!("ORBSI_LIVE_SUB_URL not set; skipping");
        return;
    };
    let (helper_bin, mihomo_bin) = find_binaries();

    let tmp = tempfile::Builder::new()
        .prefix("orbsi-live-")
        .tempdir_in("/tmp")
        .unwrap();
    let data_root = tmp.path().join("data");
    let runtime = data_root.join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let paths = AppPaths::from_root(data_root.clone()).unwrap();
    let engine = ProxyEngine::new(paths);

    // 1. Fetch subscription using Orbsi's exact default UA
    let fetched = engine
        .fetch_subscription_url_with_ua(&sub_url, None)
        .await
        .expect("fetch subscription");
    eprintln!(
        "[1] Fetched subscription: {} bytes, suggested_name={:?}, interval_h={:?}, total={:?}, upload={:?}, download={:?}, expire={:?}",
        fetched.content.len(),
        fetched.suggested_name,
        fetched.info.interval_hours,
        fetched.info.total,
        fetched.info.upload,
        fetched.info.download,
        fetched.info.expire,
    );

    // Inspect whether raw YAML had its own dns block
    let raw_has_dns = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&fetched.content)
        .ok()
        .and_then(|v| v.get("dns").cloned())
        .is_some();
    eprintln!("[1] Raw subscription contains dns block: {raw_has_dns}");

    // 2. Parse + expand providers using Orbsi's exact import pipeline
    let resolved = providers::resolve(
        &fetched.content,
        None,
        LocalFiles::None,
        ResolveMode::Import,
        orbsi_core::config::now_epoch_secs(),
    )
    .await
    .expect("resolve subscription");
    let parsed = resolved.parsed;
    let mut proto_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut info_nodes = 0usize;
    for n in &parsed.nodes {
        *proto_counts.entry(n.protocol.clone()).or_default() += 1;
        if is_info_placeholder_node(&n.name) {
            info_nodes += 1;
        }
    }
    let default_node = pick_default_node(&parsed.nodes);
    eprintln!(
        "[2] Parsed {} nodes (info_placeholders={info_nodes}), primary_group={:?}, default_node={:?}, protocols={proto_counts:?}",
        parsed.nodes.len(),
        parsed.primary_group,
        default_node,
    );

    // 3. Build Orbsi's EXACT macOS TUN runtime config & validate with real `mihomo -t`
    let control_port = ephemeral_port();
    let control = format!("127.0.0.1:{control_port}");
    let secret = "live-verify-secret";
    let mut built_default = None;
    for override_dns in [false, true] {
        let built = build_runtime_config(
            &parsed.normalized_yaml,
            &RuntimeConfigOptions {
                controller_addr: control.clone(),
                controller_secret: secret.into(),
                mode: ProxyMode::Rule,
                override_dns,
                ipv6: false,
                tun_enable: true,
                selected_node: default_node.clone(),
                global_rules_yaml: Some(DEFAULT_GLOBAL_RULES_YAML.to_string()),
                ai_outlet: None,
            },
        )
        .expect("build runtime config");
        let cfg_check = tmp.path().join(format!("check_{override_dns}.yaml"));
        fs::write(&cfg_check, &built.yaml).unwrap();
        let out = Command::new(&mihomo_bin)
            .args(["-t", "-d"])
            .arg(&runtime)
            .arg("-f")
            .arg(&cfg_check)
            .output()
            .expect("mihomo -t");
        assert!(
            out.status.success(),
            "mihomo -t failed (override_dns={override_dns}): {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
        eprintln!(
            "[3] mihomo -t PASSED (override_dns={override_dns}): tun.auto-route={}, tun.dns-mode={}, tun.stack={}, dns.enhanced-mode={}, dns.respect-rules={}, dns.nameserver={:?}, sniffer.enable={}",
            doc["tun"]["auto-route"],
            doc["tun"]["dns-mode"],
            doc["tun"]["stack"],
            doc["dns"]["enhanced-mode"],
            doc["dns"]["respect-rules"],
            doc["dns"]["nameserver"],
            doc["sniffer"]["enable"],
        );
        if !override_dns {
            built_default = Some(built);
        }
    }
    let built = built_default.unwrap();

    // 4. Launch isolated Mihomo via real orbsi-helper (--console, temp socket, tun=false + loopback mixed-port)
    built.prepare_home(&runtime).unwrap();
    let mixed_port = ephemeral_port();
    let mut live_doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    live_doc["tun"]["enable"] = json!(false);
    live_doc["mixed-port"] = json!(mixed_port);
    live_doc["log-level"] = json!("info");
    let runtime_cfg = runtime.join("config.yaml");
    fs::write(&runtime_cfg, serde_json::to_vec(&live_doc).unwrap()).unwrap();
    let log_path = runtime.join("mihomo.log");
    fs::write(&log_path, b"").unwrap();

    let sock = tmp.path().join("h.sock");
    let _helper = Guard(
        Command::new(&helper_bin)
            .args(["--console", "--allowed-root"])
            .arg(&data_root)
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
    let sock_deadline = Instant::now() + Duration::from_secs(5);
    while helper_ping_at(&sock).is_err() {
        assert!(Instant::now() < sock_deadline, "helper socket timeout");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let core_pid = helper_start_at(
        &sock,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: runtime.to_string_lossy().into_owned(),
            config_path: runtime_cfg.to_string_lossy().into_owned(),
            client_pid: std::process::id(),
        },
    )
    .expect("helper start mihomo");
    eprintln!("[4] Started real Mihomo via orbsi-helper (pid={core_pid}, loopback mixed-port={mixed_port})");

    let ctrl_http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(6))
        .build()
        .unwrap();

    // Wait for controller + 14/14 offline MRS providers
    let ready_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(resp) = ctrl_http
            .get(format!("http://{control}/providers/rules"))
            .bearer_auth(secret)
            .send()
            .await
            && let Ok(body) = resp.json::<Value>().await
                && let Some(provs) = body["providers"].as_object() {
                    let loaded = provs
                        .values()
                        .filter(|p| p["ruleCount"].as_u64().unwrap_or(0) > 0)
                        .count();
                    if provs.len() >= 14 && loaded == provs.len() {
                        eprintln!("[4] All {loaded}/{} rule-providers ready!", provs.len());
                        break;
                    }
                }
        assert!(Instant::now() < ready_deadline, "mihomo failed to become ready");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    // 5. Probe real node latencies
    let mut ok_nodes: Vec<(String, String, u32)> = Vec::new();
    let mut timed_out = 0usize;
    let mut failed = 0usize;
    for node in &parsed.nodes {
        if is_info_placeholder_node(&node.name) {
            continue;
        }
        let enc: String = url::form_urlencoded::byte_serialize(node.name.as_bytes()).collect();
        // Path-segment encoding
        let seg = node
            .name
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                other => format!("%{other:02X}"),
            })
            .collect::<String>();
        let _ = enc;
        let url = format!(
            "http://{control}/proxies/{seg}/delay?url=https://www.gstatic.com/generate_204&timeout=4500"
        );
        match ctrl_http
            .get(&url)
            .bearer_auth(secret)
            .timeout(Duration::from_millis(5300))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                if let Some(ms) = r.json::<Value>().await.ok().and_then(|v| v["delay"].as_u64())
                    && ms > 0 {
                        ok_nodes.push((node.name.clone(), node.region_code.clone(), ms as u32));
                        continue;
                    }
                failed += 1;
            }
            Ok(r) if r.status().as_u16() == 504 => timed_out += 1,
            Err(e) if e.is_timeout() => timed_out += 1,
            _ => failed += 1,
        }
    }
    ok_nodes.sort_by_key(|(_, _, ms)| *ms);
    eprintln!(
        "[5] Real node latency probe: ok={}, timed_out={}, failed={}",
        ok_nodes.len(),
        timed_out,
        failed
    );
    for (name, region, ms) in ok_nodes.iter().take(8) {
        eprintln!("    - [{region}] {name}: {ms} ms");
    }
    assert!(!ok_nodes.is_empty(), "no working nodes found in subscription");

    // Prefer fastest non-HK/TW node for Claude compatibility (Anthropic blocks HK/MO/CN)
    let claude_node = ok_nodes
        .iter()
        .find(|(_, r, _)| matches!(r.as_str(), "US" | "JP" | "SG" | "UK" | "DE" | "NL" | "CA" | "AU"))
        .or_else(|| ok_nodes.first())
        .unwrap()
        .0
        .clone();
    eprintln!("[6] Selecting best Claude-eligible node: {claude_node}");
    for grp in [built.primary_group.as_str(), "GLOBAL"] {
        let seg: String = grp
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                other => format!("%{other:02X}"),
            })
            .collect();
        ctrl_http
            .put(format!("http://{control}/proxies/{seg}"))
            .bearer_auth(secret)
            .json(&json!({ "name": claude_node }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    // 6. Test Mihomo internal DNS engine directly (domestic DIRECT vs overseas proxied TCP DNS)
    for domain in ["www.baidu.com", "claude.ai", "api.anthropic.com", "www.google.com"] {
        let resp: Value = ctrl_http
            .get(format!("http://{control}/dns/query?name={domain}&type=A"))
            .bearer_auth(secret)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let answers: Vec<String> = resp["Answer"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|a| a["data"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        eprintln!("[DNS] {domain} -> {answers:?}");
        assert!(!answers.is_empty(), "DNS resolution returned empty for {domain}");
    }

    // 7. Test REAL HTTPS traffic via loopback mixed-port & verify rule matching in Mihomo log!
    let proxy_http = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{mixed_port}")).unwrap())
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap();

    let targets: &[(&str, &str)] = &[
        ("https://www.baidu.com/", "DIRECT"),
        ("https://www.gstatic.com/generate_204", &claude_node),
        ("https://www.google.com/generate_204", &claude_node),
        ("https://api.anthropic.com/", &claude_node),
        ("https://claude.ai/", &claude_node),
        ("https://code.claude.com/", &claude_node),
        ("https://js.stripe.com/v3/", &claude_node),
        ("https://statsigapi.net/", &claude_node),
    ];

    for &(url, expected_outbound) in targets {
        let log_start = fs::metadata(&log_path).map(|m| m.len() as usize).unwrap_or(0);
        let res = proxy_http.get(url).send().await;
        let status = match res {
            Ok(r) => format!("HTTP {}", r.status().as_u16()),
            Err(e) => format!("ERR ({})", e.without_url()),
        };
        tokio::time::sleep(Duration::from_millis(80)).await;
        let raw = fs::read(&log_path).unwrap_or_default();
        let delta = String::from_utf8_lossy(&raw[log_start.min(raw.len())..]);
        let host = url::Url::parse(url).unwrap().host_str().unwrap().to_string();
        let route_line = delta
            .lines()
            .find(|l| l.contains(&host) && l.contains(" using "))
            .unwrap_or("(no match line)");
        eprintln!("[HTTPS] {url} => {status} | {route_line}");
        assert!(
            !status.starts_with("ERR"),
            "live HTTPS request failed for {url}: {status}"
        );
        assert!(
            route_line.contains(expected_outbound),
            "unexpected outbound for {url}: expected {expected_outbound}, got: {route_line}"
        );
    }

    // 8. Verify Claude/Stripe/Auth0 QUIC UDP/443 is strictly REJECTed (zero QUIC leak!)
    let (_assoc, relay) = socks5_udp_associate(mixed_port);
    check_udp_decision(relay, &log_path, "claude.ai", 443, "using REJECT");
    check_udp_decision(relay, &log_path, "code.claude.com", 443, "using REJECT");
    check_udp_decision(relay, &log_path, "js.stripe.com", 443, "using REJECT");
    check_udp_decision(relay, &log_path, "cdn.auth0.com", 443, "using REJECT");

    // 9. Clean teardown via orbsi-helper
    helper_stop_at(&sock).expect("helper stop");
    assert!(!helper_ping_at(&sock).unwrap().core_running);
    eprintln!("[9] Clean helper stop verified. Zero host routes or DNS touched.");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "Manual live dual-subscription check; requires ORBSI_LIVE_DAILY_SUB_URL and ORBSI_LIVE_AI_SUB_URL"]
async fn live_dual_subscription_daily_and_ai_isolated() {
    let (Ok(daily_url), Ok(ai_url)) = (
        std::env::var("ORBSI_LIVE_DAILY_SUB_URL"),
        std::env::var("ORBSI_LIVE_AI_SUB_URL"),
    ) else {
        eprintln!("ORBSI_LIVE_DAILY_SUB_URL / ORBSI_LIVE_AI_SUB_URL not set; skipping");
        return;
    };
    let (helper_bin, mihomo_bin) = find_binaries();

    let tmp = tempfile::Builder::new()
        .prefix("orbsi-dual-")
        .tempdir_in("/tmp")
        .unwrap();
    let data_root = tmp.path().join("data");
    let runtime = data_root.join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let paths = AppPaths::from_root(data_root.clone()).unwrap();
    let engine = ProxyEngine::new(paths);

    // 1. Fetch & parse BOTH subscriptions
    let daily_fetched = engine
        .fetch_subscription_url_with_ua(&daily_url, None)
        .await
        .expect("fetch daily subscription");
    let ai_fetched = engine
        .fetch_subscription_url_with_ua(&ai_url, None)
        .await
        .expect("fetch AI subscription");
    let daily_parsed = providers::resolve(
        &daily_fetched.content,
        None,
        LocalFiles::None,
        ResolveMode::Import,
        orbsi_core::config::now_epoch_secs(),
    )
    .await
    .expect("resolve daily")
    .parsed;
    let ai_parsed = providers::resolve(
        &ai_fetched.content,
        None,
        LocalFiles::None,
        ResolveMode::Import,
        orbsi_core::config::now_epoch_secs(),
    )
    .await
    .expect("resolve AI")
    .parsed;

    let daily_default = pick_default_node(&daily_parsed.nodes).expect("daily node");
    let ai_default = pick_default_node(&ai_parsed.nodes).expect("ai node");
    eprintln!(
        "[1] Daily sub: {} bytes, {} nodes (default={:?}, primary_group={:?}, interval_h={:?})",
        daily_fetched.content.len(),
        daily_parsed.nodes.len(),
        daily_default,
        daily_parsed.primary_group,
        daily_fetched.info.interval_hours
    );
    eprintln!(
        "[1] AI sub:    {} bytes, {} nodes (default={:?}, primary_group={:?}, interval_h={:?})",
        ai_fetched.content.len(),
        ai_parsed.nodes.len(),
        ai_default,
        ai_parsed.primary_group,
        ai_fetched.info.interval_hours
    );

    // 2. Build merged macOS TUN config & validate with real `mihomo -t`
    let control_port = ephemeral_port();
    let control = format!("127.0.0.1:{control_port}");
    let secret = "dual-live-secret";
    let mut built_default = None;
    for override_dns in [false, true] {
        let built = build_runtime_config(
            &daily_parsed.normalized_yaml,
            &RuntimeConfigOptions {
                controller_addr: control.clone(),
                controller_secret: secret.into(),
                mode: ProxyMode::Rule,
                override_dns,
                ipv6: false,
                tun_enable: true,
                selected_node: Some(daily_default.clone()),
                global_rules_yaml: Some(DEFAULT_GLOBAL_RULES_YAML.into()),
                ai_outlet: Some(AiOutletConfig {
                    raw_yaml: ai_parsed.normalized_yaml.clone(),
                    selected_node: Some(ai_default.clone()),
                    distinct_profile: true,
                }),
            },
        )
        .expect("build dual runtime config");
        let cfg_check = tmp.path().join(format!("dual_check_{override_dns}.yaml"));
        fs::write(&cfg_check, &built.yaml).unwrap();
        let out = Command::new(&mihomo_bin)
            .args(["-t", "-d"])
            .arg(&runtime)
            .arg("-f")
            .arg(&cfg_check)
            .output()
            .expect("mihomo -t");
        assert!(
            out.status.success(),
            "mihomo -t failed (override_dns={override_dns}): {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        eprintln!(
            "[2] mihomo -t PASSED (override_dns={override_dns}): primary_group={}, ai_group={:?}, ai_initial={:?}",
            built.primary_group, built.ai_group, built.ai_initial_node
        );
        if !override_dns {
            built_default = Some(built);
        }
    }

    let built = built_default.unwrap();
    let ai_group = built.ai_group.clone().expect("ai_group must exist");
    built.prepare_home(&runtime).unwrap();

    // 3. Patch ONLY tun.enable=false + ephemeral loopback mixed-port + info log
    let mixed_port = ephemeral_port();
    let mut doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    doc["tun"]["enable"] = serde_yaml_ng::Value::Bool(false);
    doc["mixed-port"] = serde_yaml_ng::Value::Number(mixed_port.into());
    doc["log-level"] = serde_yaml_ng::Value::String("info".into());
    let cfg_path = runtime.join("config.yaml");
    let log_path = runtime.join("mihomo.log");
    fs::write(&cfg_path, serde_yaml_ng::to_string(&doc).unwrap()).unwrap();

    // 4. Launch isolated orbsi-helper --console + real Mihomo
    let sock = tmp.path().join("helper.sock");
    let _helper = Guard(
        Command::new(&helper_bin)
            .args(["--console", "--socket"])
            .arg(&sock)
            .arg("--core")
            .arg(&mihomo_bin)
            .arg("--allowed-root")
            .arg(&data_root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn helper"),
    );
    let wait_sock = Instant::now() + Duration::from_secs(5);
    while helper_ping_at(&sock).is_err() {
        assert!(Instant::now() < wait_sock, "helper socket timeout");
        std::thread::sleep(Duration::from_millis(50));
    }
    helper_start_at(
        &sock,
        &HelperStartRequest {
            rust_engine: false,
            home_dir: runtime.to_string_lossy().into_owned(),
            config_path: cfg_path.to_string_lossy().into_owned(),
            client_pid: std::process::id(),
        },
    )
    .expect("helper start");

    let ctrl_http = reqwest::Client::builder().no_proxy().build().unwrap();
    let ready_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(r) = ctrl_http
            .get(format!("http://{control}/providers/rules"))
            .bearer_auth(secret)
            .send()
            .await
            && r.status().is_success()
            && let Ok(body) = r.json::<Value>().await
            && let Some(provs) = body["providers"].as_object()
        {
            let loaded = provs
                .values()
                .filter(|v| v["ruleCount"].as_u64().unwrap_or(0) > 0)
                .count();
            if loaded >= 14 {
                eprintln!("[4] Mihomo controller & {loaded}/{} rule-providers ready", provs.len());
                break;
            }
        }
        assert!(Instant::now() < ready_deadline, "mihomo controller/providers timeout");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let encode_seg = |s: &str| -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                other => format!("%{other:02X}"),
            })
            .collect()
    };

    // 5. Probe delays on BOTH daily nodes and AI nodes via live Mihomo controller
    let mut live_daily: Vec<(String, u64)> = Vec::new();
    for node in &daily_parsed.nodes {
        let seg = encode_seg(&node.name);
        let url = format!(
            "http://{control}/proxies/{seg}/delay?timeout=5000&url=https://www.gstatic.com/generate_204"
        );
        if let Ok(r) = ctrl_http.get(&url).bearer_auth(secret).send().await
            && r.status().is_success()
            && let Ok(v) = r.json::<Value>().await
            && let Some(ms) = v["delay"].as_u64()
        {
            live_daily.push((node.name.clone(), ms));
        }
    }
    let mut live_ai: Vec<(String, String, u64)> = Vec::new();
    for node in &ai_parsed.nodes {
        let rt_name = built
            .ai_node_map
            .get(&node.name)
            .cloned()
            .unwrap_or_else(|| node.name.clone());
        let seg = encode_seg(&rt_name);
        let url = format!(
            "http://{control}/proxies/{seg}/delay?timeout=5000&url=https://www.gstatic.com/generate_204"
        );
        if let Ok(r) = ctrl_http.get(&url).bearer_auth(secret).send().await
            && r.status().is_success()
            && let Ok(v) = r.json::<Value>().await
            && let Some(ms) = v["delay"].as_u64()
        {
            live_ai.push((node.name.clone(), rt_name, ms));
        }
    }
    live_daily.sort_by_key(|x| x.1);
    live_ai.sort_by_key(|x| x.2);
    eprintln!("[5] Daily alive ({}/{}): {:?}", live_daily.len(), daily_parsed.nodes.len(), live_daily);
    eprintln!("[5] AI alive    ({}/{}): {:?}", live_ai.len(), ai_parsed.nodes.len(), live_ai);
    assert!(!live_daily.is_empty(), "daily subscription has no reachable nodes");
    assert!(!live_ai.is_empty(), "AI subscription has no reachable nodes");

    let chosen_daily = live_daily[0].0.clone();
    let chosen_ai_1 = live_ai[0].1.clone();
    ctrl_http
        .put(format!("http://{control}/proxies/{}", encode_seg(&built.primary_group)))
        .bearer_auth(secret)
        .json(&json!({ "name": chosen_daily }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    ctrl_http
        .put(format!("http://{control}/proxies/{}", encode_seg(&ai_group)))
        .bearer_auth(secret)
        .json(&json!({ "name": chosen_ai_1 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 6. Verify REAL split HTTPS traffic: CN -> DIRECT, Google -> Daily, Claude/Stripe/Gemini -> AI!
    let proxy_http = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{mixed_port}")).unwrap())
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap();

    let targets: &[(&str, &str)] = &[
        ("https://www.baidu.com/", "DIRECT"),
        ("https://www.gstatic.com/generate_204", &chosen_daily),
        ("https://www.google.com/generate_204", &chosen_daily),
        ("https://api.anthropic.com/", &chosen_ai_1),
        ("https://claude.ai/", &chosen_ai_1),
        ("https://code.claude.com/", &chosen_ai_1),
        ("https://js.stripe.com/v3/", &chosen_ai_1),
        ("https://statsigapi.net/", &chosen_ai_1),
        ("https://gemini.google.com/", &chosen_ai_1),
    ];

    for &(url, expected_outbound) in targets {
        let log_start = fs::metadata(&log_path).map(|m| m.len() as usize).unwrap_or(0);
        let res = proxy_http.get(url).send().await;
        let status = match res {
            Ok(r) => format!("HTTP {}", r.status().as_u16()),
            Err(e) => format!("ERR ({})", e.without_url()),
        };
        tokio::time::sleep(Duration::from_millis(80)).await;
        let raw = fs::read(&log_path).unwrap_or_default();
        let delta = String::from_utf8_lossy(&raw[log_start.min(raw.len())..]);
        let host = url::Url::parse(url).unwrap().host_str().unwrap().to_string();
        let route_line = delta
            .lines()
            .find(|l| l.contains(&host) && l.contains(" using "))
            .unwrap_or("(no match line)");
        eprintln!("[DUAL-HTTPS] {url} => {status} | {route_line}");
        assert!(!status.starts_with("ERR"), "live HTTPS failed for {url}: {status}");
        assert!(
            route_line.contains(expected_outbound),
            "expected outbound {expected_outbound} for {url}, got: {route_line}"
        );
    }

    // 7. Hot-switch AI group ONLY to second AI node and verify daily stays untouched!
    if live_ai.len() >= 2 {
        let chosen_ai_2 = live_ai[1].1.clone();
        ctrl_http
            .put(format!("http://{control}/proxies/{}", encode_seg(&ai_group)))
            .bearer_auth(secret)
            .json(&json!({ "name": chosen_ai_2 }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        // Use a fresh client so HTTP keep-alive pool doesn't reuse the old TCP tunnel
        let fresh_http = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{mixed_port}")).unwrap())
            .timeout(Duration::from_secs(12))
            .build()
            .unwrap();
        for &(url, expected) in &[
            ("https://claude.ai/", chosen_ai_2.as_str()),
            ("https://www.google.com/generate_204", chosen_daily.as_str()),
        ] {
            let log_start = fs::metadata(&log_path).map(|m| m.len() as usize).unwrap_or(0);
            let res = fresh_http.get(url).send().await.expect("hot-switch request");
            let code = res.status().as_u16();
            tokio::time::sleep(Duration::from_millis(80)).await;
            let raw = fs::read(&log_path).unwrap_or_default();
            let delta = String::from_utf8_lossy(&raw[log_start.min(raw.len())..]);
            let host = url::Url::parse(url).unwrap().host_str().unwrap().to_string();
            let route_line = delta
                .lines()
                .find(|l| l.contains(&host) && l.contains(" using "))
                .unwrap_or("(no match line)");
            eprintln!("[HOT-SWITCH] {url} => HTTP {code} | {route_line}");
            assert!(
                route_line.contains(expected),
                "after AI hot-switch, expected {expected} for {url}, got: {route_line}"
            );
        }
    }

    // 8. Verify QUIC UDP/443 REJECT still holds in dual-outlet mode
    let (_assoc, relay) = socks5_udp_associate(mixed_port);
    check_udp_decision(relay, &log_path, "claude.ai", 443, "using REJECT");
    check_udp_decision(relay, &log_path, "js.stripe.com", 443, "using REJECT");
    check_udp_decision(relay, &log_path, "cdn.auth0.com", 443, "using REJECT");

    // 9. Clean teardown
    helper_stop_at(&sock).expect("helper stop");
    assert!(!helper_ping_at(&sock).unwrap().core_running);
    eprintln!("[9] Dual-subscription isolated verification PASSED cleanly.");
}
