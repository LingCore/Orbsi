//! Real, isolated routing regression. No TUN, system routes, subscription or external DNS.
use orbsi_core::{
    config::ProxyMode,
    global_rules::DEFAULT_GLOBAL_RULES_YAML,
    parser::{RuntimeConfigOptions, build_runtime_config},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

struct Core(Child);
impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

// Resolve A records to a local UDP sink, except `unlisted-cn-bank.example.com` which resolves to
// a real Mainland China IP (`114.114.114.114`) so tests can verify `RULE-SET,cn_ip,DIRECT` works
// for unlisted domestic `.com` domains (requires `cn_ip` WITHOUT `no-resolve`).
async fn local_dns() -> String {
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = dns.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, peer)) = dns.recv_from(&mut buf).await {
            if n < 17 {
                continue;
            }
            let Some(end) = buf[12..n - 4].iter().position(|&b| b == 0) else {
                continue;
            };
            let end = end + 13;
            let qname = decode_dns_qname(&buf[12..end]);
            let a = buf[end..end + 2] == [0, 1];
            let mut response = buf[..end + 4].to_vec();
            response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, a as u8, 0, 0, 0, 0]);
            if a {
                let ip: [u8; 4] = if qname.eq_ignore_ascii_case("unlisted-cn-bank.example.com") {
                    [114, 114, 114, 114]
                } else {
                    [127, 0, 0, 1]
                };
                response.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, ip[0], ip[1], ip[2], ip[3]]);
            }
            let _ = dns.send_to(&response, peer).await;
        }
    });
    format!("udp://{addr}")
}

fn decode_dns_qname(raw: &[u8]) -> String {
    let mut labels = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let len = raw[i] as usize;
        if len == 0 || i + 1 + len > raw.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&raw[i + 1..i + 1 + len]).into_owned());
        i += 1 + len;
    }
    labels.join(".")
}

fn associate(port: u16) -> (TcpStream, u16) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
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

// A TCP-only node must still carry ordinary requests. Act as a local HTTP proxy
// and check the CONNECT destination, then return a response over that same tunnel.
async fn check_tcp(
    mixed: u16,
    upstream: &tokio::net::TcpListener,
    http: &reqwest::Client,
    control: &str,
) {
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", mixed))
        .await
        .unwrap();
    client
        .write_all(b"CONNECT api.openai.com:18443 HTTP/1.1\r\nHost: api.openai.com:18443\r\n\r\n")
        .await
        .unwrap();
    let (server, _) = upstream.accept().await.unwrap();
    let mut server = BufReader::new(server);
    let mut first = String::new();
    server.read_line(&mut first).await.unwrap();
    assert!(
        first.starts_with("CONNECT api.openai.com:18443 "),
        "{first}"
    );
    server
        .get_mut()
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nverified\n")
        .await
        .unwrap();
    let mut lines = BufReader::new(client).lines();
    assert!(lines.next_line().await.unwrap().unwrap().contains(" 200 "));
    while !lines.next_line().await.unwrap().unwrap().is_empty() {}
    assert_eq!(
        lines.next_line().await.unwrap().as_deref(),
        Some("verified")
    );
    // Verify live Mihomo /connections trace schema while tunnel is open.
    let raw_conns = http
        .get(format!("http://{control}/connections"))
        .bearer_auth("test")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    let traces = orbsi_core::mihomo::parse_connections_json(&raw_conns, 20).unwrap();
    let hit = traces
        .iter()
        .find(|t| t.target == "api.openai.com:18443")
        .unwrap_or_else(|| panic!("expected api.openai.com:18443 in live traces: {traces:?}"));
    assert_eq!(hit.network, "TCP");
    assert!(!hit.is_direct && !hit.is_reject, "unexpected route: {hit:?}");
    assert!(!hit.rule.is_empty() && hit.rule != "—", "missing rule: {hit:?}");
    eprintln!(
        "TCP CONNECT -> {} ({} / {}), round trip + live /connections trace OK",
        hit.outbound, hit.network, hit.rule
    );
}

// A synthesized TLS ClientHello lets the loopback node verify both the actual
// CONNECT target and the untouched SNI. No external TLS or DNS service is used.
fn client_hello(host: &str) -> Vec<u8> {
    let n = u8::try_from(host.len()).unwrap();
    let mut bytes = vec![22, 3, 1, 0, n + 56, 1, 0, 0, n + 52, 3, 3];
    bytes.extend([0; 32]); // random
    bytes.extend([0, 0, 2, 0xc0, 0x2f, 1, 0]); // session, cipher, compression
    bytes.extend([0, n + 9, 0, 0, 0, n + 5, 0, n + 3, 0, 0, n]);
    bytes.extend(host.as_bytes());
    bytes
}

async fn check_download_dials(mixed: u16, dns: u16, upstream: &tokio::net::TcpListener) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Allocate a real entry in the core's fake-ip map for a different name.
    let query = b"\x18\x37\x01\x00\x00\x01\0\0\0\0\0\0\x03old\x07example\x03net\0\0\x01\0\x01";
    socket.send_to(query, ("127.0.0.1", dns)).await.unwrap();
    let mut answer = [0; 512];
    let size = socket.recv(&mut answer).await.unwrap();
    let ip: [u8; 4] = answer[size - 4..size].try_into().unwrap();
    assert_eq!(&ip[..2], &[198, 18]);
    let reused = std::net::Ipv4Addr::from(ip).to_string();
    let edge = "objects.githubusercontent.com";
    for (destination, sni) in [
        (edge, edge),
        ("198.18.231.211", edge),
        (&reused, "media.githubusercontent.com"),
        (&reused, "other.example.net"),
        (&reused, "cloudflare-ech.com"),
    ] {
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", mixed))
            .await
            .unwrap();
        let connect =
            format!("CONNECT {destination}:443 HTTP/1.1\r\nHost: {destination}:443\r\n\r\n");
        client.write_all(connect.as_bytes()).await.unwrap();
        let hello = client_hello(sni);
        client.write_all(&hello).await.unwrap();
        let (server, _) = upstream.accept().await.unwrap();
        let mut server = BufReader::new(server);
        let mut first = String::new();
        server.read_line(&mut first).await.unwrap();
        let peer = first.split_whitespace().nth(1).unwrap();
        match sni {
            "other.example.net" => assert_eq!(peer, "other.example.net:443"),
            "cloudflare-ech.com" => assert_eq!(peer, "old.example.net:443"),
            _ => {
                let target: std::net::SocketAddr =
                    peer.parse().expect("expected an IP dial via proxy");
                assert_eq!(target.port(), 443);
                assert!(
                    matches!(target.ip(), std::net::IpAddr::V4(ip) if matches!(ip.octets(), [185,199,108..=111,133]))
                );
            }
        }
        loop {
            let mut line = String::new();
            assert_ne!(server.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        server
            .get_mut()
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let mut received = vec![0; hello.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, hello);
    }
}

fn probe(relay: u16, log: &Path, host: &str, port: u16, expected: &str) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut packet = vec![0, 0, 0, 3, host.len() as u8];
    packet.extend(host.as_bytes());
    packet.extend(port.to_be_bytes());
    packet.extend(host.as_bytes());
    let start = fs::metadata(log).unwrap().len() as usize;
    socket.send_to(&packet, ("127.0.0.1", relay)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let target = format!("--> {host}:{port} ");
    loop {
        let output = fs::read(log).unwrap();
        let lines = String::from_utf8_lossy(&output[start..]);
        if let Some(line) = lines
            .lines()
            .find(|l| l.contains("[UDP]") && l.contains(&target) && l.contains(" using "))
        {
            assert!(line.contains(&format!(" using {expected}")), "{line}");
            eprintln!("{host}:{port} -> {expected}");
            return socket;
        }
        assert!(
            Instant::now() < deadline,
            "missing decision for {target}: {lines}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn require_live_core() -> bool {
    std::env::var("ORBSI_REQUIRE_LIVE_CORE")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_rules_and_udp_across_live_selector_switches() {
    let binary = std::env::var_os("ORBSI_TEST_MIHOMO")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(if cfg!(target_os = "macos") {
                    "target/apps/Orbsi.app/Contents/Resources/core/mihomo"
                } else {
                    "core/mihomo.exe"
                })
        });
    if !binary.is_file() {
        if require_live_core() {
            panic!("ORBSI_REQUIRE_LIVE_CORE=1 but Mihomo binary missing at {}", binary.display());
        }
        eprintln!("Set ORBSI_TEST_MIHOMO to exercise the routing integration test");
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let dir = home.path();
    let direct = UdpSocket::bind("127.0.0.1:0").unwrap();
    let proxy = UdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    for socket in [&direct, &proxy] {
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
    }
    let dest = direct.local_addr().unwrap().port();
    let control = format!("127.0.0.1:{}", tcp_port());
    let mixed = tcp_port();
    let source = format!(
        r#"
proxies:
  - {{ name: tcp-only, type: http, server: 127.0.0.1, port: {} }}
  - {{ name: Orbsi, type: ss, server: 127.0.0.1, port: {}, cipher: aes-128-gcm, password: fixture, udp: true }}
proxy-groups:
  - {{ name: 'group,one', type: select, proxies: [tcp-only, Orbsi] }}
rule-providers:
  original: {{ type: inline, behavior: domain, payload: ['+.example.org'] }}
sub-rules:
  region: ['RULE-SET,original,DIRECT', 'MATCH,DIRECT']
rules: ['SUB-RULE,(NETWORK,TCP),region', 'MATCH,DIRECT']
"#,
        upstream.local_addr().unwrap().port(),
        proxy.local_addr().unwrap().port()
    );
    let built = build_runtime_config(
        &source,
        &RuntimeConfigOptions {
            controller_addr: control.clone(),
            controller_secret: "test".into(),
            mode: ProxyMode::Rule,
            tun_enable: true,
            ipv6: false,
            override_dns: false,
            selected_node: Some("tcp-only".into()),
            global_rules_yaml: Some(DEFAULT_GLOBAL_RULES_YAML.into()),
            ai_outlet: None,
        },
    )
    .unwrap();
    assert_eq!(built.primary_group, "Orbsi-2");
    let config = dir.join("config.yaml");
    for text in [&source, &built.yaml] {
        fs::write(&config, text).unwrap();
        let check = Command::new(&binary)
            .arg("-t")
            .arg("-d")
            .arg(dir)
            .arg("-f")
            .arg(&config)
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "{}{}",
            String::from_utf8_lossy(&check.stdout),
            String::from_utf8_lossy(&check.stderr)
        );
    }
    built.prepare_home(dir).unwrap();
    let mut cfg: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    assert!(
        cfg.get("sub-rules")
            .and_then(|s| s.get("region"))
            .is_none(),
        "stale subscription sub-rules must be stripped"
    );
    cfg["tun"] = json!({"enable":false});
    cfg["mixed-port"] = json!(mixed);
    cfg["log-level"] = json!("info");
    let dns_port = tcp_port();
    cfg["dns"] = json!({
        "enable":true, "use-hosts":false, "use-system-hosts":false, "ipv6":false,
        "enhanced-mode":"fake-ip", "fake-ip-range":"198.18.0.1/16",
        "listen":format!("127.0.0.1:{dns_port}"), "nameserver":[local_dns().await]
    });
    // Force remote failures, with both missing and corrupt caches. No external requests.
    for provider in cfg["rule-providers"].as_object_mut().unwrap().values_mut() {
        if provider.get("type").and_then(|v| v.as_str()) == Some("http") {
            provider["url"] = json!("http://127.0.0.1:1/unavailable");
            provider["proxy"] = json!("DIRECT");
        }
    }
    fs::create_dir_all(dir.join("ruleset")).unwrap();
    fs::write(dir.join("ruleset/ads.mrs"), b"truncated").unwrap();
    fs::write(&config, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let log = dir.join("core.log");
    let output = fs::File::create(&log).unwrap();
    let mut core = Core(
        Command::new(binary)
            .arg("-d")
            .arg(dir)
            .arg("-f")
            .arg(&config)
            .stdout(output.try_clone().unwrap())
            .stderr(Stdio::from(output))
            .spawn()
            .unwrap(),
    );
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if let Ok(res) = http
            .get(format!("http://{control}/providers/rules"))
            .bearer_auth("test")
            .send()
            .await
        {
            let body: Value = res.json().await.unwrap();
            let all = body["providers"].as_object().unwrap();
            let http_count = all
                .values()
                .filter(|p| p["vehicleType"].as_str() != Some("Inline"))
                .count();
            if http_count == 16
                && all
                    .values()
                    .all(|p| p["ruleCount"].as_u64().unwrap_or(0) > 0)
            {
                eprintln!("16/16 offline + {} inline providers ready", all.len() - http_count);
                break;
            }
        }
        assert!(
            core.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
            "{}",
            fs::read_to_string(&log).unwrap()
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    // Validate the actual bundled controller endpoint before checking the routes again.
    http.post(format!("http://{control}/cache/dns/flush"))
        .bearer_auth("test")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let (_association, relay) = associate(mixed);
    tokio::time::timeout(
        Duration::from_secs(4),
        check_tcp(mixed, &upstream, &http, &control),
    )
        .await
        .expect("TCP request did not traverse the selected node");
    tokio::time::timeout(
        Duration::from_secs(5),
        check_download_dials(mixed, dns_port, &upstream),
    )
    .await
    .expect("download handshake did not reach the selected node");
    let mut packet = [0; 2048];
    // Mihomo caches UDP associations by source address. Keep the ephemeral ports
    // allocated so a later probe always triggers its own routing decision.
    let mut senders = Vec::new();
    let mut check_udp = |relay, host: &str, port, expected: &str| {
        senders.push(probe(relay, &log, host, port, expected));
    };
    for node in ["tcp-only", "Orbsi", "tcp-only"] {
        http.put(format!("http://{control}/proxies/{}", built.primary_group))
            .bearer_auth("test")
            .json(&json!({"name":node}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let expected = if node == "Orbsi" {
            "Orbsi-2[Orbsi]"
        } else {
            "REJECT"
        };
        for (host, port) in [
            ("api.openai.com", dest),
            ("chatgpt.com", dest),
            ("google.cn", dest),
            ("api.anthropic.com", dest),
            ("unknown.example.org", dest),
        ] {
            check_udp(relay, host, port, expected);
            if node == "Orbsi" {
                let n = proxy.recv(&mut packet).unwrap();
                assert!(n > host.len());
            }
        }
        check_udp(relay, "api.openai.com", 443, "REJECT");
        check_udp(relay, "chatgpt.com", 443, "REJECT");
        check_udp(relay, "claude.ai", 443, "REJECT");
        check_udp(relay, "code.claude.com", 443, "REJECT");
        check_udp(relay, "aistudio.google.com", 443, "REJECT");
        check_udp(relay, "alkalimakersuite-pa.clients6.google.com", 443, "REJECT");
        check_udp(relay, "waa-pa.clients6.google.com", 443, "REJECT");
        check_udp(relay, "cloudcode-pa.googleapis.com", 443, "REJECT");
        check_udp(relay, "us-central1-aiplatform.googleapis.com", 443, "REJECT");
        check_udp(relay, "api.individual.githubcopilot.com", 443, "REJECT");
        check_udp(relay, "gemini.google.com", 443, "REJECT");
        check_udp(relay, "labs.google", 443, "REJECT");
        check_udp(relay, "google.cn", 443, "REJECT");
        check_udp(relay, "unknown.example.org", 443, "REJECT");
        check_udp(relay, "js.stripe.com", 443, "REJECT");
        check_udp(relay, "cdn.auth0.com", 443, "REJECT");
        check_udp(relay, "clerk.com", 443, "REJECT");
        check_udp(relay, "mask.icloud.com", 443, "REJECT");
        check_udp(relay, "ad.qq.com", dest, "REJECT");
        assert!(direct.recv(&mut packet).is_err(), "unexpected direct UDP");
        for host in [
            "audit.lan",
            "audit.local",
            "audit.ts.net",
            "msftconnecttest.com",
            "time.apple.com",
            "www.baidu.com",
            "www.icloud.com",
            "audit-openai.example.cn",
            "cdnchatgpt.com",
            "chatgptboke.com",
            "openai-hub.com",
            "openai.wf",
            "openailab.com",
        ] {
            check_udp(relay, host, dest, "DIRECT");
            let n = direct.recv(&mut packet).unwrap();
            assert_eq!(&packet[..n], host.as_bytes());
        }
        // Unlisted CN `.com` banking/gov domain resolving to a CN IP (`114.114.114.114`) must match
        // `RULE-SET,cn_ip,DIRECT` (no `no-resolve` trap!) instead of falling through to PROXY.
        check_udp(relay, "unlisted-cn-bank.example.com", dest, "DIRECT");
        // Domestic CN, iCloud, and LAN UDP/443 must stay DIRECT (never blocked by overseas QUIC rules).
        for host in ["audit.lan", "audit.ts.net", "www.baidu.com", "www.icloud.com"] {
            check_udp(relay, host, 443, "DIRECT");
        }
    }
    // Safe Global Mode: runs under `mode: rule` with LAN/Captive/NTP DIRECT + global QUIC UDP/443
    // REJECT + `MATCH,<primary_group>` + `MATCH,REJECT`, while also keeping `GLOBAL` pinned.
    let global_cfg = build_runtime_config(
        &source,
        &RuntimeConfigOptions {
            controller_addr: control.clone(),
            controller_secret: "test".into(),
            mode: ProxyMode::Global,
            tun_enable: true,
            ipv6: false,
            override_dns: false,
            selected_node: Some("Orbsi".into()),
            global_rules_yaml: Some(DEFAULT_GLOBAL_RULES_YAML.into()),
            ai_outlet: None,
        },
    )
    .unwrap();
    let mut rendered: Value = serde_yaml_ng::from_str(&global_cfg.yaml).unwrap();
    assert_eq!(rendered["mode"], "rule");
    rendered["tun"] = json!({"enable": false});
    rendered["mixed-port"] = json!(mixed);
    rendered["log-level"] = json!("info");
    rendered["dns"] = cfg["dns"].clone();
    for provider in rendered["rule-providers"].as_object_mut().unwrap().values_mut() {
        if provider.get("type").and_then(|v| v.as_str()) == Some("http") {
            provider["url"] = json!("http://127.0.0.1:1/unavailable");
            provider["proxy"] = json!("DIRECT");
        }
    }
    http.put(format!("http://{control}/configs?force=false"))
        .bearer_auth("test")
        .json(&json!({"payload": rendered.to_string()}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let global: Value = http
        .get(format!("http://{control}/proxies/GLOBAL"))
        .bearer_auth("test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(global["now"], "Orbsi");
    // Safe Global Mode keeps LAN & Captive portals DIRECT, blocks QUIC UDP/443, and proxies all
    // non-LAN traffic (including CN sites) cleanly through the pinned primary node.
    check_udp(relay, "audit.lan", 443, "DIRECT");
    check_udp(relay, "msftconnecttest.com", dest, "DIRECT");
    let n = direct.recv(&mut packet).unwrap();
    assert_eq!(&packet[..n], b"msftconnecttest.com");
    check_udp(relay, "aistudio.google.com", 443, "REJECT");
    check_udp(relay, "unknown.example.org", 443, "REJECT");
    check_udp(relay, "www.baidu.com", dest, "Orbsi-2[Orbsi]");
    assert!(proxy.recv(&mut packet).unwrap() > 0);
    check_udp(relay, "unknown.example.org", dest, "Orbsi-2[Orbsi]");
    assert!(proxy.recv(&mut packet).unwrap() > 0);
    assert!(
        direct.recv(&mut packet).is_err(),
        "UDP escaped on Safe Global reload"
    );

    // Subscription-bundled rules (`use_global_rules = false`): verify dangling `type: file`
    // RULE-SET is pruned cleanly, `GEOIP,!CN` rewrites to `NOT,((RULE-SET,orbsi_geoip_cn))`, and
    // subscription proxied rules still get automatic QUIC UDP/443 REJECT protection!
    let sub_source = format!(
        r#"
proxies:
  - {{name: Orbsi, type: ss, server: 127.0.0.1, port: {}, cipher: aes-128-gcm, password: fixture, udp: true}}
proxy-groups:
  - {{name: SubProxy, type: select, proxies: [Orbsi]}}
rule-providers:
  evil_file:
    type: file
    behavior: domain
    path: /etc/passwd
rules:
  - RULE-SET,evil_file,SubProxy
  - DOMAIN-SUFFIX,sub-overseas.example,SubProxy
  - GEOIP,!CN,SubProxy
  - MATCH,DIRECT
"#,
        proxy.local_addr().unwrap().port(),
    );
    let sub_cfg = build_runtime_config(
        &sub_source,
        &RuntimeConfigOptions {
            controller_addr: control.clone(),
            controller_secret: "test".into(),
            mode: ProxyMode::Rule,
            tun_enable: true,
            ipv6: false,
            override_dns: false,
            selected_node: Some("Orbsi".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .unwrap();
    let mut sub_rendered: Value = serde_yaml_ng::from_str(&sub_cfg.yaml).unwrap();
    sub_rendered["tun"] = json!({"enable": false});
    sub_rendered["mixed-port"] = json!(mixed);
    sub_rendered["log-level"] = json!("info");
    sub_rendered["dns"] = cfg["dns"].clone();
    for provider in sub_rendered["rule-providers"].as_object_mut().unwrap().values_mut() {
        if provider.get("type").and_then(|v| v.as_str()) == Some("http") {
            provider["url"] = json!("http://127.0.0.1:1/unavailable");
            provider["proxy"] = json!("DIRECT");
        }
    }
    http.put(format!("http://{control}/configs?force=false"))
        .bearer_auth("test")
        .json(&json!({"payload": sub_rendered.to_string()}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    check_udp(relay, "sub-overseas.example", 443, "REJECT");
    check_udp(relay, "unlisted-cn-bank.example.com", dest, "DIRECT");
    check_udp(relay, "unknown.example.org", dest, "SubProxy[Orbsi]");
    assert!(proxy.recv(&mut packet).unwrap() > 0);

    // Replace the node list in the running core. Keep the local DNS and mock
    // rule endpoints, with exactly the same disabled TUN and open SOCKS listener.
    use orbsi_core::providers::{self, LocalFiles, ResolveMode};
    let source_server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/source", source_server.local_addr().unwrap());
    let port = upstream.local_addr().unwrap().port();
    let serve = tokio::spawn(async move {
        let (mut socket, _) = source_server.accept().await.unwrap();
        let mut buf = [0; 1024];
        assert!(socket.read(&mut buf).await.unwrap() > 0);
        let body =
            format!("proxies: [{{name: remote, type: http, server: 127.0.0.1, port: {port}}}]");
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });
    fs::write(
        dir.join("extra.yaml"),
        "proxies: [{name: local, type: http, server: 127.0.0.1, port: 1}]",
    )
    .unwrap();
    let raw = format!(
        r#"
proxy-providers:
  feed: {{type: http, url: "{url}", interval: 60}}
  disk: {{type: file, path: extra.yaml, interval: 5}}
  embedded:
    type: inline
    payload: [{{name: datagrams, type: ss, server: 127.0.0.1, port: {}, cipher: aes-128-gcm, password: fixture, udp: true}}]
proxy-groups:
  - {{name: regions, type: select, use: [feed,disk,embedded]}}
"#,
        proxy.local_addr().unwrap().port()
    );
    let initial = providers::resolve(
        &raw,
        None,
        LocalFiles::Directory(dir),
        ResolveMode::Import,
        100,
    )
    .await
    .unwrap();
    serve.await.unwrap();
    fs::write(
        dir.join("extra.yaml"),
        "proxies: [{name: refreshed, type: http, server: 127.0.0.1, port: 1}]",
    )
    .unwrap();
    let refreshed = providers::resolve(
        &initial.saved,
        None,
        LocalFiles::Directory(dir),
        ResolveMode::Providers,
        105,
    )
    .await
    .unwrap();
    for (profile, disk) in [(initial, "local"), (refreshed, "refreshed")] {
        let built = build_runtime_config(
            &profile.parsed.normalized_yaml,
            &RuntimeConfigOptions {
                controller_addr: control.clone(),
                controller_secret: "test".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable: true,
                selected_node: Some("remote".into()),
                global_rules_yaml: Some(DEFAULT_GLOBAL_RULES_YAML.into()),
                ai_outlet: None,
            },
        )
        .unwrap();
        let mut fresh: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
        for k in ["tun", "mixed-port", "dns", "log-level", "rule-providers"] {
            fresh[k] = cfg[k].clone();
        }
        http.put(format!("http://{control}/configs?force=false"))
            .bearer_auth("test")
            .json(&json!({"payload":fresh.to_string()}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let group: Value = http
            .get(format!("http://{control}/proxies/Orbsi"))
            .bearer_auth("test")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(group["all"], json!(["remote", disk, "datagrams"]));
        assert_eq!(group["now"], "remote");
        let global: Value = http
            .get(format!("http://{control}/proxies/GLOBAL"))
            .bearer_auth("test")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(global["now"], "remote");
        check_udp(relay, "chatgpt.com", 443, "REJECT");
        tokio::time::timeout(
            Duration::from_secs(4),
            check_tcp(mixed, &upstream, &http, &control),
        )
            .await
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            check_provider_delay(&http, &control, &upstream),
        )
        .await
        .unwrap();
        for group in ["Orbsi", "GLOBAL"] {
            http.put(format!("http://{control}/proxies/{group}"))
                .bearer_auth("test")
                .json(&json!({"name":"datagrams"}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }
        check_udp(relay, "api.openai.com", dest, "Orbsi[datagrams]");
        assert!(proxy.recv(&mut packet).unwrap() > 0);
        eprintln!("Provider reload: {disk}, TCP, delay, switch and UDP verified");
    }
}

async fn check_provider_delay(
    http: &reqwest::Client,
    control: &str,
    upstream: &tokio::net::TcpListener,
) {
    let req = http
        .get(format!("http://{control}/proxies/remote/delay"))
        .query(&[
            ("url", "http://probe.example.org:18443/ping"),
            ("timeout", "3000"),
        ])
        .bearer_auth("test")
        .send();
    let serve = async {
        let (socket, _) = upstream.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        for prefix in ["CONNECT probe.example.org:18443 ", "HEAD /ping "] {
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert!(line.starts_with(prefix), "{line}");
            while line != "\r\n" {
                line.clear();
                assert!(socket.read_line(&mut line).await.unwrap() > 0);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            let response = if prefix.starts_with("CONNECT") {
                "HTTP/1.1 200 Connection Established\r\n\r\n"
            } else {
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
            };
            socket
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        }
    };
    let (result, _) = tokio::join!(req, serve);
    let result: Value = result
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(result["delay"].as_u64().unwrap() > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_hot_reload_user_rules_local_port_and_connection_close() {
    use orbsi_core::{
        config::{UserRule, UserRuleAction, UserRuleKind},
        parser::{RuntimePolicyOverrides, build_runtime_config_with_policy},
    };
    let binary = std::env::var_os("ORBSI_TEST_MIHOMO")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(if cfg!(target_os = "macos") {
                    "target/apps/Orbsi.app/Contents/Resources/core/mihomo"
                } else {
                    "core/mihomo.exe"
                })
        });
    if !binary.is_file() {
        if require_live_core() {
            panic!("ORBSI_REQUIRE_LIVE_CORE=1 but Mihomo binary missing at {}", binary.display());
        }
        eprintln!("Set ORBSI_TEST_MIHOMO to exercise live hot-reload routing test");
        return;
    }

    let home = tempfile::tempdir().unwrap();
    let dir = home.path();
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = format!("127.0.0.1:{}", tcp_port());
    let mixed = tcp_port();
    let dns_port = tcp_port();
    let local_dns_addr = local_dns().await;
    let source = format!(
        r#"
proxies:
  - {{ name: node-a, type: http, server: 127.0.0.1, port: {} }}
proxy-groups:
  - {{ name: Orbsi, type: select, proxies: [node-a] }}
"#,
        upstream.local_addr().unwrap().port()
    );

    let build_cfg = |user_rules: Vec<UserRule>| -> Value {
        let built = build_runtime_config_with_policy(
            &source,
            &RuntimeConfigOptions {
                controller_addr: control.clone(),
                controller_secret: "test".into(),
                mode: ProxyMode::Rule,
                tun_enable: true,
                ipv6: false,
                override_dns: false,
                selected_node: Some("node-a".into()),
                global_rules_yaml: Some(DEFAULT_GLOBAL_RULES_YAML.into()),
                ai_outlet: None,
            },
            &RuntimePolicyOverrides {
                block_ads: true,
                claude_us_only: false,
                local_proxy_port: Some(mixed),
                allow_lan: false,
                user_rules,
            },
        )
        .unwrap();
        built.prepare_home(dir).unwrap();
        let mut cfg: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
        assert_eq!(cfg["find-process-mode"], json!("off"));
        assert_eq!(cfg["mixed-port"], json!(mixed));
        assert_eq!(cfg["bind-address"], json!("127.0.0.1"));
        cfg["tun"] = json!({"enable": false});
        cfg["log-level"] = json!("info");
        cfg["dns"] = json!({
            "enable": true, "use-hosts": false, "use-system-hosts": false, "ipv6": false,
            "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
            "listen": format!("127.0.0.1:{dns_port}"), "nameserver": [local_dns_addr.clone()]
        });
        for provider in cfg["rule-providers"].as_object_mut().unwrap().values_mut() {
            if provider.get("type").and_then(|v| v.as_str()) == Some("http") {
                provider["url"] = json!("http://127.0.0.1:1/unavailable");
                provider["proxy"] = json!("DIRECT");
            }
        }
        cfg
    };

    let config = dir.join("config.yaml");
    let cfg = build_cfg(vec![]);
    fs::write(&config, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let log = dir.join("core.log");
    let output = fs::File::create(&log).unwrap();
    let _core = Core(
        Command::new(&binary)
            .arg("-d")
            .arg(dir)
            .arg("-f")
            .arg(&config)
            .stdout(output.try_clone().unwrap())
            .stderr(Stdio::from(output))
            .spawn()
            .unwrap(),
    );

    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        if let Ok(res) = http
            .get(format!("http://{control}/providers/rules"))
            .bearer_auth("test")
            .send()
            .await
            && res.status().is_success()
            && let Ok(body) = res.json::<Value>().await
            && let Some(all) = body["providers"].as_object()
        {
            let http_count = all
                .values()
                .filter(|p| p["vehicleType"].as_str() != Some("Inline"))
                .count();
            if http_count == 16
                && all
                    .values()
                    .all(|p| p["ruleCount"].as_u64().unwrap_or(0) > 0)
            {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "mihomo controller/providers did not become ready:\n{}",
            fs::read_to_string(&log).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 1. Open live TCP connection and verify DELETE /connections/{id} closes it cleanly.
    let (mut client, server) = tokio::time::timeout(Duration::from_secs(6), async {
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", mixed))
            .await
            .unwrap();
        client
            .write_all(b"CONNECT api.openai.com:18443 HTTP/1.1\r\nHost: api.openai.com:18443\r\n\r\n")
            .await
            .unwrap();
        let (server, _) = upstream.accept().await.unwrap();
        let mut server = BufReader::new(server);
        let mut line = String::new();
        server.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("CONNECT api.openai.com:18443 "), "{line}");
        loop {
            line.clear();
            assert!(server.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" { break; }
        }
        server
            .get_mut()
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let mut c_lines = BufReader::new(&mut client).lines();
        assert!(c_lines.next_line().await.unwrap().unwrap().contains(" 200 "));
        while !c_lines.next_line().await.unwrap().unwrap().is_empty() {}
        // The inbound CONNECT response may precede controller registration.
        // Synchronize on actual bidirectional forwarding before reading /connections.
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.get_mut().write_all(b"pong").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");

        // Pool rollover must be authenticated and must not delete a live tunnel.
        let reset = format!("http://{control}/cache/transport/reset");
        assert_eq!(http.post(&reset).send().await.unwrap().status().as_u16(), 401);
        assert_eq!(
            http.post(&reset).bearer_auth("test").send().await.unwrap().status().as_u16(),
            204
        );
        client.write_all(b"live").await.unwrap();
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"live");
        (client, server)
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "initial CONNECT handshake timed out:\n{}",
            fs::read_to_string(&log).unwrap_or_default()
        )
    });

    let raw_conns = http
        .get(format!("http://{control}/connections"))
        .bearer_auth("test")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let traces = orbsi_core::mihomo::parse_connections_json(&raw_conns, 20).unwrap();
    let active = traces
        .iter()
        .find(|t| t.target == "api.openai.com:18443")
        .expect("active api.openai.com connection must appear");
    http.delete(format!("http://{control}/connections/{}", active.id))
        .bearer_auth("test")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let mut byte = [0];
    let closed = tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
        .await.expect("deleted connection must close");
    match closed {
        Ok(n) => assert_eq!(n, 0),
        Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset),
    }
    drop(client);
    drop(server);

    // 2. Hot-reload via PUT /configs?force=false adding UserRule Reject for openai.com
    let reject_cfg = build_cfg(vec![
        UserRule::new(
            UserRuleKind::DomainSuffix,
            "openai.com",
            UserRuleAction::Reject,
        )
        .unwrap(),
    ]);
    http.put(format!("http://{control}/configs?force=false"))
        .bearer_auth("test")
        .json(&json!({"payload": reject_cfg.to_string()}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let log_start = fs::metadata(&log).unwrap().len() as usize;
    let mut blocked = tokio::net::TcpStream::connect(("127.0.0.1", mixed))
        .await
        .unwrap();
    blocked
        .write_all(b"CONNECT api.openai.com:18443 HTTP/1.1\r\nHost: api.openai.com:18443\r\n\r\n")
        .await
        .unwrap();
    // Wait briefly and confirm the upstream proxy never received this connection & log records REJECT
    let reject_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let bytes = fs::read(&log).unwrap();
        let tail = String::from_utf8_lossy(&bytes[log_start..]);
        if tail.contains("api.openai.com:18443") && tail.contains("using REJECT") {
            break;
        }
        assert!(
            Instant::now() < reject_deadline,
            "expected hot-reloaded UserRule REJECT in log: {tail}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(120), upstream.accept())
            .await
            .is_err(),
        "rejected domain must not reach upstream proxy"
    );

    // 3. Hot-reload back to PROXY via `?force=true` and verify immediate recovery without restarting Mihomo
    let proxy_cfg = build_cfg(vec![
        UserRule::new(
            UserRuleKind::DomainSuffix,
            "openai.com",
            UserRuleAction::Proxy,
        )
        .unwrap(),
    ]);
    http.put(format!("http://{control}/configs?force=true"))
        .bearer_auth("test")
        .json(&json!({"payload": proxy_cfg.to_string()}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(8),
        check_tcp(mixed, &upstream, &http, &control),
    )
    .await
    .unwrap_or_else(|_| {
        panic!(
            "hot-reload back to PROXY timed out:\n{}",
            fs::read_to_string(&log).unwrap_or_default()
        )
    });

    // 4. Verify `?force=true` actually applies `allow-lan` and `mixed-port` (`open -> closed -> open`)!
    let mut lan_on = proxy_cfg.clone();
    lan_on["allow-lan"] = json!(true);
    http.put(format!("http://{control}/configs?force=true"))
        .bearer_auth("test")
        .json(&json!({"payload": lan_on.to_string()}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let cfg_resp: serde_json::Value = http
        .get(format!("http://{control}/configs"))
        .bearer_auth("test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg_resp["allow-lan"].as_bool(), Some(true), "allow-lan must hot-reload to true");

    // Disable allow-lan and close mixed-port (0) via `?force=true`
    let mut port_off = lan_on.clone();
    port_off["allow-lan"] = json!(false);
    port_off["mixed-port"] = json!(0);
    http.put(format!("http://{control}/configs?force=true"))
        .bearer_auth("test")
        .json(&json!({"payload": port_off.to_string()}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let cfg_off: serde_json::Value = http
        .get(format!("http://{control}/configs"))
        .bearer_auth("test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg_off["allow-lan"].as_bool(), Some(false), "allow-lan must hot-reload back to false");
    assert_eq!(cfg_off["mixed-port"].as_u64(), Some(0), "mixed-port must hot-reload to 0");
    assert!(
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect(("127.0.0.1", mixed)),
        )
        .await
        .map(|r| r.is_err())
        .unwrap_or(true),
        "closed mixed-port must refuse TCP connections"
    );

    // Re-open mixed-port via `?force=true` and verify live traffic flows again
    http.put(format!("http://{control}/configs?force=true"))
        .bearer_auth("test")
        .json(&json!({"payload": proxy_cfg.to_string()}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(8),
        check_tcp(mixed, &upstream, &http, &control),
    )
    .await
    .unwrap_or_else(|_| {
        panic!(
            "re-opened mixed-port check timed out:\n{}",
            fs::read_to_string(&log).unwrap_or_default()
        )
    });
    eprintln!("Live hot-reload UserRule + allow-lan + mixed-port (open -> 0 -> open) + DELETE /connections OK");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dedicated_ai_outlet_routes_ai_vs_daily_vs_direct_and_blocks_quic() {
    let binary = std::env::var_os("ORBSI_TEST_MIHOMO")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(if cfg!(target_os = "macos") {
                    "target/apps/Orbsi.app/Contents/Resources/core/mihomo"
                } else {
                    "core/mihomo.exe"
                })
        });
    if !binary.is_file() {
        if require_live_core() {
            panic!("ORBSI_REQUIRE_LIVE_CORE=1 but Mihomo binary missing at {}", binary.display());
        }
        eprintln!("Set ORBSI_TEST_MIHOMO to exercise dedicated AI dual-outlet routing test");
        return;
    }

    let home = tempfile::tempdir().unwrap();
    let dir = home.path();
    // Bind live local TCP sinks for daily & AI SS proxies so Mihomo's dial succeeds and logs `using ...`.
    // Handle each accepted socket in its own task so background rule-provider refresh probes cannot stall the accept loop.
    let daily_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daily_port = daily_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = daily_listener.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                drop(socket);
            });
        }
    });
    let ai_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ai_port = ai_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = ai_listener.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                drop(socket);
            });
        }
    });
    let control = format!("127.0.0.1:{}", tcp_port());
    let mixed = tcp_port();
    let dns_port = tcp_port();
    let local_dns_addr = local_dns().await;

    let daily_yaml = format!(
        "proxies:\n  - {{ name: Daily-HK, type: ss, server: 127.0.0.1, port: {daily_port}, cipher: aes-128-gcm, password: daily, udp: true }}\n"
    );
    let ai_yaml = format!(
        "proxies:\n  - {{ name: AI-US, type: ss, server: 127.0.0.1, port: {ai_port}, cipher: aes-128-gcm, password: aius, udp: true }}\n"
    );

    let built = build_runtime_config(
        &daily_yaml,
        &RuntimeConfigOptions {
            controller_addr: control.clone(),
            controller_secret: "dual-ai-test-sec".into(),
            mode: ProxyMode::Rule,
            override_dns: true,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("Daily-HK".into()),
            global_rules_yaml: Some(DEFAULT_GLOBAL_RULES_YAML.into()),
            ai_outlet: Some(orbsi_core::parser::AiOutletConfig {
                raw_yaml: ai_yaml,
                selected_node: Some("AI-US".into()),
                distinct_profile: true,
            }),
        },
    )
    .unwrap();
    assert_eq!(built.ai_group.as_deref(), Some("Orbsi-AI"));
    built.prepare_home(dir).unwrap();

    let mut cfg: serde_json::Value = serde_json::from_str(&built.yaml).unwrap();
    cfg["mixed-port"] = json!(mixed);
    cfg["log-level"] = json!("info");
    cfg["tun"]["enable"] = json!(false);
    cfg["dns"] = json!({
        "enable": true,
        "use-hosts": false,
        "use-system-hosts": false,
        "ipv6": false,
        "listen": format!("127.0.0.1:{dns_port}"),
        "nameserver": [local_dns_addr]
    });
    fs::write(dir.join("config.yaml"), cfg.to_string()).unwrap();

    let log = dir.join("mihomo.log");
    let out = fs::File::create(&log).unwrap();
    let err = out.try_clone().unwrap();
    let _child = Core(
        Command::new(&binary)
            .arg("-d")
            .arg(dir)
            .arg("-f")
            .arg(dir.join("config.yaml"))
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn()
            .unwrap(),
    );
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let ready_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(r) = http
            .get(format!("http://{control}/providers/rules"))
            .bearer_auth("dual-ai-test-sec")
            .send()
            .await
            && r.status().is_success()
            && let Ok(body) = r.json::<Value>().await
            && let Some(all) = body["providers"].as_object()
            && !all.is_empty()
            && all
                .values()
                .all(|p| p["ruleCount"].as_u64().unwrap_or(0) > 0)
        {
            break;
        }
        assert!(
            Instant::now() < ready_deadline,
            "dual-outlet Mihomo providers never became ready:\n{}",
            fs::read_to_string(&log).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let check_tcp_decision = |host: &str, expected_using: &str, expected_dial: &str| {
        let log_path = log.clone();
        let host = host.to_string();
        let expected_using = expected_using.to_string();
        let expected_dial = expected_dial.to_string();
        async move {
            let start = fs::metadata(&log_path).unwrap().len() as usize;
            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", mixed))
                .await
                .unwrap();
            let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
            let _ = client.write_all(req.as_bytes()).await;
            let target = format!("--> {host}:443 ");
            let deadline = Instant::now() + Duration::from_secs(8);
            loop {
                let output = fs::read(&log_path).unwrap();
                let lines = String::from_utf8_lossy(&output[start..]);
                if let Some(line) = lines.lines().find(|l| {
                    l.contains("[TCP]")
                        && l.contains(&target)
                        && (l.contains(" using ") || l.contains("dial "))
                }) {
                    let matched = line.contains(&format!(" using {expected_using}"))
                        || line.contains(&format!("[TCP] dial {expected_dial} "));
                    assert!(
                        matched,
                        "expected {host} -> {expected_using} / dial {expected_dial}, got: {line}"
                    );
                    eprintln!("TCP {host}:443 -> {expected_using}");
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "missing TCP decision for {host}: {lines}"
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        }
    };

    // 1. AI ecosystem domains (Anthropic, Vertex AI regional host, GitHub Copilot individual, Google AI Studio) -> Orbsi-AI[AI-US]
    for host in [
        "api.anthropic.com",
        "us-central1-aiplatform.googleapis.com",
        "api.individual.githubcopilot.com",
        "alkalimakersuite-pa.clients6.google.com",
        "antigravity.google",
    ] {
        check_tcp_decision(host, "Orbsi-AI[AI-US]", "Orbsi-AI").await;
    }
    // 2. Daily overseas domain -> primary daily group[Daily-HK]
    check_tcp_decision("example.org", "Orbsi[Daily-HK]", "Orbsi").await;
    // 3. Domestic & LAN/Tailscale domains -> DIRECT
    check_tcp_decision("www.baidu.com", "DIRECT", "DIRECT").await;
    check_tcp_decision("nas.tail1234.ts.net", "DIRECT", "DIRECT").await;
    // 4. QUIC UDP/443 for AI & daily overseas -> REJECT
    let (_assoc, relay) = associate(mixed);
    let _ = probe(relay, &log, "us-central1-aiplatform.googleapis.com", 443, "REJECT");
    let _ = probe(relay, &log, "alkalimakersuite-pa.clients6.google.com", 443, "REJECT");
    let _ = probe(relay, &log, "www.youtube.com", 443, "REJECT");
    eprintln!("Live Mihomo dual-outlet (Orbsi-AI vs Daily vs DIRECT + QUIC REJECT) OK");
}

// A local CONNECT sink sees the destination before any TLS payload. Neither
// the independent region service nor a protected site is contacted for real.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_guard_rechecks_live_switches_and_never_dials_on_failed_verification() {
    let binary = std::env::var_os("ORBSI_TEST_MIHOMO").map(PathBuf::from).unwrap_or_else(|| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(if cfg!(target_os = "macos") {
            "target/apps/Orbsi.app/Contents/Resources/core/mihomo"
        } else {
            "core/mihomo.exe"
        })
    });
    if !binary.is_file() {
        assert!(!require_live_core(), "required local core missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let warmup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = format!("127.0.0.1:{}", tcp_port());
    let mixed = tcp_port();
    let config = json!({
        "mixed-port": mixed, "bind-address": "127.0.0.1", "allow-lan": false,
        "external-controller": control, "secret": "local-test",
        "tun": {"enable": false}, "dns": {"enable": false},
        "orbsi-claude-us": true, "find-process-mode": "always",
        "hosts": {"api.anthropic.com": "127.0.0.1"},
        "proxies": [
            {"name":"ready","type":"http","server":"127.0.0.1","port":warmup.local_addr().unwrap().port()},
            {"name":"A","type":"http","server":"127.0.0.1","port":a.local_addr().unwrap().port()},
            {"name":"B","type":"http","server":"127.0.0.1","port":b.local_addr().unwrap().port()}
        ],
        "proxy-groups": [{"name":"AI","type":"select","proxies":["A","B"]}],
        "rules": ["DOMAIN,ready.example,ready","MATCH,AI"]
    });
    let file = dir.path().join("config.yaml");
    fs::write(&file, config.to_string()).unwrap();
    let _child = Core(Command::new(binary).arg("-d").arg(dir.path()).arg("-f").arg(file)
        .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    let http = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(2)).build().unwrap();
    let base = format!("http://{control}");
    let deadline = Instant::now() + Duration::from_secs(6);
    while http.get(format!("{base}/version")).bearer_auth("local-test").send().await.is_err() {
        assert!(Instant::now() < deadline, "core not ready");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // The controller can serve /version before the tunnel enters Running.
    // Wait for a separate loopback route. Never retry a protected assertion.
    let ready_port = mixed;
    loop {
        assert!(Instant::now() < deadline, "mixed listener did not forward");
        let trial = async {
            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", ready_port)).await?;
            client.write_all(b"CONNECT ready.example:443 HTTP/1.1\r\nHost: ready.example:443\r\n\r\n").await?;
            let (mut socket, _) = warmup.accept().await?;
            let mut line = String::new();
            BufReader::new(&mut socket).read_line(&mut line).await?;
            assert!(line.starts_with("CONNECT ready.example:443 "));
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\nready\n").await?;
            socket.shutdown().await?;
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await?;
            Ok::<_, std::io::Error>(reply.ends_with(b"ready\n"))
        };
        if let Ok(Ok(true)) = tokio::time::timeout(Duration::from_millis(500), trial).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    async fn open(mixed: u16, host: &str, port: u16) -> tokio::net::TcpStream {
        let mut socket = tokio::net::TcpStream::connect(("127.0.0.1",mixed)).await.unwrap();
        let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        socket.write_all(req.as_bytes()).await.unwrap();
        socket
    }
    async fn target(listener: &tokio::net::TcpListener, expected: &str) {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut socket).read_line(&mut line).await.unwrap();
            assert!(line.starts_with(&format!("CONNECT {expected} ")), "expected {expected}, got {line}");
            if expected == "ordinary.example:443" {
                socket.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nok\n").await.unwrap();
            }
        }).await.unwrap_or_else(|_| panic!("missing local CONNECT for {expected}"));
    }
    let probe = http.get(format!("{base}/proxies/A/orbsi-us")).bearer_auth("local-test");
    let (reply, ()) = tokio::join!(probe.send(), target(&a, "www.cloudflare.com:443"));
    assert_eq!(reply.unwrap().status(), reqwest::StatusCode::FORBIDDEN);
    for (name, listener) in [("A", &a), ("B", &b)] {
        http.put(format!("{base}/proxies/AI")).bearer_auth("local-test")
            .json(&json!({"name":name})).send().await.unwrap().error_for_status().unwrap();
        let mut protected = open(mixed, "api.anthropic.com", 443).await;
        target(listener, "www.cloudflare.com:443").await;
        let mut discarded = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), protected.read_to_end(&mut discarded))
            .await.expect("unverified connection must close");
        let mut daily = open(mixed, "ordinary.example", 443).await;
        target(listener, "ordinary.example:443").await;
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), daily.read_to_end(&mut reply))
            .await.unwrap().unwrap();
        assert!(reply.ends_with(b"ok\n"));
    }
    http.patch(format!("{base}/configs")).bearer_auth("local-test")
        .json(&json!({"mode":"direct"})).send().await.unwrap().error_for_status().unwrap();
    let mut client = open(mixed, "api.anthropic.com", direct.local_addr().unwrap().port()).await;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut buf)).await
        .expect("direct attempt was not closed").ok();
    assert!(tokio::time::timeout(Duration::from_millis(100), direct.accept()).await.is_err());
}
