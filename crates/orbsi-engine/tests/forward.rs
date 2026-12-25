use orbsi_core::{
    config::{AppSettings, UserRule, UserRuleAction, UserRuleKind},
    parser::AiOutletConfig,
};
use orbsi_engine::Kernel;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::{Duration, timeout},
};

fn profile(ports: &[u16]) -> String {
    let mut profile = String::from("proxies:\n");
    for (i, p) in ports.iter().enumerate() {
        profile.push_str(&format!(
            "  - {{name: node{i}, type: http, server: 127.0.0.1, port: {p}}}\n"
        ));
    }
    profile.push_str(
        "external-controller: 0.0.0.0:65531\nallow-lan: true\nport: 65530\nmitm: {enable: true}\n",
    );
    profile
}

async fn connect(port: u16, host: &str) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(
            format!("CONNECT {host}:18443 HTTP/1.1\r\nHost: {host}:18443\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    stream
}

async fn roundtrip(port: u16, host: &str, listener: &TcpListener) -> (TcpStream, TcpStream) {
    let mut client = BufReader::new(connect(port, host).await);
    let mut peer = BufReader::new(listener.accept().await.unwrap().0);
    let mut line = String::new();
    peer.read_line(&mut line).await.unwrap();
    assert!(line.starts_with(&format!("CONNECT {host}:18443 ")));
    loop {
        line.clear();
        assert_ne!(peer.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
    }
    peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    line.clear();
    client.read_line(&mut line).await.unwrap();
    assert!(line.contains(" 200 "));
    loop {
        line.clear();
        assert_ne!(client.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
    }
    client.write_all(b"ping").await.unwrap();
    let mut buf = [0; 4];
    peer.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    peer.write_all(b"pong").await.unwrap();
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    (client.into_inner(), peer.into_inner())
}

async fn local() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}
fn port(l: &TcpListener) -> u16 {
    l.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_switch_ai_block_and_surviving_stream() {
    let (a, b, ai) = (local().await, local().await, local().await);
    let mixed = port(&local().await);
    let mut settings = AppSettings {
        local_proxy_port: Some(mixed),
        allow_lan: true,
        ..Default::default()
    };
    for (name, action) in [
        ("ordinary.invalid", UserRuleAction::Proxy),
        ("smart.invalid", UserRuleAction::Ai),
        ("blocked.invalid", UserRuleAction::Reject),
    ] {
        settings
            .user_rules
            .push(UserRule::new(UserRuleKind::Domain, name, action).unwrap());
    }
    let mut k = Kernel::load(
        &profile(&[port(&a), port(&b)]),
        &settings,
        Some(AiOutletConfig {
            raw_yaml: profile(&[port(&ai)]),
            selected_node: None,
            distinct_profile: true,
        }),
    )
    .await
    .unwrap();
    k.start().await.unwrap();
    let exercise = async {
        let (mut client, mut peer) = roundtrip(mixed, "ordinary.invalid", &a).await;
        k.network_changed();
        k.select(false, 1).await.unwrap();
        drop(roundtrip(mixed, "ordinary.invalid", &b).await);
        drop(roundtrip(mixed, "smart.invalid", &ai).await);
        assert!(k.select(false, 99).await.is_err());
        client.write_all(b"keep").await.unwrap();
        let mut buf = [0; 4];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"keep");
        let mut blocked = connect(mixed, "blocked.invalid").await;
        let mut data = Vec::new();
        let _ = blocked.read_to_end(&mut data).await;
        assert!(
            timeout(Duration::from_millis(150), async {
                tokio::select! {_=a.accept()=>(),_=b.accept()=>(),_=ai.accept()=>()}
            })
            .await
            .is_err()
        );
        assert_eq!(k.status().faults, 0);
    };
    let result = timeout(Duration::from_secs(8), exercise).await;
    k.shutdown().await;
    result.unwrap();
    assert!(TcpStream::connect(("127.0.0.1", mixed)).await.is_err());
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inherited_utun_answers_fake_ip_dns_without_a_real_interface() {
    use std::os::unix::net::UnixDatagram;
    let (near, far) = UnixDatagram::pair().unwrap();
    far.set_nonblocking(true).unwrap();
    let far = tokio::net::UnixDatagram::from_std(far).unwrap();
    let upstream = local().await;
    let yaml = profile(&[port(&upstream)]).replace("type: http", "type: socks5, udp: true");
    let mut settings = AppSettings::default();
    settings.user_rules.push(
        UserRule::new(
            UserRuleKind::Domain,
            "sample.orbsi-probe",
            UserRuleAction::Proxy,
        )
        .unwrap(),
    );
    let mut k = Kernel::load(&yaml, &settings, None).await.unwrap();
    k.start_tun(
        near.into(),
        1500,
        vec!["198.18.0.1/30".into()],
        vec!["198.18.0.2".into()],
    )
    .await
    .unwrap();
    let query=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06sample\x0borbsi-probe\x00\x00\x01\x00\x01";
    let packet = udp_packet([198, 18, 0, 2], 53, query);
    far.send(&packet).await.unwrap();
    let mut buf = [0u8; 1504];
    let read = timeout(Duration::from_secs(4), far.recv(&mut buf)).await;
    let n = read.unwrap().unwrap();
    assert!(n >= 32 + query.len() + 4);
    assert_eq!(&buf[24..28], &[0, 53, 0x80, 1]);
    assert_eq!(&buf[32..34], &[0x12, 0x34]);
    assert_eq!(buf[35] & 15, 0);
    assert_eq!(&buf[n - 4..n - 2], &[198, 18]);

    // Exercise a real UDP socket in both directions, with an inherited descriptor
    // on the packet side and a loopback-only responder on the network side.
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let fake: [u8; 4] = buf[n - 4..n].try_into().unwrap();
    let exchange = || async {
        let mut buf = [0u8; 1504];
        let mut req = udp_packet(fake, 12345, b"udp-ping");
        req[25] = 2;
        far.send(&req).await.unwrap();
        let mut control = loop {
            let mut control = upstream.accept().await.unwrap().0;
            // Several resolver dials race. Losers may be cancelled partway through the greeting.
            let accept = async {
                control.read_exact(&mut buf[..3]).await?;
                assert_eq!(&buf[..3], &[5, 1, 0]);
                control.write_all(&[5, 0]).await?;
                control.read_exact(&mut buf[..10]).await?;
                if buf[1] == 1 {
                    // UDP relay lookup must stay on the proxy. Answer its TCP DNS query locally.
                    assert_eq!(u16::from_be_bytes([buf[8], buf[9]]), 53);
                    control
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 53])
                        .await?;
                    let len = control.read_u16().await? as usize;
                    control.read_exact(&mut buf[..len]).await?;
                    assert_eq!(&buf[12..query.len() - 4], &query[12..query.len() - 4]);
                    let mut response = buf[..query.len()].to_vec();
                    response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                    response.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1,
                    ]);
                    control.write_u16(response.len() as u16).await?;
                    control.write_all(&response).await?;
                    return Ok(false);
                }
                assert_eq!(&buf[..4], &[5, 3, 0, 1]);
                Ok::<_, std::io::Error>(true)
            };
            if !matches!(accept.await, Ok(true)) {
                continue;
            }
            break control;
        };
        let [hi, lo] = port.to_be_bytes();
        control
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
            .await
            .unwrap();
        let (n, src) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..8], &[0, 0, 0, 1, 192, 0, 2, 1]);
        assert_eq!(&buf[n - 8..n], b"udp-ping");
        let mut reply = vec![0, 0, 0, 1, 192, 0, 2, 1, 0x30, 0x39];
        reply.extend_from_slice(b"udp-pong");
        echo.send_to(&reply, src).await.unwrap();
        let n = far.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[16..20], &fake);
        assert_eq!(&buf[32..n], b"udp-pong");
        control
    };
    let udp = async {
        // Keep the peer open. A stale association would never send a second
        // SOCKS handshake for this exact same source port and Fake-IP.
        let _old = exchange().await;
        k.network_changed();
        let _new = exchange().await;
    };
    let result = timeout(Duration::from_secs(3), udp).await;
    k.shutdown().await;
    result.unwrap();
}

#[cfg(target_os = "macos")]
fn udp_packet(dst: [u8; 4], port: u16, query: &[u8]) -> Vec<u8> {
    let mut packet = vec![
        0, 0, 0, 2, 0x45, 0, 0, 0, 0, 1, 0, 0, 64, 17, 0, 0, 198, 18, 0, 1, 198, 18, 0, 2, 0x80, 1,
        0, 53, 0, 0, 0, 0,
    ];
    packet[20..24].copy_from_slice(&dst);
    packet[26..28].copy_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(query);
    packet[6..8].copy_from_slice(&((28 + query.len()) as u16).to_be_bytes());
    packet[28..30].copy_from_slice(&((8 + query.len()) as u16).to_be_bytes());
    let mut sum = packet[4..24]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|x| u16::from_be_bytes([x[0], x[1]]) as u32)
        .sum::<u32>();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16)
    }
    packet[14..16].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_handles_switch_guard_and_rejected_reload() {
    use orbsi_core::parser::{
        RuntimeConfigOptions, RuntimePolicyOverrides, build_runtime_config_with_policy,
    };
    use serde_json::json;
    use tokio::time::{Duration, timeout};
    let (a, b, ai) = (local().await, local().await, local().await);
    let mixed = port(&local().await);
    let controller = port(&local().await);
    let mut settings = AppSettings {
        claude_us_only: true,
        local_proxy_port: Some(mixed),
        ..Default::default()
    };
    for (host, action) in [
        ("ordinary.invalid", UserRuleAction::Proxy),
        ("smart.invalid", UserRuleAction::Ai),
    ] {
        settings
            .user_rules
            .push(UserRule::new(UserRuleKind::Domain, host, action).unwrap());
    }
    let raw = profile(&[port(&a), port(&b)]);
    let opts = RuntimeConfigOptions {
        controller_addr: format!("127.0.0.1:{controller}"),
        controller_secret: "isolated-test-controller".into(),
        mode: settings.mode,
        override_dns: false,
        ipv6: false,
        tun_enable: true,
        selected_node: None,
        global_rules_yaml: Some(orbsi_core::global_rules::DEFAULT_GLOBAL_RULES_YAML.into()),
        ai_outlet: Some(AiOutletConfig {
            raw_yaml: profile(&[port(&ai)]),
            selected_node: None,
            distinct_profile: true,
        }),
    };
    let built = build_runtime_config_with_policy(
        &raw,
        &opts,
        &RuntimePolicyOverrides::from_settings(&settings),
    )
    .unwrap();
    orbsi_core::parser::validate_helper_runtime_yaml(&built.yaml).unwrap();
    // No system interface even if the test is run as administrator.
    let mut cfg: serde_yaml_ng::Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    cfg["tun"]["enable"] = false.into();
    let yaml = serde_yaml_ng::to_string(&cfg).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("app.yaml");
    std::fs::write(&config, &yaml).unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_orbsi-engine"))
        .current_dir(dir.path())
        .args(["-d", ".", "-f", "app.yaml"])
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    async fn call(port: u16, op: &str, body: serde_json::Value, secret: &str) -> u16 {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let data = body.to_string();
        conn.write_all(format!("{op} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",data.len()).as_bytes()).await.unwrap();
        let mut status = String::new();
        BufReader::new(conn).read_line(&mut status).await.unwrap();
        status.split_whitespace().nth(1).unwrap().parse().unwrap()
    }
    timeout(Duration::from_secs(12), async {
        while TcpStream::connect(("127.0.0.1", controller)).await.is_err() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "sidecar startup failed"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let secret = &opts.controller_secret;
        assert_eq!(
            call(controller, "GET /version", json!({}), "wrong").await,
            401
        );
        assert_eq!(
            call(controller, "GET /version", json!({}), secret).await,
            200
        );
        assert_eq!(
            call(controller, "GET /providers/rules", json!({}), secret).await,
            200
        );
        let (_daily, _daily_peer) = roundtrip(mixed, "ordinary.invalid", &a).await;
        let (_special, _special_peer) = roundtrip(mixed, "smart.invalid", &ai).await;
        let check = async || {
            let _client = connect(mixed, "api.anthropic.com").await;
            let mut first = String::new();
            BufReader::new(ai.accept().await.unwrap().0)
                .read_line(&mut first)
                .await
                .unwrap();
            assert!(first.starts_with("CONNECT www.cloudflare.com:443 "));
        };
        check().await;
        let op = format!("PUT /proxies/{}", built.primary_group);
        assert_eq!(
            call(controller, &op, json!({"name":"node1"}), secret).await,
            204
        );
        let _switched = roundtrip(mixed, "ordinary.invalid", &b).await;
        assert_eq!(
            call(controller, "POST /cache/transport/reset", json!({}), secret).await,
            204
        );
        let reload = "PUT /configs?force=true";
        assert_eq!(
            call(controller, reload, json!({"path":"unexpected"}), secret).await,
            400
        );
        assert_eq!(
            call(
                controller,
                reload,
                json!({"payload":yaml.replace("orbsi-claude-us: true","orbsi-claude-us: false")}),
                secret
            )
            .await,
            400
        );
        assert_eq!(
            call(controller, reload, json!({"payload":yaml}), secret).await,
            204
        );
        check().await;
        assert_eq!(
            call(
                controller,
                "PATCH /configs",
                json!({"mode":"direct"}),
                secret
            )
            .await,
            204
        );
        assert_eq!(
            call(controller, "PATCH /configs", json!({"mode":"rule"}), secret).await,
            204
        );
    })
    .await
    .unwrap();
    child.kill().await.unwrap();
}
