use base64::Engine as _;
use orbsi_core::{
    config::{AppPaths, ProfileMeta, ProfileSource, SubscriptionInfo},
    mihomo::ProxyEngine,
    parser::{looks_like_proxy_uri_list, parse_subscription_content, subscription_nodes},
};
use serde_yaml_ng::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn legacy_profiles_get_daily_updates_only_for_urls() {
    let mut meta: ProfileMeta = serde_json::from_str(
        r#"{
        "id":"a","name":"demo","source":{"kind":"url","url":"https://example.org/sub"},
        "node_count":1,"primary_group":"group","updated_at_secs":200
    }"#,
    )
    .unwrap();
    assert_eq!(meta.subscription_due(), Some(200 + 86400));
    assert!(
        serde_json::to_value(&meta)
            .unwrap()
            .get("subscription")
            .is_none()
    );
    for (hours, due) in [
        (Some(0), None),
        (Some(6), Some(21800)),
        (Some(u64::MAX), Some(86600)),
    ] {
        meta.subscription = Some(SubscriptionInfo {
            interval_hours: hours,
            ..Default::default()
        });
        assert_eq!(meta.subscription_due(), due);
    }
    meta.source = ProfileSource::LocalFile {
        original_path: "example.yaml".into(),
    };
    assert_eq!(meta.subscription_due(), None);
}

#[test]
fn anytls_uri_roundtrips_credentials_and_tls_options() {
    let uri = "# sample\nAnyTLS://a+b%2Bc%40d%3Ae@[::1]:8443?sni=example.org&fp=chrome&alpn=h2%2Chttp%2F1.1&insecure=1#%E6%B5%8B%E8%AF%95+01";
    assert!(looks_like_proxy_uri_list(uri));
    let parsed = parse_subscription_content(uri).unwrap();
    assert_eq!(parsed.nodes[0].name, "测试+01");
    assert_eq!(
        subscription_nodes(&parsed.normalized_yaml).unwrap(),
        parsed.nodes
    );
    let doc: Value = serde_yaml_ng::from_str(&parsed.normalized_yaml).unwrap();
    let node = &doc["proxies"][0];
    assert_eq!(node["type"], "anytls");
    assert_eq!(node["password"], "a+b+c@d:e");
    assert_eq!(node["server"], "::1");
    assert_eq!(node["port"], 8443);
    assert_eq!(node["udp"], true);
    assert_eq!(node["client-fingerprint"], "chrome");
    assert_eq!(node["sni"], "example.org");
    assert_eq!(node["alpn"][1], "http/1.1");
    assert_eq!(node["skip-cert-verify"], true);
    for bad in [
        "anytls://pass@:443",
        "anytls://pass@127.0.0.1:0",
        "anytls://user:pass@127.0.0.1",
        "anytls://pass@127.0.0.1?security=reality",
    ] {
        assert!(parse_subscription_content(bad).is_err());
    }
}

#[tokio::test]
async fn remote_headers_and_mixed_base64_nodes_are_usable_by_mihomo() {
    let dir = tempfile::tempdir().unwrap();
    let engine = ProxyEngine::new(AppPaths::from_root(dir.path().to_owned()).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/feed", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 2048];
        assert!(socket.read(&mut request).await.unwrap() > 0);
        let body = base64::engine::general_purpose::STANDARD.encode(
            "anytls://pass@127.0.0.1?peer=example.org#First\ntrojan://pass@127.0.0.1:8443#Second\nanytls://127.0.0.1:8444#Third");
        let reply = format!(
            "HTTP/1.1 200 OK\r\nProfile-Update-Interval: 6\r\nProfile-Title: Test\r\nSubscription-Userinfo: upload=0; Download = 10; unknown=bad\r\nSubscription-Userinfo: total=200, expire=1800000000\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(reply.as_bytes()).await.unwrap();
    });
    let fetched = engine.fetch_subscription_url(&url).await.unwrap();
    server.await.unwrap();
    assert_eq!(fetched.suggested_name.as_deref(), Some("Test"));
    assert_eq!(
        fetched.info,
        SubscriptionInfo {
            interval_hours: Some(6),
            upload: Some(0),
            download: Some(10),
            total: Some(200),
            expire: Some(1800000000),
        }
    );
    let parsed = parse_subscription_content(&fetched.content).unwrap();
    let doc: Value = serde_yaml_ng::from_str(&parsed.normalized_yaml).unwrap();
    assert_eq!(parsed.nodes.len(), 3);
    assert_eq!(doc["proxies"][0]["port"], 443);
    assert_eq!(doc["proxies"][0]["sni"], "example.org");
    assert!(doc["proxies"][0].get("skip-cert-verify").is_none());
    assert_eq!(doc["proxies"][1]["type"], "trojan");
    assert_eq!(doc["proxies"][2]["password"], "");
    if let Some(binary) = std::env::var_os("ORBSI_TEST_MIHOMO") {
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, parsed.normalized_yaml).unwrap();
        let check = std::process::Command::new(binary)
            .arg("-t")
            .arg("-d")
            .arg(dir.path())
            .arg("-f")
            .arg(path)
            .output()
            .unwrap();
        assert!(check.status.success(), "{check:?}");
    }
}

#[tokio::test]
async fn custom_user_agent_is_sent_for_subscriptions_and_providers() {
    use orbsi_core::config::DEFAULT_SUBSCRIPTION_USER_AGENT;
    use orbsi_core::providers::{LocalFiles, ResolveMode, resolve_with_ua};

    let dir = tempfile::tempdir().unwrap();
    let engine = ProxyEngine::new(AppPaths::from_root(dir.path().to_owned()).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    async fn read_ua_and_reply(listener: &tokio::net::TcpListener, body: &str) -> String {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = socket.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        let ua = req
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("user-agent").then(|| v.trim().to_string())
            })
            .unwrap_or_default();
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(reply.as_bytes()).await.unwrap();
        ua
    }

    let sample_yaml = "proxies:\n  - {name: n1, type: socks5, server: 127.0.0.1, port: 1080}\n";
    let url = format!("http://{addr}/sub");

    // 1. Default UA
    let (ua, fetched) = tokio::join!(
        read_ua_and_reply(&listener, sample_yaml),
        engine.fetch_subscription_url_with_ua(&url, None)
    );
    assert_eq!(ua, DEFAULT_SUBSCRIPTION_USER_AGENT);
    assert!(fetched.is_ok());

    // 2. Explicit custom UA
    let (ua, fetched) = tokio::join!(
        read_ua_and_reply(&listener, sample_yaml),
        engine.fetch_subscription_url_with_ua(&url, Some("MyAirport/2.0"))
    );
    assert_eq!(ua, "MyAirport/2.0");
    assert!(fetched.is_ok());

    // 3. Invalid UA fails before touching the network
    assert!(
        engine
            .fetch_subscription_url_with_ua(&url, Some("bad\r\nua"))
            .await
            .is_err()
    );

    // 4. Provider inherits custom UA when no header.User-Agent is specified
    let provider_doc = format!(
        "proxy-providers:\n  p1:\n    type: http\n    url: http://{addr}/p1\n"
    );
    let (ua, snap) = tokio::join!(
        read_ua_and_reply(&listener, sample_yaml),
        resolve_with_ua(
            &provider_doc,
            None,
            LocalFiles::None,
            ResolveMode::Import,
            100,
            Some("GlobalCustom/1.0"),
        )
    );
    assert_eq!(ua, "GlobalCustom/1.0");
    assert_eq!(snap.unwrap().parsed.nodes.len(), 1);

    // 5. Provider's explicit header.User-Agent takes precedence over global UA
    let provider_override = format!(
        "proxy-providers:\n  p2:\n    type: http\n    url: http://{addr}/p2\n    header:\n      User-Agent:\n        - ProviderSpecific/9.9\n"
    );
    let (ua, snap) = tokio::join!(
        read_ua_and_reply(&listener, sample_yaml),
        resolve_with_ua(
            &provider_override,
            None,
            LocalFiles::None,
            ResolveMode::Import,
            100,
            Some("GlobalCustom/1.0"),
        )
    );
    assert_eq!(ua, "ProviderSpecific/9.9");
    assert_eq!(snap.unwrap().parsed.nodes.len(), 1);
}
