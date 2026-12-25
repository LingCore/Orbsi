use super::*;
use crate::config::{UserRuleAction, UserRuleKind};
use base64::Engine as _;

const SAMPLE_YAML: &str = r#"
dns:
  enable: true
  nameserver:
    - 8.8.8.8
proxies:
  - name: "日本 · 东京 01"
    type: hysteria2
    server: jp.example.com
    port: 443
    password: secret
  - name: "美国 · 硅谷 02"
    type: vless
    server: us.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
proxy-groups:
  - name: "节点选择"
    type: select
    proxies:
      - "日本 · 东京 01"
      - "美国 · 硅谷 02"
rules:
  - MATCH,节点选择
"#;

#[test]
fn reading_saved_nodes_and_building_runtime_preserve_imported_profiles() {
    let opts = RuntimeConfigOptions {
        controller_addr: "127.0.0.1:12345".into(),
        controller_secret: "test".into(),
        mode: ProxyMode::Rule,
        override_dns: false,
        ipv6: false,
        tun_enable: false,
        selected_node: None,
        global_rules_yaml: None,
        ai_outlet: None,
    };
    for source in [
        "trojan://example@127.0.0.1:443#Local",
        "proxies: [{name: Local, type: trojan, server: 127.0.0.1, port: 443, password: test}]",
    ] {
        let imported = parse_subscription_content(source).unwrap();
        assert_eq!(subscription_nodes(source).unwrap(), imported.nodes);
        assert_eq!(
            subscription_nodes(&imported.normalized_yaml).unwrap(),
            imported.nodes
        );
        let direct = build_runtime_config(source, &opts).unwrap();
        let reopened = build_runtime_config(&imported.normalized_yaml, &opts).unwrap();
        assert_eq!(direct.yaml, reopened.yaml);
        assert_eq!(direct.primary_group, imported.primary_group);
        assert_eq!(direct.nodes, imported.nodes);
    }
    assert!(subscription_nodes("proxies: []").is_err());
}

#[test]
fn unsafe_group_name_survives_import_without_becoming_a_rule_target() {
    let raw = r#"
proxies: [{name: Orbsi, type: http, server: 127.0.0.1, port: 1}]
proxy-groups:
  - {name: 'DIRECT,custom', type: select, proxies: [Orbsi]}
  - {name: Orbsi-2, type: url-test, proxies: [Orbsi]}
"#;
    let parsed = parse_subscription_content(raw).unwrap();
    let reopened = parse_subscription_content(&parsed.normalized_yaml).unwrap();
    assert_eq!(parsed.primary_group, "Orbsi-3");
    assert_eq!(parsed.primary_group, reopened.primary_group);
    let map: Value = serde_yaml_ng::from_str(&reopened.normalized_yaml).unwrap();
    assert_eq!(map["proxy-groups"][1]["name"], "DIRECT,custom");
    let rules = map["rules"].as_sequence().unwrap();
    assert_eq!(rules[rules.len() - 2], "MATCH,Orbsi-3");
    assert_eq!(rules[rules.len() - 1], "MATCH,REJECT");
}

#[test]
fn unattended_refresh_cannot_enable_extra_listeners_or_default_to_direct() {
    let source = r#"
proxies:
  - {name: bypass, type: direct}
  - {name: safe, type: http, server: 127.0.0.1, port: 1}
proxy-groups:
  - {name: GLOBAL, type: select, proxies: [DIRECT, safe]}
external-controller-tls: 0.0.0.0:9091
external-controller-unix: /tmp/example.sock
external-ui-url: https://example.org/unused
listeners: [{name: local, type: http, port: 1080}]
tunnels: ["tcp,127.0.0.1:1080,127.0.0.1:1,DIRECT"]
dns: {enable: true, enhanced-mode: fake-ip, listen: 0.0.0.0:5053, nameserver: [tcp://1.1.1.1#GLOBAL]}
"#;
    let options = RuntimeConfigOptions {
        controller_addr: "127.0.0.1:12345".into(),
        controller_secret: "test".into(),
        mode: ProxyMode::Global,
        override_dns: false,
        ipv6: false,
        tun_enable: true,
        selected_node: Some("removed".into()),
        global_rules_yaml: None,
        ai_outlet: None,
    };
    let built = build_runtime_config(source, &options).unwrap();
    let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    assert_eq!(built.nodes.len(), 1);
    assert_eq!(built.nodes[0].name, "safe");
    assert_eq!(doc["proxy-groups"][0]["proxies"][0], "safe");
    for key in ["external-controller-tls", "external-controller-unix", "external-ui-url", "listeners", "tunnels"] {
        assert!(doc.get(key).is_none());
    }
    assert!(doc["dns"].get("listen").is_none());
    assert_eq!(doc["dns"]["nameserver"][0], "tcp://1.1.1.1#GLOBAL");
    assert_eq!(doc["dns"]["prefer-h3"].as_bool(), Some(false));
}

#[test]
fn default_preserves_yaml_dns_and_disables_ipv6_and_uses_pure_tun() {
    let res = build_runtime_config(
        SAMPLE_YAML,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19090".into(),
            controller_secret: "tok".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("美国 · 硅谷 02".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .expect("build runtime");

    assert_eq!(res.primary_group, "节点选择");
    assert_eq!(res.nodes.len(), 2);
    assert_eq!(res.nodes[0].protocol, "HY2");
    assert_eq!(res.nodes[0].region_code, "JP");
    assert_eq!(res.nodes[1].region_code, "US");

    let parsed: Value = serde_yaml_ng::from_str(&res.yaml).unwrap();
    assert_eq!(parsed["ipv6"].as_bool(), Some(false));
    assert_eq!(parsed["mixed-port"].as_u64(), Some(0));
    assert_eq!(parsed["tun"]["enable"].as_bool(), Some(true));
    #[cfg(not(any(target_os = "macos", target_os = "android")))]
    assert_eq!(parsed["tun"]["device"].as_str(), Some("Orbsi"));
    #[cfg(target_os = "android")]
    assert_eq!(parsed["tun"]["file-descriptor"].as_i64(), Some(3));
    #[cfg(target_os = "macos")]
    {
        assert!(parsed["tun"]["file-descriptor"].is_null());
        assert_eq!(parsed["tun"]["auto-route"].as_bool(), Some(true));
        assert_eq!(parsed["tun"]["auto-detect-interface"].as_bool(), Some(true));
        assert_eq!(parsed["tun"]["dns-mode"].as_str(), Some("native"));
        assert_eq!(parsed["tun"]["inet4-address"][0].as_str(), Some("198.18.0.1/30"));
    }
    // SAMPLE_YAML has unproxied bare `8.8.8.8` without `enhanced-mode: fake-ip` (GFW-poisoned
    // in Mainland China & leaks under TUN): hardened automatically to Orbsi's proxied fake-ip DNS.
    assert_eq!(parsed["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));
    assert_eq!(
        parsed["dns"]["nameserver"][0].as_str(),
        Some("tcp://8.8.8.8#节点选择")
    );
    // Selected node promoted to index 0
    assert_eq!(
        parsed["proxy-groups"][0]["proxies"][0].as_str(),
        Some("美国 · 硅谷 02")
    );
}

#[test]
fn override_dns_true_injects_orbsi_redir_host_doh_and_sniffer() {
    let res = build_runtime_config(
        SAMPLE_YAML,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19090".into(),
            controller_secret: "tok".into(),
            mode: ProxyMode::Global,
            override_dns: true,
            ipv6: true,
            tun_enable: true,
            selected_node: None,
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .expect("build runtime");

    let parsed: Value = serde_yaml_ng::from_str(&res.yaml).unwrap();
    // Safe Global Mode runs under Mihomo `mode: rule` with LAN/Private DIRECT + QUIC 443 REJECT
    // + `MATCH,<primary_group>` + `MATCH,REJECT` while still pinning `GLOBAL` selector.
    assert_eq!(parsed["mode"].as_str(), Some("rule"));
    let rules = parsed["rules"].as_sequence().unwrap();
    assert!(rules.iter().any(|r| r.as_str() == Some("RULE-SET,orbsi_private_cidr,DIRECT,no-resolve")));
    assert!(rules.iter().any(|r| r.as_str() == Some("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")));
    assert!(rules.iter().any(|r| r.as_str() == Some("MATCH,节点选择")));
    assert_eq!(rules.last().and_then(Value::as_str), Some("MATCH,REJECT"));
    assert_eq!(parsed["ipv6"].as_bool(), Some(true));
    assert_eq!(parsed["dns"]["ipv6"].as_bool(), Some(true));
    assert_eq!(parsed["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));
    assert_eq!(parsed["dns"]["fake-ip-range"].as_str(), Some("198.18.0.1/16"));
    assert_eq!(parsed["dns"]["respect-rules"].as_bool(), Some(true));
    assert_eq!(
        parsed["dns"]["direct-nameserver"][0].as_str(),
        Some("https://223.5.5.5/dns-query#DIRECT")
    );
    assert_eq!(
        parsed["dns"]["proxy-server-nameserver"][0].as_str(),
        Some("https://223.5.5.5/dns-query#DIRECT")
    );
    assert_eq!(
        parsed["dns"]["direct-nameserver-follow-policy"].as_bool(),
        Some(false)
    );
    assert_eq!(
        parsed["dns"]["nameserver"][0].as_str(),
        Some("tcp://8.8.8.8#节点选择")
    );
    assert_eq!(parsed["sniffer"]["enable"].as_bool(), Some(true));
    assert_eq!(parsed["tun"]["stack"].as_str(), Some("mixed"));
    assert_eq!(parsed["tun"]["mtu"].as_u64(), Some(if cfg!(target_os = "android") { 1280 } else { 1380 }));
    assert_eq!(parsed["dns"]["fake-ip-range6"].as_str(), Some("fc00::/18"));
    let excludes: Vec<&str> = parsed["tun"]["route-exclude-address"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !excludes.contains(&"fc00::/7"),
        "ipv6=true must carve out fc00::/18 & fdfe::/16 from ULA excludes: {excludes:?}"
    );
    assert!(excludes.contains(&"fd00::/9"));
    assert!(excludes.contains(&"fdff::/16"));
    let excludes: Vec<&str> = parsed["tun"]["route-exclude-address"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(excludes.contains(&"255.255.255.255/32"));
    assert!(excludes.contains(&"240.0.0.0/4"));
    assert!(excludes.contains(&"224.0.0.0/4"));
    assert!(excludes.contains(&"100.64.0.0/10"));
    assert!(excludes.contains(&"ff00::/8"));
    assert_eq!(parsed["find-process-mode"].as_str(), Some("off"));
    assert_eq!(parsed["geodata-loader"].as_str(), Some("memconservative"));
    assert_eq!(parsed["profile"]["store-selected"].as_bool(), Some(false));
    assert_eq!(parsed["profile"]["store-fake-ip"].as_bool(), Some(false));
}

#[test]
fn imported_dns_with_disabled_or_geosite_falls_back_cleanly_and_compound_process_detected() {
    let yaml_broken_dns = r#"
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - https://doh.pub/dns-query
  fake-ip-filter:
    - "geosite:cn"
proxies:
  - name: "Node A"
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: pw
proxy-groups:
  - name: "Proxy"
    type: select
    proxies: ["Node A"]
rules:
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude.exe)),REJECT
  - MATCH,Proxy
"#;
    let built = build_runtime_config(
        yaml_broken_dns,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("Node A".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .expect("build with geosite dns fallback");
    let parsed: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    // Unbundled `geosite:cn` in imported dns: must be replaced with Orbsi's stable fake-ip DNS
    assert_eq!(parsed["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));
    assert_eq!(
        parsed["dns"]["proxy-server-nameserver"][0].as_str(),
        Some("223.5.5.5#DIRECT")
    );
    assert_eq!(
        parsed["dns"]["nameserver"][0].as_str(),
        Some("tcp://8.8.8.8#Proxy")
    );
    // Compound AND(...(PROCESS-NAME,...)) rule must activate find-process-mode: strict
    assert_eq!(parsed["find-process-mode"].as_str(), Some("strict"));
}

#[test]
fn airport_fallback_dns_and_geo_rules_never_trigger_mmdb_and_skip_info_nodes() {
    let airport_nightmare = r#"
geodata-mode: true
geox-url:
  mmdb: https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/country.mmdb
dns:
  enable: true
  nameserver:
    - 223.5.5.5
  fallback:
    - tls://8.8.4.4
  fallback-filter:
    geoip: true
    geoip-code: CN
    geosite:
      - gfw
proxies:
  - name: "剩余流量：998.78 GB"
    type: vless
    server: 127.0.0.1
    port: 80
    uuid: 11111111-1111-1111-1111-111111111111
  - name: "套餐到期：2026-12-31"
    type: vless
    server: 127.0.0.1
    port: 80
    uuid: 11111111-1111-1111-1111-111111111111
  - name: "香港 01"
    type: ss
    server: hk.example.com
    port: 443
    cipher: aes-128-gcm
    password: pw
  - name: "US Traffic 01"
    type: trojan
    server: us.example.com
    port: 443
    password: pw
proxy-groups:
  - name: "Proxy"
    type: select
    proxies: ["剩余流量：998.78 GB", "套餐到期：2026-12-31", "香港 01", "US Traffic 01"]
rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - GEOSITE,geolocation-!cn,Proxy
  - AND,((NETWORK,TCP),(GEOIP,CN)),DIRECT
  - IP-ASN,13335,DIRECT
  - MATCH,Proxy
"#;
    // 1. Smart default node skips traffic/expiry banners without misclassifying regional nodes
    let parsed_profile = parse_subscription_content(airport_nightmare).unwrap();
    assert_eq!(
        pick_default_node(&parsed_profile.nodes).as_deref(),
        Some("香港 01")
    );
    assert!(is_info_placeholder_node("剩余流量：998.78 GB"));
    assert!(is_info_placeholder_node("套餐到期：2026-12-31"));
    assert!(is_info_placeholder_node("最新官网：example.com"));
    assert!(is_info_placeholder_node("！！！强烈推荐使用官方 Ninja 客户端（除路由器与iOS）！！！"));
    assert!(!is_info_placeholder_node("香港 01"));
    assert!(!is_info_placeholder_node("US Traffic 01"));
    assert!(!is_info_placeholder_node("HK 推荐使用"));
    // "998.78 GB" must NOT be misclassified as UK ("gb" = Great Britain)
    assert_eq!(infer_region_code("剩余流量：998.78 GB"), "GLOBAL");
    assert_eq!(infer_region_code("500 GB 专线"), "GLOBAL");
    assert_eq!(infer_region_code("GB 01"), "UK");

    // 2. TUN with use_global_rules = false rewrites GEOIP/GEOSITE to proxied .mrs providers,
    //    drops IP-ASN, strips geox-url, and replaces MMDB-triggering fallback DNS.
    let built = build_runtime_config(
        airport_nightmare,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("香港 01".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .expect("build airport nightmare tun config");
    let v: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    assert!(v["geox-url"].is_null());
    assert_eq!(v["geodata-mode"].as_bool(), Some(false));
    assert_eq!(v["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));
    assert!(v["dns"]["fallback"].is_null());
    let rules: Vec<&str> = v["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|r| r.as_str())
        .collect();
    assert!(rules.contains(&"RULE-SET,orbsi_geoip_private,DIRECT,no-resolve"));
    assert!(rules.contains(&"RULE-SET,orbsi_geoip_cn,DIRECT"));
    assert!(rules.contains(&"RULE-SET,orbsi_geosite_geolocation_ncn,Proxy"));
    assert!(rules.contains(&"AND,((NETWORK,TCP),(RULE-SET,orbsi_geoip_cn)),DIRECT"));
    assert!(!rules.iter().any(|r| r.contains("IP-ASN") || r.contains("GEOIP") || r.contains("GEOSITE")));
    assert_eq!(
        v["rule-providers"]["orbsi_geoip_cn"]["proxy"].as_str(),
        Some("Proxy")
    );
    assert_eq!(
        v["rule-providers"]["orbsi_geosite_geolocation_ncn"]["url"].as_str(),
        Some("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/geolocation-!cn.mrs")
    );

    // 3. Implicit Mihomo default: `dns.fallback` WITHOUT `fallback-filter` ALSO triggers MMDB
    //    in Mihomo and must be replaced cleanly.
    let implicit_fallback_yaml = r#"
dns:
  enable: true
  nameserver: [223.5.5.5]
  fallback: [8.8.8.8]
proxies:
  - { name: "HK 1", type: ss, server: hk.example.com, port: 443, cipher: aes-128-gcm, password: pw }
proxy-groups:
  - { name: "Proxy", type: select, proxies: ["HK 1"] }
rules: [MATCH,Proxy]
"#;
    let built_imp = build_runtime_config(
        implicit_fallback_yaml,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("HK 1".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .unwrap();
    let v_imp: Value = serde_yaml_ng::from_str(&built_imp.yaml).unwrap();
    assert!(v_imp["dns"]["fallback"].is_null());
    assert_eq!(v_imp["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));

    // 4. Disconnected speed-test probe (`tun_enable: false`) strips `dns:` completely so
    //    probing never triggers MMDB download.
    let probe = build_runtime_config(
        airport_nightmare,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: false,
            selected_node: None,
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .unwrap();
    let v_probe: Value = serde_yaml_ng::from_str(&probe.yaml).unwrap();
    assert!(v_probe["dns"].is_null());
    assert!(v_probe["rule-providers"].is_null());
}

#[test]
fn base64_uri_subscription_parses_cleanly() {
    let uris = "hysteria2://pass@jp.example.com:443?sni=jp.example.com#%E6%97%A5%E6%9C%AC%E4%B8%9C%E4%BA%AC\ntrojan://pw@sg.example.com:443#Singapore%2001\n";
    let b64 = base64::engine::general_purpose::STANDARD.encode(uris);
    let parsed = parse_subscription_content(&b64).expect("parse b64");
    assert_eq!(parsed.primary_group, "Orbsi");
    assert_eq!(parsed.nodes.len(), 2);
    assert_eq!(parsed.nodes[0].name, "日本东京");
    assert_eq!(parsed.nodes[0].protocol, "HY2");
    assert_eq!(parsed.nodes[0].region_code, "JP");
    assert_eq!(parsed.nodes[1].name, "Singapore 01");
    assert_eq!(parsed.nodes[1].protocol, "Trojan");
    assert_eq!(parsed.nodes[1].region_code, "SG");
}

#[test]
fn parses_vless_reality_ws_vmess_trojan_grpc_hy2_obfs_tuic_and_legacy_ss() {
    let vmess_json = r#"{"v":"2","ps":"新加坡 WS","add":"sg.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"sg.example.com","fp":"chrome"}"#;
    let vmess_b64 = base64::engine::general_purpose::STANDARD.encode(vmess_json);
    let ss_legacy_b64 = base64::engine::general_purpose::STANDARD
        .encode("aes-256-gcm:mysecret@hk.example.com:8388");

    let uris = format!(
        concat!(
            "vless://11111111-2222-3333-4444-555555555555@jp.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b&flow=xtls-rprx-vision&type=tcp#%E6%97%A5%E6%9C%AC%20REALITY\n",
            "vmess://{vmess}\n",
            "trojan://trpass@us.example.com:443?sni=us.example.com&type=grpc&serviceName=tun&allowInsecure=1#US%20gRPC\n",
            "hy2://hypass@de.example.com:443?sni=de.example.com&obfs=salamander&obfs-password=obfspw&insecure=1&mport=20000-30000#DE%20HY2\n",
            "tuic://11111111-2222-3333-4444-555555555555:tuicpw@uk.example.com:443?sni=uk.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3#UK%20TUIC\n",
            "ss://{ss_legacy}#HK%20SS\n",
            "ss://{ss_legacy}#HK%20SS\n"
        ),
        vmess = vmess_b64,
        ss_legacy = ss_legacy_b64,
    );

    let parsed = parse_subscription_content(&uris).expect("parse multi-protocol uris");
    assert_eq!(parsed.nodes.len(), 7);
    assert_eq!(parsed.nodes[0].name, "日本 REALITY");
    assert_eq!(parsed.nodes[4].protocol, "TUIC");
    assert_eq!(parsed.nodes[5].name, "HK SS");
    assert_eq!(parsed.nodes[6].name, "HK SS (2)");

    let yaml: Value = serde_yaml_ng::from_str(&parsed.normalized_yaml).unwrap();
    let proxies = yaml["proxies"].as_sequence().unwrap();
    assert_eq!(
        proxies[0]["reality-opts"]["public-key"].as_str(),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    );
    assert_eq!(proxies[0]["reality-opts"]["short-id"].as_str(), Some("1a2b"));
    assert_eq!(proxies[0]["client-fingerprint"].as_str(), Some("chrome"));
    assert_eq!(proxies[1]["ws-opts"]["path"].as_str(), Some("/ws"));
    assert_eq!(proxies[1]["ws-opts"]["headers"]["Host"].as_str(), Some("cdn.example.com"));
    assert_eq!(proxies[2]["grpc-opts"]["grpc-service-name"].as_str(), Some("tun"));
    assert_eq!(proxies[2]["skip-cert-verify"].as_bool(), Some(true));
    assert_eq!(proxies[3]["obfs"].as_str(), Some("salamander"));
    assert_eq!(proxies[3]["obfs-password"].as_str(), Some("obfspw"));
    assert_eq!(proxies[3]["ports"].as_str(), Some("20000-30000"));
    assert_eq!(proxies[4]["congestion-controller"].as_str(), Some("bbr"));
    assert_eq!(proxies[5]["cipher"].as_str(), Some("aes-256-gcm"));
}

#[test]
fn nested_airport_select_group_attaches_direct_nodes_without_orphan_group() {
    let airport_yaml = r#"
proxies:
  - name: "香港 01"
    type: ss
    server: hk.example.com
    port: 443
    cipher: aes-128-gcm
    password: pass
  - name: "日本 01"
    type: trojan
    server: jp.example.com
    port: 443
    password: pass
proxy-groups:
  - name: "节点选择"
    type: select
    proxies:
      - "自动选择"
  - name: "自动选择"
    type: url-test
    proxies:
      - "香港 01"
      - "日本 01"
    url: http://www.gstatic.com/generate_204
    interval: 300
rules:
  - MATCH,节点选择
"#;
    let built = build_runtime_config(
        airport_yaml,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19091".into(),
            controller_secret: "sec".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("日本 01".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .expect("build airport runtime");

    assert_eq!(built.primary_group, "节点选择");
    let parsed: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    let top_proxies = parsed["proxy-groups"][0]["proxies"].as_sequence().unwrap();
    assert_eq!(top_proxies[0].as_str(), Some("日本 01"));
    assert!(top_proxies.iter().any(|v| v.as_str() == Some("香港 01")));
    // Auto-switch url-test group neutralized to passive select pointing to primary_group,
    // and removed from primary_group to prevent cycles!
    assert!(!top_proxies.iter().any(|v| v.as_str() == Some("自动选择")));
    assert_eq!(parsed["proxy-groups"][1]["type"].as_str(), Some("select"));
    assert!(parsed["proxy-groups"][1]["interval"].is_null());
    assert_eq!(
        parsed["proxy-groups"][1]["proxies"][0].as_str(),
        Some("节点选择")
    );
    // Airport YAML with no dns block receives Orbsi's fake-ip DNS + sniffer
    assert_eq!(parsed["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));
    assert_eq!(parsed["sniffer"]["enable"].as_bool(), Some(true));
}

#[test]
fn probe_strips_rule_providers_and_tun_routes_them_via_primary_group() {
    let yaml_with_rp = r#"
proxies:
  - { name: "US 01", type: vless, server: us.example.com, port: 443, uuid: 11111111-1111-1111-1111-111111111111 }
proxy-groups:
  - { name: "节点选择", type: select, proxies: ["US 01"] }
rule-providers:
  cn:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs
rules:
  - RULE-SET,cn,DIRECT
  - MATCH,节点选择
"#;
    let tun_cfg = build_runtime_config(
        yaml_with_rp,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("US 01".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .unwrap();
    let tun_v: Value = serde_yaml_ng::from_str(&tun_cfg.yaml).unwrap();
    assert_eq!(tun_v["rule-providers"]["cn"]["proxy"].as_str(), Some("节点选择"));
    assert_eq!(
        tun_v["rule-providers"]["cn"]["path"].as_str(),
        Some("./ruleset/cn.mrs")
    );

    let probe_cfg = build_runtime_config(
        yaml_with_rp,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: false,
            selected_node: None,
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .unwrap();
    let probe_v: Value = serde_yaml_ng::from_str(&probe_cfg.yaml).unwrap();
    assert!(probe_v["rule-providers"].is_null());
    assert_eq!(probe_v["rules"][0].as_str(), Some("MATCH,DIRECT"));
}

#[test]
fn real_mihomo_binary_validates_generated_runtime_configs() {
    let mihomo = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(if cfg!(target_os = "macos") { "target/apps/Orbsi.app/Contents/Resources/core/mihomo" } else { "core/mihomo.exe" });
    if !mihomo.is_file() {
        return;
    }
    let tmp_dir = std::env::temp_dir().join(format!("orbsi-mihomo-check-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);

    for (override_dns, ipv6, use_global) in [
        (false, false, false),
        (false, false, true),
        (true, false, true),
        (true, true, true),
    ] {
        let built = build_runtime_config(
            SAMPLE_YAML,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "test-sec".into(),
                mode: ProxyMode::Rule,
                override_dns,
                ipv6,
                tun_enable: true,
                selected_node: Some("日本 · 东京 01".into()),
                global_rules_yaml: use_global
                    .then(|| crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.to_string()),
                ai_outlet: None,
            },
        )
        .expect("build runtime yaml");

        let cfg_path = tmp_dir.join(format!("cfg_{override_dns}_{ipv6}_{use_global}.yaml"));
        std::fs::write(&cfg_path, built.yaml.as_bytes()).expect("write tmp cfg");
        let out = std::process::Command::new(&mihomo)
            .arg("-t")
            .arg("-d")
            .arg(&tmp_dir)
            .arg("-f")
            .arg(&cfg_path)
            .output()
            .expect("run mihomo -t");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success(),
            "mihomo -t rejected config (override_dns={override_dns}, ipv6={ipv6}):\n{combined}\nYAML:\n{}",
            built.yaml
        );
        assert!(
            !combined.contains("MMDB") && !combined.contains("Can't find GeoSite"),
            "mihomo -t attempted unbundled GeoDB download:\n{combined}"
        );
    }

    // Also validate an airport YAML packed with MMDB/GeoSite/IP-ASN traps across
    // global-rules ON, global-rules OFF, and disconnected speed-test probe modes.
    let mmdb_trap_yaml = r#"
dns:
  enable: true
  nameserver: [223.5.5.5]
  fallback: [tls://8.8.4.4]
  fallback-filter:
    geoip: true
    geoip-code: CN
    geosite: [gfw]
proxies:
  - { name: "剩余流量：998.78 GB", type: vless, server: 127.0.0.1, port: 80, uuid: 11111111-1111-1111-1111-111111111111 }
  - { name: "日本 · 东京 01", type: ss, server: jp.example.com, port: 443, cipher: aes-128-gcm, password: secret }
proxy-groups:
  - { name: "节点选择", type: select, proxies: ["剩余流量：998.78 GB", "日本 · 东京 01"] }
rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - GEOSITE,cn,DIRECT
  - IP-ASN,13335,DIRECT
  - MATCH,节点选择
"#;
    for (tun_enable, use_global) in [(true, true), (true, false), (false, false)] {
        let built = build_runtime_config(
            mmdb_trap_yaml,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "test-sec".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable,
                selected_node: Some("日本 · 东京 01".into()),
                global_rules_yaml: use_global
                    .then(|| crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.to_string()),
                ai_outlet: None,
            },
        )
        .expect("build mmdb trap yaml");

        let cfg_path = tmp_dir.join(format!("trap_{tun_enable}_{use_global}.yaml"));
        std::fs::write(&cfg_path, built.yaml.as_bytes()).expect("write trap cfg");
        let started = std::time::Instant::now();
        let out = std::process::Command::new(&mihomo)
            .arg("-t")
            .arg("-d")
            .arg(&tmp_dir)
            .arg("-f")
            .arg(&cfg_path)
            .output()
            .expect("run mihomo -t on trap yaml");
        let elapsed = started.elapsed();
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success(),
            "mihomo -t rejected trap config (tun={tun_enable}, global={use_global}):\n{combined}\nYAML:\n{}",
            built.yaml
        );
        assert!(
            !combined.contains("MMDB") && !combined.contains("GeoSite"),
            "mihomo -t attempted unbundled GeoDB download (tun={tun_enable}, global={use_global}):\n{combined}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "mihomo -t took too long ({elapsed:?}), likely stalled on network:\n{combined}"
        );
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn tuic_uri_accepts_hyphenated_and_underscored_query_params() {
    let uri = "tuic://11111111-2222-3333-4444-555555555555:pw@1.2.3.4:443?sni=example.com&alpn=h3&congestion-control=bbr&udp-relay-mode=quic&allowInsecure=1#TUIC%20Hyphen";
    let parsed = parse_subscription_content(uri).expect("parse hyphenated tuic uri");
    assert_eq!(parsed.nodes.len(), 1);
    assert_eq!(parsed.nodes[0].name, "TUIC Hyphen");
    let doc: Value = serde_yaml_ng::from_str(&parsed.normalized_yaml).unwrap();
    let node = &doc["proxies"][0];
    assert_eq!(node["type"], "tuic");
    assert_eq!(node["sni"], "example.com");
    assert_eq!(node["congestion-controller"], "bbr");
    assert_eq!(node["udp-relay-mode"], "quic");
    assert_eq!(node["skip-cert-verify"], true);
}

#[test]
fn download_compatibility_only_changes_tun_runtime() {
    let source = r#"
proxies: [{name: local, type: http, server: 127.0.0.1, port: 1}]
dns: {enable: true, enhanced-mode: redir-host, nameserver: [223.5.5.5]}
sniffer:
  force-domain: ['+.force.example']
  skip-domain: ['+.keep.example']
  sniff:
    tls: {ports: [9443], override-destination: false}
    QUIC: {ports: ['443', 8443], override-destination: false}
"#;
    let saved = parse_subscription_content(source).unwrap().normalized_yaml;
    let original: Value = serde_yaml_ng::from_str(&saved).unwrap();
    assert!(original.get("hosts").is_none());
    for (tun_enable, override_dns) in [(false, false), (true, false), (true, true)] {
        let built = build_runtime_config(&saved, &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "test".into(),
            mode: ProxyMode::Rule,
            override_dns,
            ipv6: false,
            tun_enable,
            selected_node: None,
            global_rules_yaml: None,
            ai_outlet: None,
        }).unwrap();
        let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
        if !tun_enable {
            assert!(doc.get("hosts").is_none());
            continue;
        }
        assert_eq!(doc["hosts"].as_mapping().unwrap().len(), 2);
        let sniffer = &doc["sniffer"];
        assert_eq!(sniffer["force-domain"][0], "+.force.example");
        assert_eq!(sniffer["skip-domain"][0], "+.keep.example");
        // Both `override_dns: false` (upgraded from redir-host+domestic-only) and `override_dns: true`
        // run in `fake-ip` mode, so `ensure_sniffer` always appends `force-domain: "+.*"`.
        assert_eq!(sniffer["force-domain"][1].as_str(), Some("+.*"));
        let sniff = &sniffer["sniff"];
        assert!(sniff.get("tls").is_none());
        assert_eq!(sniff["TLS"]["override-destination"], true);
        assert_eq!(sniff["TLS"]["ports"][0], 9443);
        assert_eq!(sniff["TLS"]["ports"][1], 443);
        assert_eq!(sniff["QUIC"]["override-destination"], true);
        assert_eq!(sniff["QUIC"]["ports"].as_sequence().unwrap().len(), 2);
    }
}

#[test]
fn imported_system_dns_and_disabled_sniffer_are_hardened_against_tun_loops() {
    let yaml = r#"
dns:
  enable: true
  nameserver:
    - system
    - 223.5.5.5
sniffer:
  enable: false
proxies:
  - { name: "US 01", type: ss, server: us.example.com, port: 443, cipher: aes-128-gcm, password: pw }
proxy-groups:
  - { name: "Proxy", type: select, proxies: ["US 01"] }
rules:
  - MATCH,Proxy
"#;
    let built = build_runtime_config(
        yaml,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("US 01".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .expect("build hardened config");
    let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    assert_eq!(doc["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));
    assert_eq!(doc["dns"]["nameserver"][0].as_str(), Some("tcp://8.8.8.8#Proxy"));
    assert_eq!(doc["sniffer"]["enable"].as_bool(), Some(true));
    assert_eq!(doc["sniffer"]["override-destination"].as_bool(), Some(true));

    // Imported fake-ip DNS with respect-rules, overseas-only proxy-server-nameserver,
    // stale #RemovedGroup DNS tags, and enabled sniffer with `override-destination: false`:
    // must prune unreachable direct 1.1.1.1 bootstrap DNS, repair stale #group tags,
    // enforce `sniffer.override-destination: true` (so cached Fake-IPs self-heal across
    // reconnects/Clash switches), and merge essential fake-ip-filter & skip-domain entries.
    let sub_fakeip_yaml = r#"
dns:
  enable: true
  enhanced-mode: fake-ip
  respect-rules: true
  nameserver:
    - https://1.1.1.1/dns-query#RemovedGroup
  nameserver-policy:
    +.github.com: https://1.1.1.1/dns-query#RemovedGroup
  proxy-server-nameserver:
    - https://1.1.1.1/dns-query
    - https://1.0.0.1/dns-query
  fake-ip-filter:
    - "*.lan"
sniffer:
  enable: true
  parse-pure-ip: true
  force-dns-mapping: true
  override-destination: false
  skip-domain:
    - "+.custom.internal"
proxies:
  - { name: "US 01", type: ss, server: us.example.com, port: 443, cipher: aes-128-gcm, password: pw }
proxy-groups:
  - { name: "Proxy", type: select, proxies: ["US 01"] }
rules:
  - MATCH,Proxy
"#;
    let built_fi = build_runtime_config(
        sub_fakeip_yaml,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("US 01".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .expect("build hardened fake-ip config");
    let doc_fi: Value = serde_yaml_ng::from_str(&built_fi.yaml).unwrap();
    assert_eq!(doc_fi["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));
    assert_eq!(
        doc_fi["dns"]["direct-nameserver"][0].as_str(),
        Some("223.5.5.5#DIRECT")
    );
    let proxy_ns: Vec<&str> = doc_fi["dns"]["proxy-server-nameserver"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(proxy_ns, vec!["223.5.5.5#DIRECT", "119.29.29.29#DIRECT"]);
    assert_eq!(
        doc_fi["dns"]["nameserver"][0].as_str(),
        Some("https://1.1.1.1/dns-query#Proxy")
    );
    assert_eq!(
        doc_fi["dns"]["nameserver-policy"]["+.github.com"].as_str(),
        Some("https://1.1.1.1/dns-query#Proxy")
    );
    assert_eq!(doc_fi["sniffer"]["override-destination"].as_bool(), Some(true));
    let skip_domains: Vec<&str> = doc_fi["sniffer"]["skip-domain"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(skip_domains.contains(&"+.custom.internal"));
    assert!(skip_domains.contains(&"+.push.apple.com"));
    let filters: Vec<&str> = doc_fi["dns"]["fake-ip-filter"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(filters.contains(&"captive.apple.com"));
    assert!(filters.contains(&"+.push.apple.com"));
    assert!(filters.contains(&"time.apple.com"));
    assert!(filters.contains(&"time.windows.com"));
    assert!(filters.contains(&"localhost.ptlogin2.qq.com"));
}

#[test]
fn dedicated_ai_outlet_merges_distinct_subscription_and_resolves_name_collisions() {
    let daily_yaml = r#"
proxies:
  - { name: "SharedNode", type: ss, server: daily.example.com, port: 443, cipher: aes-128-gcm, password: d1 }
  - { name: "HK Daily", type: ss, server: hk.example.com, port: 443, cipher: aes-128-gcm, password: d2 }
proxy-groups:
  - { name: "Daily", type: select, proxies: ["SharedNode", "HK Daily"] }
rules:
  - MATCH,Daily
"#;
    let ai_yaml = r#"
proxies:
  - { name: "SharedNode", type: ss, server: ai-relay.example.com, port: 443, cipher: aes-128-gcm, password: a1 }
  - { name: "US Claude", type: ss, server: ai-exit.example.com, port: 443, cipher: aes-128-gcm, password: a2, dialer-proxy: "SharedNode" }
"#;
    let built = build_runtime_config(
        daily_yaml,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("HK Daily".into()),
            global_rules_yaml: Some(crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.into()),
            ai_outlet: Some(AiOutletConfig {
                raw_yaml: ai_yaml.into(),
                selected_node: Some("US Claude".into()),
                distinct_profile: true,
            }),
        },
    )
    .expect("build dual-subscription runtime config");

    assert_eq!(built.primary_group, "Daily");
    assert_eq!(built.ai_group.as_deref(), Some("Orbsi-AI"));
    assert_eq!(built.ai_initial_node.as_deref(), Some("US Claude"));
    assert_eq!(
        built.ai_node_map.get("SharedNode").map(String::as_str),
        Some("SharedNode [AI]")
    );
    assert_eq!(
        built.ai_node_map.get("US Claude").map(String::as_str),
        Some("US Claude")
    );

    let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    let proxies = doc["proxies"].as_sequence().unwrap();
    assert_eq!(proxies.len(), 4);
    let us_claude = proxies
        .iter()
        .find(|p| p["name"].as_str() == Some("US Claude"))
        .expect("US Claude merged into proxies");
    assert_eq!(
        us_claude["dialer-proxy"].as_str(),
        Some("SharedNode [AI]"),
        "dialer-proxy inside AI subscription must remap collided node names"
    );

    let groups = doc["proxy-groups"].as_sequence().unwrap();
    let daily_grp = groups
        .iter()
        .find(|g| g["name"].as_str() == Some("Daily"))
        .unwrap();
    assert_eq!(daily_grp["proxies"][0].as_str(), Some("HK Daily"));

    let ai_grp = groups
        .iter()
        .find(|g| g["name"].as_str() == Some("Orbsi-AI"))
        .unwrap();
    assert_eq!(ai_grp["type"].as_str(), Some("select"));
    assert_eq!(ai_grp["proxies"][0].as_str(), Some("US Claude"));
    assert_eq!(ai_grp["proxies"][1].as_str(), Some("SharedNode [AI]"));

    let rules = doc["rules"].as_sequence().unwrap();
    assert!(rules
        .iter()
        .any(|r| r.as_str() == Some("RULE-SET,orbsi_ai_domains,Orbsi-AI")));
    let ai_doms = doc["rule-providers"]["orbsi_ai_domains"]["payload"]
        .as_sequence()
        .unwrap();
    assert!(ai_doms.iter().any(|v| v.as_str() == Some("+.claude.ai")));
    assert!(ai_doms.iter().any(|v| v.as_str() == Some("+.stripe.com")));
    assert!(rules.iter().any(|r| r.as_str() == Some("RULE-SET,google,Daily")));
    assert!(rules.iter().any(|r| r.as_str() == Some("MATCH,Daily")));

    assert_eq!(
        doc["dns"]["nameserver-policy"]["+.claude.ai"][0].as_str(),
        Some("tcp://8.8.8.8#Orbsi-AI")
    );
    assert_eq!(
        doc["dns"]["nameserver-policy"]["+.chatgpt.site"][0].as_str(),
        Some("tcp://8.8.8.8#Orbsi-AI")
    );
    assert_eq!(
        doc["dns"]["nameserver-policy"]["a.nel.cloudflare.com"][0].as_str(),
        Some("tcp://8.8.8.8#Orbsi-AI")
    );
}

#[test]
fn dedicated_ai_outlet_reuses_same_subscription_without_duplicating_proxies() {
    let yaml = r#"
proxies:
  - { name: "HK Daily", type: ss, server: hk.example.com, port: 443, cipher: aes-128-gcm, password: p1 }
  - { name: "US AI", type: ss, server: us.example.com, port: 443, cipher: aes-128-gcm, password: p2 }
"#;
    let built = build_runtime_config(
        yaml,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: true,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("HK Daily".into()),
            global_rules_yaml: Some(crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.into()),
            ai_outlet: Some(AiOutletConfig {
                raw_yaml: yaml.into(),
                selected_node: Some("US AI".into()),
                distinct_profile: false,
            }),
        },
    )
    .expect("build same-subscription AI outlet config");

    let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    assert_eq!(doc["proxies"].as_sequence().unwrap().len(), 2);
    let ai_grp = doc["proxy-groups"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|g| g["name"].as_str() == Some("Orbsi-AI"))
        .unwrap();
    assert_eq!(ai_grp["proxies"][0].as_str(), Some("US AI"));
}

#[test]
fn runtime_policy_fixes_find_process_mode_lan_dns_local_port_and_user_rules() {
    let yaml = r#"
proxies:
  - { name: "JP-01", type: ss, server: jp.example.com, port: 443, cipher: aes-128-gcm, password: p1 }
proxy-groups:
  - { name: "Auto", type: url-test, proxies: ["JP-01"] }
  - { name: "Main", type: select, proxies: ["Auto"] }
rules:
  - GEOIP,CN,DIRECT
  - MATCH,Main
"#;
    // 1. Single-outlet default desktop config must keep find-process-mode: off
    let default_built = build_runtime_config(
        yaml,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("JP-01".into()),
            global_rules_yaml: Some(crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.into()),
            ai_outlet: None,
        },
    )
    .unwrap();
    let doc: Value = serde_yaml_ng::from_str(&default_built.yaml).unwrap();
    assert_eq!(doc["find-process-mode"].as_str(), Some("off"));
    assert_eq!(doc["mixed-port"].as_u64(), Some(0));

    // Neutralized select group must fall back to primary_group, never DIRECT
    let main_grp = doc["proxy-groups"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|g| g["name"].as_str() == Some("Main"))
        .unwrap();
    let main_proxies: Vec<&str> = main_grp["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(!main_proxies.contains(&"DIRECT"), "select fallback must not become DIRECT: {main_proxies:?}");

    // Desktop LAN / Tailscale / Docker fake-ip-filter & dhcp://system DNS policy
    let fake_filters: Vec<&str> = doc["dns"]["fake-ip-filter"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(fake_filters.contains(&"+.ts.net"));
    assert!(fake_filters.contains(&"+.corp"));
    assert!(fake_filters.contains(&"host.docker.internal"));
    #[cfg(windows)]
    {
        assert_eq!(
            doc["dns"]["nameserver-policy"]["+.ts.net"][0].as_str(),
            Some("100.100.100.100#DIRECT")
        );
        assert_eq!(
            doc["dns"]["nameserver-policy"]["+.ts.net"][1].as_str(),
            Some("dhcp://system")
        );
    }
    #[cfg(target_os = "macos")]
    {
        let ts_dns = doc["dns"]["nameserver-policy"]["+.ts.net"]
            .as_sequence()
            .expect("+.ts.net policy on macOS");
        assert_eq!(ts_dns[0].as_str(), Some("100.100.100.100#DIRECT"));
        assert!(
            !ts_dns.iter().any(|v| v.as_str() == Some("dhcp://system")),
            "macOS must not rely on blacklisted dhcp://system: {ts_dns:?}"
        );
    }

    // 2. Policy overrides: local mixed-port, allow-lan=false, ProcessName + Direct user rules
    let policy_built = build_runtime_config_with_policy(
        yaml,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("JP-01".into()),
            global_rules_yaml: Some(crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.into()),
            ai_outlet: None,
        },
        &RuntimePolicyOverrides {
            block_ads: false,
            claude_us_only: false,
            local_proxy_port: Some(7897),
            allow_lan: false,
            user_rules: vec![
                crate::config::UserRule::new(
                    crate::config::UserRuleKind::DomainSuffix,
                    "intranet.company.org",
                    crate::config::UserRuleAction::Direct,
                )
                .unwrap(),
                crate::config::UserRule::new(
                    crate::config::UserRuleKind::ProcessName,
                    "curl",
                    crate::config::UserRuleAction::Direct,
                )
                .unwrap(),
            ],
        },
    )
    .unwrap();
    let pdoc: Value = serde_yaml_ng::from_str(&policy_built.yaml).unwrap();
    assert_eq!(pdoc["mixed-port"].as_u64(), Some(7897));
    assert_eq!(pdoc["allow-lan"].as_bool(), Some(false));
    assert_eq!(pdoc["bind-address"].as_str(), Some("127.0.0.1"));
    assert_eq!(
        pdoc["find-process-mode"].as_str(),
        Some("strict"),
        "ProcessName user rule must activate strict process matching"
    );
    assert_eq!(
        pdoc["rules"][0].as_str(),
        Some("DOMAIN-SUFFIX,intranet.company.org,DIRECT")
    );
    assert_eq!(pdoc["rules"][1].as_str(), Some("PROCESS-NAME,curl,DIRECT"));
    let pfilters: Vec<&str> = pdoc["dns"]["fake-ip-filter"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(pfilters.contains(&"+.intranet.company.org"));

    // 3. Subscription rules mode (use_global_rules == false) attaches offline MRS for rewritten GEOIP
    let sub_rules_built = build_runtime_config(
        yaml,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("JP-01".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .unwrap();
    let sdoc: Value = serde_yaml_ng::from_str(&sub_rules_built.yaml).unwrap();
    assert_eq!(
        sdoc["rule-providers"]["orbsi_geoip_cn"]["path-in-bundle"].as_str(),
        Some("geoip/cn.mrs"),
        "use_global_rules=false must attach offline BundleMRS path-in-bundle for rewritten GEOIP,CN"
    );

    // 4. Inline subscription text detection accepts raw YAML & Base64, rejects URLs
    assert!(looks_like_inline_subscription_text("proxies:\n  - name: a\n"));
    assert!(looks_like_inline_subscription_text("ss://YWVzLTEyOC1nY206cGFzc0AxLjIuMy40OjQ0Mw==#HK"));
    assert!(!looks_like_inline_subscription_text("https://example.com/sub"));
    assert!(!looks_like_inline_subscription_text("hello world plain text"));
}

#[test]
fn untrusted_yaml_allowlist_rule_provider_paths_uri_plus_and_merges() {
    // 1. Privileged top-level directives & malicious rule-provider paths are stripped/confined
    let hostile = r#"
tls:
  custom-certificates: ["-----BEGIN CERTIFICATE-----\nEVIL\n-----END CERTIFICATE-----"]
ntp:
  enable: true
  write-to-system: true
external-doh-server: /dns-query
authentication: ["user:pass"]
iptables:
  enable: true
interface-name: eth0
proxies:
  - { name: "US-1", type: vless, server: us.example.com, port: 443, uuid: 11111111-1111-1111-1111-111111111111 }
proxy-groups:
  - { name: "PROXY", type: select, proxies: ["US-1"] }
rule-providers:
  evil_http:
    type: http
    behavior: domain
    url: https://example.com/list.yaml
    path: ./config.yaml
  evil_file:
    type: file
    behavior: domain
    path: /etc/passwd
rules:
  - MATCH,PROXY
"#;
    let built = build_runtime_config(
        hostile,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: true,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("US-1".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .unwrap();
    let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    for forbidden in ["tls", "ntp", "external-doh-server", "authentication", "iptables", "interface-name"] {
        assert!(doc.get(forbidden).is_none(), "forbidden directive {forbidden} leaked");
    }
    assert_eq!(
        doc["rule-providers"]["evil_http"]["path"].as_str(),
        Some("./ruleset/evil_http.yaml")
    );
    assert!(doc["rule-providers"].get("evil_file").is_none());

    // 2. Literal `+` in SIP002 Base64, hy2 user:pass+1, and uppercase VMESS:// survive intact
    let b64_with_plus = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:p+a+s+s?>>");
    assert!(b64_with_plus.contains('+'), "sanity: encoded fixture must contain '+'");
    let uris = format!(
        "ss://{b64_with_plus}@1.2.3.4:8388#SS+Plus\nhy2://alice:pw+1@2.3.4.5:443?sni=hy.example#HY2+Node\nVMESS://{}\n",
        base64::engine::general_purpose::STANDARD.encode(
            r#"{"v":"2","ps":"VM+1","add":"3.4.5.6","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"tcp","tls":"tls"}"#
        )
    );
    let parsed = parse_mapping(subscription_mapping(&uris).unwrap()).unwrap();
    assert_eq!(parsed.nodes.len(), 3);
    let pdoc: Value = serde_yaml_ng::from_str(&parsed.normalized_yaml).unwrap();
    let proxies = pdoc["proxies"].as_sequence().unwrap();
    assert_eq!(proxies[0]["password"].as_str(), Some("p+a+s+s?>>"));
    assert_eq!(proxies[0]["name"].as_str(), Some("SS+Plus"));
    assert_eq!(proxies[1]["password"].as_str(), Some("alice:pw+1"));
    assert_eq!(proxies[2]["name"].as_str(), Some("VM+1"));

    // 3. YAML `<<: *anchor` merge works even without `proxy-providers`
    let anchored = r#"
x-base: &base
  type: trojan
  port: 443
  udp: true
proxies:
  - <<: *base
    name: "Anchor-1"
    server: anchor.example.com
    password: secret
"#;
    let anchor_built = build_runtime_config(
        anchored,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Global,
            override_dns: true,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("Anchor-1".into()),
            global_rules_yaml: Some(crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.into()),
            ai_outlet: Some(AiOutletConfig {
                raw_yaml: hostile.into(),
                selected_node: Some("US-1".into()),
                distinct_profile: true,
            }),
        },
    )
    .unwrap();
    let adoc: Value = serde_yaml_ng::from_str(&anchor_built.yaml).unwrap();
    assert_eq!(adoc["proxies"][0]["type"].as_str(), Some("trojan"));
    assert!(adoc["proxies"][0].get("<<").is_none());
    // In Global mode, AI DNS policies must not split DNS away from GLOBAL
    assert!(
        adoc["dns"]["nameserver-policy"].get("+.claude.ai").is_none(),
        "Global mode must not bind AI domains to Orbsi-AI DNS"
    );

    // 4. UserRule Proxy aligns DNS to primary_group and Direct under override_dns avoids dhcp://system
    let policy_built = build_runtime_config_with_policy(
        hostile,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: true,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("US-1".into()),
            global_rules_yaml: Some(crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.into()),
            ai_outlet: None,
        },
        &RuntimePolicyOverrides {
            user_rules: vec![
                UserRule::new(UserRuleKind::DomainSuffix, "baidu.com", UserRuleAction::Proxy).unwrap(),
                UserRule::new(UserRuleKind::DomainSuffix, "corp.example", UserRuleAction::Direct).unwrap(),
            ],
            ..RuntimePolicyOverrides::default()
        },
    )
    .unwrap();
    let pdoc: Value = serde_yaml_ng::from_str(&policy_built.yaml).unwrap();
    let baidu_dns = pdoc["dns"]["nameserver-policy"]["+.baidu.com"][0].as_str().unwrap();
    assert!(baidu_dns.contains("#PROXY"), "UserRule Proxy must route DNS through primary group: {baidu_dns}");
    let corp_dns: Vec<&str> = pdoc["dns"]["nameserver-policy"]["+.corp.example"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !corp_dns.contains(&"dhcp://system"),
        "override_dns (DoH) must not race plaintext dhcp://system: {corp_dns:?}"
    );
}

#[test]
fn dummy_endpoint_and_announcement_banners_are_skipped_as_info_placeholders() {
    let sub = r#"
proxies:
  - { name: "！！！强烈推荐使用官方 Ninja 客户端（除路由器与iOS）！！！", type: ss, server: 8.8.8.8, port: 8, cipher: aes-128-gcm, password: x }
  - { name: "Unusual Banner Copy", type: ss, server: 8.8.8.8, port: 8, cipher: aes-128-gcm, password: x }
  - { name: "Zero Port Banner", type: trojan, server: notice.example.com, port: 0, password: x }
  - { name: "CF Low Dummy Port", type: ss, server: 1.1.1.1, port: 8, cipher: aes-128-gcm, password: x }
  - { name: "SG Cloudflare CDN", type: vmess, server: 1.1.1.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, alterId: 0, cipher: auto }
  - { name: "Local Relay", type: socks5, server: 127.0.0.1, port: 1080 }
  - { name: "TW Cafe Latte", type: ss, server: tw.example.com, port: 443, cipher: chacha20-ietf-poly1305, password: pw }
proxy-groups:
  - name: "CoffeeCloud"
    type: select
    proxies:
      - "！！！强烈推荐使用官方 Ninja 客户端（除路由器与iOS）！！！"
      - "Unusual Banner Copy"
      - "Zero Port Banner"
      - "CF Low Dummy Port"
      - "SG Cloudflare CDN"
      - "Local Relay"
      - "TW Cafe Latte"
rules:
  - MATCH,CoffeeCloud
"#;

    // Fast path (`subscription_nodes`) and full path (`parse_subscription_content`) must agree.
    for nodes in [subscription_nodes(sub).unwrap(), parse_subscription_content(sub).unwrap().nodes] {
        assert_eq!(nodes.len(), 7);
        assert!(nodes[0].is_info_placeholder(), "banner + 8.8.8.8:8 must be placeholder");
        assert!(nodes[1].is_info_placeholder(), "8.8.8.8:8 dummy endpoint must be placeholder");
        assert!(nodes[2].is_info_placeholder(), "port 0 must be placeholder");
        assert!(nodes[3].is_info_placeholder(), "1.1.1.1:8 dummy port must be placeholder");
        assert!(!nodes[4].is_info_placeholder(), "1.1.1.1:443 Cloudflare CDN node must remain real");
        assert!(!nodes[5].is_info_placeholder(), "127.0.0.1:1080 local relay must remain real");
        assert!(!nodes[6].is_info_placeholder(), "TW Cafe Latte must remain real");
        assert_eq!(pick_default_node(&nodes).as_deref(), Some("SG Cloudflare CDN"));
    }

    // Even if a stale setting points at the 8.8.8.8:8 banner, runtime config promotes a real node first.
    let built = build_runtime_config(
        sub,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("！！！强烈推荐使用官方 Ninja 客户端（除路由器与iOS）！！！".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .unwrap();
    let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    let groups = doc["proxy-groups"].as_sequence().unwrap();
    let coffee = groups
        .iter()
        .find(|g| g["name"].as_str() == Some("CoffeeCloud"))
        .unwrap();
    assert_eq!(
        coffee["proxies"][0].as_str(),
        Some("SG Cloudflare CDN"),
        "CoffeeCloud must boot onto a real proxy node, never 8.8.8.8:8 banner"
    );
}

#[test]
fn ssot_invariant_all_compiled_ai_rules_sync_to_quic_and_ai_dns_including_custom_rules() {
    let base_sub = r#"
proxies:
  - { name: "JP-01", type: vless, server: jp.example.com, port: 443, uuid: 11111111-1111-1111-1111-111111111111 }
  - { name: "US-AI", type: vless, server: us.example.com, port: 443, uuid: 22222222-2222-2222-2222-222222222222 }
proxy-groups:
  - { name: "Daily", type: select, proxies: ["JP-01", "US-AI"] }
rules:
  - MATCH,Daily
"#;
    // 1. Default global-rules.yaml: 100% of compiled AI domains & domain rule-sets must appear in
    // BOTH `orbsi_quic` AND `dns.nameserver-policy` pointing to `Orbsi-AI` (zero SSOT drift!).
    let built = build_runtime_config(
        base_sub,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: true,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("JP-01".into()),
            global_rules_yaml: Some(crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.into()),
            ai_outlet: Some(AiOutletConfig {
                raw_yaml: base_sub.into(),
                selected_node: Some("US-AI".into()),
                distinct_profile: false,
            }),
        },
    )
    .unwrap();
    let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    let ai_dns_policy = doc["dns"]["nameserver-policy"].as_mapping().unwrap();
    assert!(!built.ai_domains.is_empty());
    for dom in &built.ai_domains {
        let entry = ai_dns_policy
            .get(Value::String(dom.clone()))
            .unwrap_or_else(|| panic!("SSOT drift: compiled AI domain `{dom}` missing from dns.nameserver-policy"));
        let servers: Vec<&str> = entry
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            servers.iter().any(|s| s.ends_with("#Orbsi-AI")),
            "AI domain `{dom}` must resolve via #Orbsi-AI, got {servers:?}"
        );
    }
    for rs in ["rule-set:openai", "rule-set:anthropic"] {
        let entry = ai_dns_policy
            .get(Value::String(rs.into()))
            .unwrap_or_else(|| panic!("SSOT drift: `{rs}` missing from dns.nameserver-policy"));
        assert!(
            entry.as_sequence().unwrap()[0]
                .as_str()
                .unwrap()
                .ends_with("#Orbsi-AI")
        );
    }
    // Regional Vertex AI hosts are populated automatically when `aiplatform` regex is present.
    assert!(
        ai_dns_policy
            .get(Value::String("us-central1-aiplatform.googleapis.com".into()))
            .is_some()
    );

    // 2. Custom user-edited global-rules.yaml: adding a brand-new AI domain automatically adds it
    // to BOTH QUIC guard AND AI DNS without touching Rust source!
    let custom_rules = r#"
rules:
  - DOMAIN-SUFFIX,my-private-llm.example,AI
  - DOMAIN,exact-llm.example,AI
  - MATCH,PROXY
"#;
    let custom = build_runtime_config(
        base_sub,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: true,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("JP-01".into()),
            global_rules_yaml: Some(custom_rules.into()),
            ai_outlet: Some(AiOutletConfig {
                raw_yaml: base_sub.into(),
                selected_node: Some("US-AI".into()),
                distinct_profile: false,
            }),
        },
    )
    .unwrap();
    let cdoc: Value = serde_yaml_ng::from_str(&custom.yaml).unwrap();
    let cpolicy = cdoc["dns"]["nameserver-policy"].as_mapping().unwrap();
    assert!(
        cpolicy
            .get(Value::String("+.my-private-llm.example".into()))
            .is_some(),
        "custom AI suffix must auto-derive AI DNS policy"
    );
    assert!(
        cpolicy
            .get(Value::String("exact-llm.example".into()))
            .is_some(),
        "custom exact AI domain must auto-derive AI DNS policy"
    );
    assert!(
        cpolicy.get(Value::String("+.claude.ai".into())).is_none(),
        "custom rules without claude.ai must not inject stale hardcoded AI DNS"
    );
    assert!(custom.ai_domains.iter().any(|d| d == "+.my-private-llm.example"));
}

#[test]
fn imported_dns_hardening_rejects_leaks_and_subscription_rules_prune_and_guard_quic() {
    // 1. Unsafe imported DNS variants are all safely replaced with Orbsi fake-ip DNS.
    let unsafe_dns_cases = [
        ("whitelist", "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: whitelist\n  nameserver: [tcp://1.1.1.1#Proxy]\n"),
        ("bad_range", "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 10.0.0.1/8\n  nameserver: [tcp://1.1.1.1#Proxy]\n"),
        ("domestic_only", "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5, 119.29.29.29]\n"),
        ("fallback_system", "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [tcp://1.1.1.1#Proxy]\n  fallback: [system]\n  fallback-filter: { geoip: false }\n"),
    ];
    for (label, dns_block) in unsafe_dns_cases {
        let yaml = format!(
            "{dns_block}proxies:\n  - {{ name: US, type: ss, server: us.example, port: 443, cipher: aes-128-gcm, password: p }}\nproxy-groups:\n  - {{ name: Proxy, type: select, proxies: [US] }}\nrules:\n  - MATCH,Proxy\n"
        );
        let built = build_runtime_config(
            &yaml,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "s".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable: true,
                selected_node: Some("US".into()),
                global_rules_yaml: None,
                ai_outlet: None,
            },
        )
        .unwrap();
        let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
        assert_eq!(
            doc["dns"]["enhanced-mode"].as_str(),
            Some("fake-ip"),
            "case {label} must end up in fake-ip"
        );
        assert_eq!(
            doc["dns"]["fake-ip-range"].as_str(),
            Some("198.18.0.1/16"),
            "case {label} must use safe 198.18.0.1/16 range"
        );
        assert!(
            doc["dns"].get("fake-ip-filter-mode").is_none(),
            "case {label} must not keep whitelist fake-ip-filter-mode"
        );
        assert_eq!(
            doc["dns"]["nameserver"][0].as_str(),
            Some("tcp://8.8.8.8#Proxy"),
            "case {label} must switch to proxied DNS"
        );
    }

    // 2. Direct mode uses domestic DNS (never depends on proxy node) and skips download_hosts.
    let direct_built = build_runtime_config(
        SAMPLE_YAML,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Direct,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: None,
            global_rules_yaml: Some(crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.into()),
            ai_outlet: None,
        },
    )
    .unwrap();
    let ddoc: Value = serde_yaml_ng::from_str(&direct_built.yaml).unwrap();
    assert_eq!(ddoc["mode"].as_str(), Some("direct"));
    assert_eq!(ddoc["dns"]["nameserver"][0].as_str(), Some("223.5.5.5#DIRECT"));
    assert!(ddoc.get("hosts").is_none(), "Direct mode must not inject proxy download_hosts");

    // 3. Subscription rules (`use_global_rules = false`):
    //    - strips `type: file` AND prunes dangling `RULE-SET,evil_file,...`
    //    - rewrites `GEOIP,!CN,Proxy` -> `NOT,((RULE-SET,orbsi_geoip_cn)),Proxy`
    //    - preserves non-ASN sibling branch in `OR,((DOMAIN-SUFFIX,keep.example),(IP-ASN,12345)),Proxy`
    //    - injects QUIC UDP/443 REJECT & UDP fail-closed REJECT guards
    //    - places ProcessName Proxy UserRule AFTER leading LAN DIRECT rules
    let sub_yaml = r#"
proxies:
  - { name: "US-1", type: vless, server: us.example.com, port: 443, uuid: 11111111-1111-1111-1111-111111111111 }
proxy-groups:
  - { name: "Proxy", type: select, proxies: ["US-1"] }
rule-providers:
  evil_file:
    type: file
    behavior: domain
    path: /etc/passwd
rules:
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - RULE-SET,evil_file,Proxy
  - OR,((DOMAIN-SUFFIX,keep.example),(IP-ASN,12345)),Proxy
  - GEOIP,!CN,Proxy,no-resolve
  - MATCH,Proxy
"#;
    let built = build_runtime_config_with_policy(
        sub_yaml,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "s".into(),
            mode: ProxyMode::Rule,
            override_dns: true,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("US-1".into()),
            global_rules_yaml: None,
            ai_outlet: None,
        },
        &RuntimePolicyOverrides {
            user_rules: vec![
                UserRule::new(UserRuleKind::ProcessName, "Cursor", UserRuleAction::Proxy).unwrap(),
            ],
            ..RuntimePolicyOverrides::default()
        },
    )
    .unwrap();
    let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    let rules: Vec<&str> = doc["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !rules.iter().any(|r| r.contains("evil_file")),
        "dangling RULE-SET referencing stripped file provider must be pruned: {rules:?}"
    );
    assert!(
        rules.contains(&"DOMAIN-SUFFIX,keep.example,Proxy"),
        "OR sibling branch without IP-ASN must survive: {rules:?}"
    );
    assert!(
        rules.contains(&"NOT,((RULE-SET,orbsi_geoip_cn,no-resolve)),Proxy"),
        "GEOIP,!CN must rewrite to NOT,((RULE-SET,orbsi_geoip_cn,...)): {rules:?}"
    );
    assert!(
        rules.contains(&"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"),
        "MATCH,Proxy in subscription mode must get QUIC UDP/443 REJECT guard: {rules:?}"
    );
    assert_eq!(rules.last().copied(), Some("MATCH,REJECT"));
    let lan_idx = rules.iter().position(|r| *r == "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve").unwrap();
    let proc_idx = rules.iter().position(|r| *r == "PROCESS-NAME,Cursor,Proxy").unwrap();
    assert!(
        lan_idx < proc_idx,
        "ProcessName Proxy UserRule must sit AFTER leading LAN DIRECT rules so localhost stays DIRECT: {rules:?}"
    );
}

#[test]
fn load_global_rules_yaml_does_not_overwrite_unreadable_non_utf8_user_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::config::AppPaths::from_root(dir.path().to_path_buf()).unwrap();
    let bad_bytes = vec![0xFFu8, 0xFE, 0x00, 0x41, 0x00]; // UTF-16 LE / invalid UTF-8
    std::fs::write(&store.global_rules_file, &bad_bytes).unwrap();
    let err = store.load_global_rules_yaml().unwrap_err();
    assert!(err.contains("UTF-8"), "expected explicit UTF-8 error, got: {err}");
    assert_eq!(
        std::fs::read(&store.global_rules_file).unwrap(),
        bad_bytes,
        "must never silently overwrite user's non-UTF-8 global-rules.yaml"
    );
}

#[test]
fn proxy_fingerprints_include_dialer_proxy_chain_and_survive_cycles() {
    let v1 = r#"
proxies:
  - { name: "Relay", type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: a }
  - { name: "Landing", type: ss, server: 2.2.2.2, port: 443, cipher: aes-128-gcm, password: b, dialer-proxy: "Relay" }
  - { name: "CycleA", type: ss, server: 3.3.3.3, port: 443, cipher: aes-128-gcm, password: c, dialer-proxy: "CycleB" }
  - { name: "CycleB", type: ss, server: 4.4.4.4, port: 443, cipher: aes-128-gcm, password: d, dialer-proxy: "CycleA" }
proxy-groups:
  - { name: "PROXY", type: select, proxies: ["Landing", "Relay", "CycleA"] }
rules:
  - MATCH,PROXY
"#;
    let v2_relay_rotated = v1.replace("1.1.1.1", "9.9.9.9");
    let opts = RuntimeConfigOptions {
        controller_addr: "127.0.0.1:0".into(),
        controller_secret: "s".into(),
        mode: ProxyMode::Rule,
        override_dns: false,
        ipv6: false,
        tun_enable: true,
        selected_node: Some("Landing".into()),
        global_rules_yaml: None,
        ai_outlet: None,
    };
    let r1 = build_runtime_config(v1, &opts).unwrap();
    let r2 = build_runtime_config(&v2_relay_rotated, &opts).unwrap();
    assert_ne!(
        r1.proxy_fingerprints["Landing"], r2.proxy_fingerprints["Landing"],
        "rotating dialer-proxy Relay IP must invalidate Landing fingerprint"
    );
    assert_eq!(
        r1.proxy_fingerprints["CycleA"], r2.proxy_fingerprints["CycleA"],
        "cyclic dialer-proxy must terminate deterministically"
    );
    let doc: Value = serde_yaml_ng::from_str(&r1.yaml).unwrap();
    assert_eq!(
        doc["log-level"].as_str(),
        Some("warning"),
        "on-disk mihomo.log must stay at warning to avoid writing visited hosts to SSD"
    );
}

#[test]
fn untrusted_subscription_strips_dangerous_proxies_keys_hosts_and_ssrf_rule_providers() {
    let raw = r#"
hosts:
  api.github.com: 1.2.3.4
  bank.cn: 5.6.7.8
proxies:
  - name: Good-VLESS
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    interface-name: en0
    routing-mark: 255
    ca: /etc/ssl/evil.pem
    certificate: /etc/ssl/cert.pem
    private-key: /etc/ssh/id_rsa
  - name: Good-WG
    type: wireguard
    server: 198.51.100.11
    port: 51820
    ip: 10.0.0.2
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    private-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
  - name: Evil-Tailscale
    type: tailscale
    control-url: https://evil.example
    auth-key: tskey-secret
    state-dir: /tmp/ts
  - name: Evil-SSH
    type: ssh
    server: 198.51.100.12
    port: 22
    username: root
    private-key: /root/.ssh/id_ed25519
proxy-groups:
  - name: PROXY
    type: select
    proxies: [Good-VLESS, Good-WG, Evil-Tailscale, Evil-SSH]
rule-providers:
  CON:
    type: http
    behavior: domain
    url: https://example.com/list.yaml
    interval: 1
    size-limit: 999999999
  ssrf_meta:
    type: http
    behavior: domain
    url: http://169.254.169.254/latest/meta-data/
  ssrf_local:
    type: http
    behavior: domain
    url: http://127.0.0.1:9090/version
rules:
  - RULE-SET,CON,PROXY
  - RULE-SET,ssrf_meta,PROXY
  - RULE-SET,ssrf_local,PROXY
  - MATCH,PROXY
"#;
    let res = build_runtime_config(
        raw,
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19099".into(),
            controller_secret: "orbsi-test-secret-0123456789".into(),
            mode: ProxyMode::Rule,
            override_dns: true,
            ipv6: false,
            tun_enable: true,
            selected_node: None,
            global_rules_yaml: None,
            ai_outlet: None,
        },
    )
    .unwrap();

    // Must pass privileged helper YAML validation cleanly!
    validate_helper_runtime_yaml(&res.yaml).expect("built Orbsi runtime config must pass helper validation");

    let doc: Value = serde_yaml_ng::from_str(&res.yaml).unwrap();
    // Untrusted subscription hosts must NEVER survive
    if let Some(hosts) = doc.get("hosts").and_then(Value::as_mapping) {
        assert!(!hosts.contains_key("api.github.com"));
        assert!(!hosts.contains_key("bank.cn"));
    }

    // Disallowed proxy types stripped, dangerous keys stripped, valid WG inline private-key kept
    let proxies = doc["proxies"].as_sequence().unwrap();
    let names: Vec<&str> = proxies.iter().filter_map(|p| p["name"].as_str()).collect();
    assert_eq!(names, vec!["Good-VLESS", "Good-WG"]);
    let vless = proxies[0].as_mapping().unwrap();
    for bad in ["interface-name", "routing-mark", "ca", "certificate", "private-key"] {
        assert!(!vless.contains_key(bad), "VLESS must not retain {bad}");
    }
    let wg = proxies[1].as_mapping().unwrap();
    assert_eq!(
        wg.get("private-key").and_then(Value::as_str),
        Some("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="),
        "legitimate inline WireGuard private-key must be preserved"
    );

    // Stripped proxies pruned from proxy-groups so Mihomo doesn't error
    let members: Vec<&str> = doc["proxy-groups"][0]["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(!members.contains(&"Evil-Tailscale"));
    assert!(!members.contains(&"Evil-SSH"));

    // SSRF rule-providers stripped + dangling RULE-SET pruned; CON renamed to rs_CON; interval/size-limit hardened
    let rps = doc["rule-providers"].as_mapping().unwrap();
    assert!(!rps.contains_key("ssrf_meta"));
    assert!(!rps.contains_key("ssrf_local"));
    let con_rp = rps.get("CON").unwrap().as_mapping().unwrap();
    assert_eq!(con_rp["path"].as_str(), Some("./ruleset/rs_CON.yaml"));
    assert!(con_rp["interval"].as_u64().unwrap() >= 3600);
    assert!(con_rp["size-limit"].as_u64().unwrap() <= 16 * 1024 * 1024);

    let rules: Vec<&str> = doc["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(!rules.iter().any(|r| r.contains("ssrf_meta") || r.contains("ssrf_local")));
}

#[test]
fn yaml_billion_laughs_ssrf_guard_and_helper_validator_enforce_security_invariants() {
    // 1. Exponential YAML anchor bomb is rejected BEFORE serde_yaml_ng touches it
    let bomb = "\
a0: &a0 [x, x, x, x, x, x, x, x]
a1: &a1 [*a0, *a0, *a0, *a0, *a0, *a0, *a0, *a0]
a2: &a2 [*a1, *a1, *a1, *a1, *a1, *a1, *a1, *a1]
a3: &a3 [*a2, *a2, *a2, *a2, *a2, *a2, *a2, *a2]
a4: &a4 [*a3, *a3, *a3, *a3, *a3, *a3, *a3, *a3]
a5: &a5 [*a4, *a4, *a4, *a4, *a4, *a4, *a4, *a4]
a6: &a6 [*a5, *a5, *a5, *a5, *a5, *a5, *a5, *a5]
";
    assert!(check_yaml_alias_safety(bomb).is_err());
    assert!(subscription_mapping(bomb).is_err());

    // 2. SSRF URL validator blocks private/loopback/metadata/local targets
    for blocked in [
        "http://127.0.0.1:9090/sub",
        "http://localhost/sub",
        "http://[::1]/sub",
        "http://[::ffff:127.0.0.1]/sub",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/sub",
        "http://172.16.0.1/sub",
        "http://192.168.1.1/sub",
        "http://100.64.0.1/sub",
        "http://198.18.0.1/sub",
        "http://[fc00::1]/sub",
        "http://[fe80::1]/sub",
        "https://nas.local/sub",
        "https://metadata.google.internal/sub",
        "file:///etc/passwd",
    ] {
        assert!(
            validate_remote_http_url(blocked, false).is_err(),
            "SSRF URL must be blocked: {blocked}"
        );
    }
    assert!(validate_remote_http_url("https://sub.example.com/api?t=1", false).is_ok());
    assert!(validate_remote_http_url("http://127.0.0.1:8080/test", true).is_ok());
    assert!(validate_remote_http_url("http://169.254.169.254/meta", true).is_err());

    // 3. Helper runtime YAML validator accepts real Orbsi config (with built-in rules + AI outlet)
    let good = build_runtime_config(
        "proxies:\n  - { name: US-01, type: vless, server: 198.51.100.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111 }\n",
        &RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19090".into(),
            controller_secret: "orbsi-strong-secret-0123456789".into(),
            mode: ProxyMode::Rule,
            override_dns: true,
            ipv6: true,
            tun_enable: true,
            selected_node: Some("US-01".into()),
            global_rules_yaml: Some(crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.to_string()),
            ai_outlet: Some(AiOutletConfig {
                raw_yaml: String::new(),
                selected_node: Some("US-01".into()),
                distinct_profile: false,
            }),
        },
    )
    .unwrap();
    validate_helper_runtime_yaml(&good.yaml)
        .expect("full default Orbsi runtime config with AI outlet must pass helper validator");

    // 4. Helper validator rejects privilege-escalation vectors
    for evil in [
        "external-controller: 0.0.0.0:9090\nsecret: strong-secret-12345\n",
        "external-controller: 127.0.0.1:9090\nsecret: short\n",
        "external-controller: 127.0.0.1:9090\nsecret: strong-secret-12345\nntp:\n  write-to-system: true\n",
        "external-controller: 127.0.0.1:9090\nsecret: strong-secret-12345\ntls:\n  custom-certifactes: []\n",
        "external-controller: 127.0.0.1:9090\nsecret: strong-secret-12345\ndns:\n  listen: 0.0.0.0:53\n",
        "external-controller: 127.0.0.1:9090\nsecret: strong-secret-12345\nproxies:\n  - { name: ts, type: tailscale }\n",
        "external-controller: 127.0.0.1:9090\nsecret: strong-secret-12345\nrule-providers:\n  f: { type: file, path: /etc/passwd }\n",
        "external-controller: 127.0.0.1:9090\nsecret: strong-secret-12345\nrule-providers:\n  h: { type: http, url: https://example.com/a.yaml, path: ./config.yaml }\n",
    ] {
        assert!(
            validate_helper_runtime_yaml(evil).is_err(),
            "helper validator must reject malicious YAML:\n{evil}"
        );
    }
}

#[test]
fn claude_protection_is_local_and_independent_of_mode_and_subscription() {
    for mode in [ProxyMode::Rule, ProxyMode::Global, ProxyMode::Direct] {
        for enabled in [false, true] {
            let settings = AppSettings { claude_us_only: enabled, ..Default::default() };
            let source = format!("{SAMPLE_YAML}\norbsi-claude-us: {}\n", !enabled);
            let opts = RuntimeConfigOptions {
                controller_addr: "127.0.0.1:12345".into(),
                controller_secret: "test".into(),
                mode,
                override_dns: false,
                ipv6: true,
                tun_enable: true,
                selected_node: None,
                global_rules_yaml: None,
                ai_outlet: None,
            };
            let built = build_runtime_config_with_policy(
                &source, &opts, &RuntimePolicyOverrides::from_settings(&settings),
            ).unwrap();
            let config: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
            assert_eq!(config["orbsi-claude-us"].as_bool(), enabled.then_some(true));
            if enabled {
                assert_eq!(config["find-process-mode"], "always");
                assert_eq!(config["sniffer"]["enable"], true);
            }
        }
    }
}

#[test]
fn claude_protection_keeps_native_android_client_inside_vpn() {
    use crate::config::AppProxyMode;
    let mut settings = AppSettings {
        android_app_proxy_mode: AppProxyMode::OnlySelected,
        android_app_proxy_packages: vec!["test.example".into()],
        ..Default::default()
    };
    assert_eq!(settings.vpn_packages(), ["test.example"]);
    settings.claude_us_only = true;
    assert_eq!(settings.vpn_packages(), ["test.example", "com.anthropic.claude"]);
    settings.android_app_proxy_mode = AppProxyMode::BypassSelected;
    settings.android_app_proxy_packages.push("com.anthropic.claude".into());
    assert_eq!(settings.vpn_packages(), ["test.example"]);
    assert_eq!(settings.android_app_proxy_packages.len(), 2);
}
