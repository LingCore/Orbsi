use serde_yaml_ng::{Mapping, Value};
use std::collections::HashSet;

use super::uri::percent_decode_simple;
use crate::config::{ProxyMode, UserRule, UserRuleAction, UserRuleKind};

/// Encodes characters that have special syntactic meaning inside Mihomo DNS URL fragments
/// (`#proxy&param=val`), keeping ASCII, spaces, CJK, and emoji readable.
pub(super) fn encode_dns_proxy_tag(primary_group: &str) -> String {
    let mut out = String::with_capacity(primary_group.len());
    for ch in primary_group.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '#' => out.push_str("%23"),
            '&' => out.push_str("%26"),
            '?' => out.push_str("%3F"),
            '=' => out.push_str("%3D"),
            _ => out.push(ch),
        }
    }
    out
}

fn value_contains_geo_dat_ref(val: &Value) -> bool {
    match val {
        Value::String(s) => {
            let lower = s.trim().to_ascii_lowercase();
            lower.starts_with("geosite:") || lower.starts_with("geoip:")
        }
        Value::Sequence(seq) => seq.iter().any(value_contains_geo_dat_ref),
        Value::Mapping(map) => map
            .iter()
            .any(|(k, v)| value_contains_geo_dat_ref(k) || value_contains_geo_dat_ref(v)),
        _ => false,
    }
}

fn value_contains_system_dns(val: &Value) -> bool {
    match val {
        Value::String(s) => {
            let base = s.trim().split('#').next().unwrap_or("").trim().to_ascii_lowercase();
            matches!(base.as_str(), "system" | "dhcp://system")
        }
        Value::Sequence(seq) => seq.iter().any(value_contains_system_dns),
        Value::Mapping(map) => map.values().any(value_contains_system_dns),
        _ => false,
    }
}

pub(super) fn value_contains_missing_rule_set(val: &Value, active_providers: &HashSet<String>) -> bool {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            // Mihomo `nameserver-policy` / `fake-ip-filter` supports `rule-set:a,b`
            if let Some(rest) = trimmed
                .strip_prefix("rule-set:")
                .or_else(|| trimmed.strip_prefix("RULE-SET:"))
            {
                rest.split(',')
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                    .any(|name| !active_providers.contains(name))
            } else {
                false
            }
        }
        Value::Sequence(seq) => seq
            .iter()
            .any(|item| value_contains_missing_rule_set(item, active_providers)),
        Value::Mapping(map) => map.iter().any(|(k, v)| {
            value_contains_missing_rule_set(k, active_providers)
                || value_contains_missing_rule_set(v, active_providers)
        }),
        _ => false,
    }
}

pub(super) fn collect_active_rule_providers(map: &Mapping) -> HashSet<String> {
    map.get(Value::String("rule-providers".into()))
        .and_then(|v| v.as_mapping())
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn collect_valid_dns_proxy_targets(map: &Mapping) -> HashSet<String> {
    let mut valid: HashSet<String> = ["DIRECT", "GLOBAL"].into_iter().map(String::from).collect();
    if let Some(seq) = map.get("proxy-groups").and_then(Value::as_sequence) {
        for g in seq {
            if let Some(name) = g.get("name").and_then(Value::as_str) {
                valid.insert(name.trim().to_owned());
            }
        }
    }
    if let Some(seq) = map.get("proxies").and_then(Value::as_sequence) {
        for p in seq {
            if let Some(name) = p.get("name").and_then(Value::as_str) {
                valid.insert(name.trim().to_owned());
            }
        }
    }
    valid
}

/// Returns true if a `proxy-server-nameserver` entry is an unproxied (`#DIRECT` or bare) overseas
/// public resolver that is blocked/throttled by the GFW in Mainland China (e.g. `1.1.1.1`,
/// `8.8.8.8`, `dns.google`, `cloudflare-dns.com`). Keeping those in `proxy-server-nameserver`
/// stalls or spams failed TLS handshakes during cold proxy bootstrap.
fn is_unproxied_overseas_bootstrap_dns(raw: &str) -> bool {
    let trimmed = raw.trim();
    let (base, frag) = match trimmed.split_once('#') {
        Some((b, f)) => (b.trim(), Some(f.trim())),
        None => (trimmed, None),
    };
    let is_direct = match frag {
        None => true,
        Some(f) => {
            let tag = f.split('&').next().unwrap_or("").trim();
            tag.is_empty() || tag.eq_ignore_ascii_case("DIRECT")
        }
    };
    if !is_direct {
        return false;
    }
    let lower = base.to_ascii_lowercase();
    const BLOCKED_OVERSEAS_DNS: &[&str] = &[
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "dns.google",
        "cloudflare-dns.com",
        "one.one.one.one",
        "dns.quad9.net",
        "doh.opendns.com",
    ];
    BLOCKED_OVERSEAS_DNS.iter().any(|marker| lower.contains(marker))
}

/// Rewrites any `#<group>` fragment on a DNS server string (or array of strings) to
/// `#<encoded_primary>` when `<group>` does not exist in the active runtime config.
fn repair_dns_value_proxy_tags(
    val: &mut Value,
    valid_targets: &HashSet<String>,
    encoded_primary: &str,
) {
    match val {
        Value::String(s) => {
            if let Some((base, frag)) = s.split_once('#') {
                let (raw_tag, rest) = match frag.split_once('&') {
                    Some((t, r)) => (t.trim(), Some(r)),
                    None => (frag.trim(), None),
                };
                if !raw_tag.is_empty() {
                    let decoded = percent_decode_simple(raw_tag);
                    if !valid_targets.contains(raw_tag) && !valid_targets.contains(decoded.trim()) {
                        *s = match rest {
                            Some(r) => format!("{base}#{encoded_primary}&{r}"),
                            None => format!("{base}#{encoded_primary}"),
                        };
                    }
                }
            }
        }
        Value::Sequence(seq) => {
            for item in seq.iter_mut() {
                repair_dns_value_proxy_tags(item, valid_targets, encoded_primary);
            }
        }
        Value::Mapping(map) => {
            for (_, v) in map.iter_mut() {
                repair_dns_value_proxy_tags(v, valid_targets, encoded_primary);
            }
        }
        _ => {}
    }
}

/// Sanitizes an imported subscription's `dns:` block when `override_dns == false` and TUN is active:
/// - Missing `dns:`, `dns.enable: false`, empty `nameserver`, unbundled `geosite:`/`geoip:` refs,
///   `fallback-filter.geosite`, `fallback-filter.geoip: true` (including Mihomo's implicit default
///   `geoip: true` whenever `dns.fallback` is non-empty!), or `rule-set:` refs missing from active
///   `rule-providers` all fall back cleanly to Orbsi's instant `fake-ip` DNS so Mihomo boots in
///   milliseconds without stalling on `MMDB invalid, remove and download`.
/// - Valid self-contained custom `dns:` blocks are preserved with `ipv6` aligned, unreachable
///   direct overseas resolvers pruned from `proxy-server-nameserver`, and stale `#group` tags repaired.
pub(super) fn harden_imported_dns(
    map: &mut Mapping,
    ipv6: bool,
    mode: ProxyMode,
    primary_group: &str,
    ai_group: Option<&str>,
    active_providers: &HashSet<String>,
) {
    let key = Value::String("dns".into());
    let needs_replacement = match map.get(&key) {
        Some(Value::Mapping(dns_map)) => {
            let disabled = dns_map
                .get(Value::String("enable".into()))
                .and_then(|v| v.as_bool())
                == Some(false);
            let missing_nameserver = dns_map
                .get(Value::String("nameserver".into()))
                .and_then(|v| v.as_sequence())
                .is_none_or(|s| s.is_empty());
            let has_fallback = dns_map
                .get(Value::String("fallback".into()))
                .and_then(|v| v.as_sequence())
                .is_some_and(|s| !s.is_empty());
            let fallback_filter = dns_map
                .get(Value::String("fallback-filter".into()))
                .and_then(|v| v.as_mapping());
            // In Mihomo, ANY non-empty `dns.fallback` defaults `fallback-filter.geoip` to `true`,
            // synchronously downloading `country.mmdb` from GitHub before opening the controller!
            let fallback_uses_mmdb = match fallback_filter
                .and_then(|ff| ff.get(Value::String("geoip".into())))
                .and_then(|v| v.as_bool())
            {
                Some(true) => true,
                Some(false) => false,
                None => has_fallback,
            };
            let fallback_uses_geosite = fallback_filter
                .and_then(|ff| ff.get(Value::String("geosite".into())))
                .and_then(|v| v.as_sequence())
                .is_some_and(|s| !s.is_empty());
            let uses_unbundled_geo = fallback_uses_mmdb
                || fallback_uses_geosite
                || dns_map
                    .get(Value::String("nameserver-policy".into()))
                    .is_some_and(value_contains_geo_dat_ref)
                || dns_map
                    .get(Value::String("fake-ip-filter".into()))
                    .is_some_and(value_contains_geo_dat_ref);
            let uses_missing_ruleset = dns_map
                .get(Value::String("nameserver-policy".into()))
                .is_some_and(|v| value_contains_missing_rule_set(v, active_providers))
                || dns_map
                    .get(Value::String("fake-ip-filter".into()))
                    .is_some_and(|v| value_contains_missing_rule_set(v, active_providers));
            let uses_system_dns = [
                "nameserver",
                "default-nameserver",
                "direct-nameserver",
                "proxy-server-nameserver",
                "nameserver-policy",
            ]
            .iter()
            .any(|k| {
                dns_map
                    .get(Value::String((*k).into()))
                    .is_some_and(value_contains_system_dns)
            });
            disabled || missing_nameserver || uses_unbundled_geo || uses_missing_ruleset || uses_system_dns
        }
        _ => true,
    };

    if needs_replacement {
        map.insert(
            key,
            build_stable_tun_dns(ipv6, false, mode, primary_group, ai_group, active_providers),
        );
        return;
    }

    let valid_targets = collect_valid_dns_proxy_targets(map);
    let encoded_primary = encode_dns_proxy_tag(primary_group);
    if let Some(Value::Mapping(dns_map)) = map.get_mut(&key) {
        dns_map.insert(Value::String("enable".into()), Value::Bool(true));
        dns_map.insert(Value::String("ipv6".into()), Value::Bool(ipv6));
        for field in ["nameserver", "direct-nameserver", "proxy-server-nameserver", "nameserver-policy"] {
            if let Some(v) = dns_map.get_mut(Value::String(field.into())) {
                repair_dns_value_proxy_tags(v, &valid_targets, &encoded_primary);
            }
        }
        let default_ns_key = Value::String("default-nameserver".into());
        let missing_default_ns = dns_map
            .get(&default_ns_key)
            .and_then(|v| v.as_sequence())
            .is_none_or(|s| s.is_empty());
        if missing_default_ns {
            dns_map.insert(
                default_ns_key,
                Value::Sequence(vec![
                    Value::String("223.5.5.5".into()),
                    Value::String("119.29.29.29".into()),
                ]),
            );
        }
        let proxy_ns_key = Value::String("proxy-server-nameserver".into());
        let current_proxy_ns: Vec<Value> = dns_map
            .get(&proxy_ns_key)
            .and_then(|v| v.as_sequence())
            .into_iter()
            .flatten()
            .filter(|v| {
                v.as_str()
                    .is_none_or(|s| !is_unproxied_overseas_bootstrap_dns(s))
            })
            .cloned()
            .collect();
        let has_domestic_proxy_ns = current_proxy_ns.iter().any(|v| {
            v.as_str().is_some_and(|s| {
                let l = s.to_ascii_lowercase();
                l.contains("223.5.5.5")
                    || l.contains("223.6.6.6")
                    || l.contains("119.29.29.29")
                    || l.contains("1.12.12.12")
                    || l.contains("alidns.com")
                    || l.contains("doh.pub")
            })
        });
        if current_proxy_ns.is_empty() {
            dns_map.insert(
                proxy_ns_key,
                Value::Sequence(vec![
                    Value::String("223.5.5.5#DIRECT".into()),
                    Value::String("119.29.29.29#DIRECT".into()),
                ]),
            );
        } else if !has_domestic_proxy_ns {
            let mut merged = vec![
                Value::String("223.5.5.5#DIRECT".into()),
                Value::String("119.29.29.29#DIRECT".into()),
            ];
            merged.extend(current_proxy_ns);
            dns_map.insert(proxy_ns_key, Value::Sequence(merged));
        } else {
            dns_map.insert(proxy_ns_key, Value::Sequence(current_proxy_ns));
        }

        // When imported DNS enables `respect-rules: true` without `direct-nameserver`, domestic
        // `DIRECT` domains would otherwise fall back to proxied overseas `nameserver` (routing CN
        // sites to overseas CDNs). Ensure fast domestic `#DIRECT` resolvers are present.
        let respects_rules = dns_map
            .get(Value::String("respect-rules".into()))
            .and_then(|v| v.as_bool())
            == Some(true);
        let direct_ns_key = Value::String("direct-nameserver".into());
        let missing_direct_ns = dns_map
            .get(&direct_ns_key)
            .and_then(|v| v.as_sequence())
            .is_none_or(|s| s.is_empty());
        if respects_rules && missing_direct_ns {
            dns_map.insert(
                direct_ns_key,
                Value::Sequence(vec![
                    Value::String("223.5.5.5#DIRECT".into()),
                    Value::String("119.29.29.29#DIRECT".into()),
                ]),
            );
        }

        // When preserving an imported `fake-ip` DNS config, ensure captive portal, NTP, APNs,
        // Windows NCSI, local SSO, and RFC local domains are excluded from synthetic Fake-IPs.
        let is_fake_ip = dns_map
            .get(Value::String("enhanced-mode".into()))
            .and_then(|v| v.as_str())
            .is_some_and(|m| m.eq_ignore_ascii_case("fake-ip"));
        if is_fake_ip {
            let filter_key = Value::String("fake-ip-filter".into());
            let entry = dns_map
                .entry(filter_key)
                .or_insert_with(|| Value::Sequence(Vec::new()));
            if let Some(seq) = entry.as_sequence_mut() {
                let existing: HashSet<String> = seq
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                    .collect();
                for domain in ESSENTIAL_FAKE_IP_FILTERS {
                    if !existing.contains(&domain.to_ascii_lowercase()) {
                        seq.push(Value::String((*domain).into()));
                    }
                }
            }
        }

        // When a dedicated AI outlet is active, resolve AI & anti-fraud domains through the AI
        // group so DNS geo-locality matches the AI node's egress IP and never leaks via daily DNS.
        if let Some(ai_grp) = ai_group {
            let policy_key = Value::String("nameserver-policy".into());
            let entry = dns_map
                .entry(policy_key)
                .or_insert_with(|| Value::Mapping(Mapping::new()));
            if !entry.is_mapping() {
                *entry = Value::Mapping(Mapping::new());
            }
            if let Some(policy) = entry.as_mapping_mut() {
                insert_ai_dns_policies(policy, ai_grp);
            }
        }
    }
}

const ESSENTIAL_FAKE_IP_FILTERS: &[&str] = &[
    "*.lan",
    "*.local",
    "*.localhost",
    "*.test",
    "+.home.arpa",
    "+.corp",
    "+.internal",
    "+.intranet",
    "+.ts.net",
    "host.docker.internal",
    "+.docker.internal",
    "captive.apple.com",
    "+.captive.apple.com",
    "time.apple.com",
    "+.time.apple.com",
    "time.windows.com",
    "+.push.apple.com",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "localhost.ptlogin2.qq.com",
    "localhost.sec.qq.com",
    "localhost.work.weixin.qq.com",
    "+.stun.*.*",
    "+.stun.*.*.*",
    "+.stun.*.*.*.*",
    "lens.l.google.com",
    "*.srv.nintendo.net",
    "+.stun.playstation.net",
    "xbox.*.*.microsoft.com",
    "*.*.xboxlive.com",
];

pub(super) fn insert_ai_dns_policies(policy: &mut Mapping, ai_group: &str) {
    let ai_tag = encode_dns_proxy_tag(ai_group);
    let ai_dns = vec![
        Value::String(format!("tcp://8.8.8.8#{ai_tag}")),
        Value::String(format!("tcp://1.1.1.1#{ai_tag}")),
    ];
    for domain in [
        "+.anthropic.com",
        "+.anthropic.ai",
        "+.anthropic.team",
        "+.anthropicusercontent.com",
        "+.claude.ai",
        "+.claude.com",
        "+.claude.app",
        "+.claude.dev",
        "+.clau.de",
        "+.claudeusercontent.com",
        "+.claudemcpclient.com",
        "+.claudemcpcontent.com",
        "+.modelcontextprotocol.io",
        "+.openai.com",
        "+.openai.org",
        "+.chatgpt.com",
        "+.chatgpt.site",
        "+.chatgpt-team.site",
        "+.chat.com",
        "+.sora.com",
        "+.oaistatic.com",
        "+.oaistatsig.com",
        "+.oaiusercontent.com",
        "+.gemini.google.com",
        "+.aistudio.google.com",
        "+.generativelanguage.googleapis.com",
        "+.notebooklm.google.com",
        "+.deepmind.google",
        "+.cursor.sh",
        "+.cursor.com",
        "+.perplexity.ai",
        "+.grok.com",
        "+.x.ai",
        "+.siftscience.com",
        "+.sift.com",
        "+.withpersona.com",
        "+.auth0.com",
        "+.workos.com",
        "+.stripe.com",
        "+.stripe.network",
        "+.stripecdn.com",
        "+.statsig.com",
        "+.statsigapi.net",
        "+.statsigcdn.com",
        "+.featuregates.org",
        "+.beyondwickedmapping.org",
        "+.assetsconfigcdn.org",
        "+.arkoselabs.com",
        "+.hcaptcha.com",
    ] {
        // Also remove any bare non-prefixed duplicate (e.g. `openai.auth0.com`) if covered, while
        // explicitly setting the `+.` policy so AI domains never leak via daily nameserver-policy.
        policy.insert(Value::String(domain.into()), Value::Sequence(ai_dns.clone()));
    }
    for exact in [
        "openai.auth0.com",
        "anthropic.auth0.com",
        crate::global_rules::CHALLENGE_HOST,
        "a.nel.cloudflare.com",
        "servd-anthropic-website.b-cdn.net",
        "openaiapi-site.azureedge.net",
        "openaiassets.blob.core.windows.net",
        "openaicomproductionae4b.blob.core.windows.net",
        "production-openaicom-storage.azureedge.net",
    ] {
        policy.insert(Value::String(exact.into()), Value::Sequence(ai_dns.clone()));
    }
}

/// Builds Orbsi's low-latency, poison-proof `fake-ip` TUN DNS block:
/// - Answers overseas domains in <3ms (`198.18.0.1/16`), eliminating the 200–1000ms serial TCP DNS
///   handshake delay AND preventing Windows multi-homed (`SMHNR`) fallback to poisoned LAN DNS.
/// - Excludes LAN, Captive Portal, APNs, NTP, STUN, local SSO, and (in non-Global mode) offline
///   bundled `.mrs` domestic rulesets (`private_domain`, `cn_domain`, `icloud`, `apple_cn`) from
///   Fake-IP so domestic and system traffic always receives real IPs via `#DIRECT` CN resolvers.
/// - Pairs with hardened `sniffer.override-destination: true` so even browser-cached Fake-IPs from
///   prior sessions self-heal instantaneously via TLS/HTTP/QUIC SNI.
pub(super) fn build_stable_tun_dns(
    ipv6: bool,
    encrypted_domestic_doh: bool,
    mode: ProxyMode,
    primary_group: &str,
    ai_group: Option<&str>,
    active_providers: &HashSet<String>,
) -> Value {
    let domestic_dns: Vec<Value> = if encrypted_domestic_doh {
        vec![
            Value::String("https://223.5.5.5/dns-query#DIRECT".into()),
            Value::String("https://1.12.12.12/dns-query#DIRECT".into()),
        ]
    } else {
        vec![
            Value::String("223.5.5.5#DIRECT".into()),
            Value::String("119.29.29.29#DIRECT".into()),
        ]
    };

    let mut fake_ip_filter: Vec<Value> = ESSENTIAL_FAKE_IP_FILTERS
        .iter()
        .map(|d| Value::String((*d).into()))
        .collect();

    let mut policy = Mapping::new();
    // Private/LAN/intranet domains must resolve via physical local DNS on desktop instead of
    // public AliDNS/DNSPod which always return NXDOMAIN for NAS/routers/corp.
    // On Windows, `dhcp://system` enumerates non-TUN adapters; on macOS, `dhcp://system` reads
    // `/etc/resolv.conf` (which `tun.dns-mode: native` sets to blacklisted `198.18.0.2`), so we
    // target the active physical interface (`dhcp://en0`) with domestic DNS fallback.
    #[cfg(windows)]
    let lan_dns: Vec<Value> = vec![Value::String("dhcp://system".into())];
    #[cfg(target_os = "macos")]
    let lan_dns: Vec<Value> = {
        let mut servers = Vec::with_capacity(domestic_dns.len() + 1);
        if let Some(iface) = crate::macos::primary_physical_interface() {
            servers.push(Value::String(format!("dhcp://{iface}")));
        }
        servers.extend(domestic_dns.clone());
        servers
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let lan_dns: Vec<Value> = domestic_dns.clone();
    for domain in [
        "+.lan",
        "+.local",
        "+.home.arpa",
        "+.corp",
        "+.internal",
        "+.intranet",
        "+.ts.net",
    ] {
        policy.insert(
            Value::String(domain.into()),
            Value::Sequence(lan_dns.clone()),
        );
    }
    for domain in [
        "captive.apple.com",
        "+.captive.apple.com",
        "+.msftconnecttest.com",
        "+.msftncsi.com",
    ] {
        policy.insert(
            Value::String(domain.into()),
            Value::Sequence(domestic_dns.clone()),
        );
    }

    if active_providers.contains("private_domain") {
        fake_ip_filter.push(Value::String("rule-set:private_domain".into()));
        #[cfg(windows)]
        let private_dns = {
            let mut v = vec![Value::String("dhcp://system".into())];
            v.extend(domestic_dns.clone());
            v
        };
        #[cfg(target_os = "macos")]
        let private_dns = lan_dns.clone();
        #[cfg(not(any(windows, target_os = "macos")))]
        let private_dns = domestic_dns.clone();
        policy.insert(
            Value::String("rule-set:private_domain".into()),
            Value::Sequence(private_dns),
        );
    }

    if mode != ProxyMode::Global {
        for rs in ["cn_domain", "icloud", "apple_cn"] {
            if active_providers.contains(rs) {
                let token = format!("rule-set:{rs}");
                fake_ip_filter.push(Value::String(token.clone()));
                policy.insert(Value::String(token), Value::Sequence(domestic_dns.clone()));
            }
        }
        for domain in [
            "+.cn",
            "+.baidu.com",
            "+.qq.com",
            "+.weixin.qq.com",
            "+.taobao.com",
            "+.tmall.com",
            "+.jd.com",
            "+.bilibili.com",
            "+.zhihu.com",
            "+.douyin.com",
            "+.aliyun.com",
            "+.163.com",
            "+.weibo.com",
            "+.alipay.com",
        ] {
            if !active_providers.contains("cn_domain") {
                fake_ip_filter.push(Value::String(domain.into()));
            }
            policy.insert(
                Value::String(domain.into()),
                Value::Sequence(domestic_dns.clone()),
            );
        }
    }

    if let Some(ai_grp) = ai_group {
        insert_ai_dns_policies(&mut policy, ai_grp);
    }

    let proxy_tag = encode_dns_proxy_tag(primary_group);

    let mut dns = Mapping::new();
    dns.insert(Value::String("enable".into()), Value::Bool(true));
    dns.insert(
        Value::String("cache-algorithm".into()),
        Value::String("arc".into()),
    );
    dns.insert(Value::String("prefer-h3".into()), Value::Bool(false));
    dns.insert(Value::String("ipv6".into()), Value::Bool(ipv6));
    dns.insert(
        Value::String("enhanced-mode".into()),
        Value::String("fake-ip".into()),
    );
    dns.insert(
        Value::String("fake-ip-range".into()),
        Value::String("198.18.0.1/16".into()),
    );
    dns.insert(
        Value::String("fake-ip-filter".into()),
        Value::Sequence(fake_ip_filter),
    );
    dns.insert(Value::String("respect-rules".into()), Value::Bool(true));
    dns.insert(
        Value::String("direct-nameserver-follow-policy".into()),
        Value::Bool(false),
    );
    dns.insert(
        Value::String("default-nameserver".into()),
        Value::Sequence(vec![
            Value::String("223.5.5.5".into()),
            Value::String("119.29.29.29".into()),
        ]),
    );
    dns.insert(
        Value::String("proxy-server-nameserver".into()),
        Value::Sequence(domestic_dns.clone()),
    );
    dns.insert(
        Value::String("direct-nameserver".into()),
        Value::Sequence(domestic_dns),
    );
    dns.insert(
        Value::String("nameserver-policy".into()),
        Value::Mapping(policy),
    );
    dns.insert(
        Value::String("nameserver".into()),
        Value::Sequence(vec![
            Value::String(format!("tcp://8.8.8.8#{proxy_tag}")),
            Value::String(format!("tcp://1.1.1.1#{proxy_tag}")),
        ]),
    );
    Value::Mapping(dns)
}

/// The per-protocol flag overrides the top-level flag in Mihomo. Merge the
/// ports into imported lists so a subscription cannot silently disable SNI on
/// 443 while still retaining its non-standard ports.
pub(super) fn ensure_sniffer(map: &mut Mapping) {
    let fake_ip = map["dns"]["enhanced-mode"]
        .as_str()
        .is_some_and(|mode| mode.eq_ignore_ascii_case("fake-ip"));
    let sniffer = mapping_entry(map, "sniffer");
    for key in [
        "enable",
        "force-dns-mapping",
        "parse-pure-ip",
        "override-destination",
    ] {
        sniffer.insert(key.into(), true.into());
    }

    let sniff = mapping_entry(sniffer, "sniff");
    for protocol in ["HTTP", "TLS", "QUIC"] {
        // Mihomo treats protocol keys case-insensitively; two differently
        // cased entries would otherwise compete in a Go map.
        let aliases: Vec<_> = sniff
            .keys()
            .filter(|key| {
                key.as_str()
                    .is_some_and(|k| k != protocol && k.eq_ignore_ascii_case(protocol))
            })
            .cloned()
            .collect();
        for key in aliases {
            if let Some(value) = sniff.remove(&key) {
                sniff.entry(Value::String(protocol.into())).or_insert(value);
            }
        }
        let config = mapping_entry(sniff, protocol);
        config.insert("override-destination".into(), true.into());
        let ports = sequence_entry(config, "ports");
        if protocol == "HTTP" {
            if ports.is_empty() {
                ports.extend([Value::from(80), Value::from("8080-8880")]);
            }
        } else {
            if ports.is_empty() {
                ports.extend([Value::from(443), Value::from(8443)]);
            } else if !ports
                .iter()
                .any(|p| p.as_u64() == Some(443) || p.as_str() == Some("443"))
            {
                ports.push(443.into());
            }
        }
    }

    // force-dns-mapping covers redir-host, but NOT a cached fake address
    // already reallocated to another domain after reconnect. The *old*
    // destination could be anything. Check the new handshake in this mode.
    if fake_ip {
        merge_domains(sniffer, "force-domain", &["+.*"]);
    }
    merge_domains(
        sniffer,
        "skip-domain",
        &[
            "Mijia Cloud",
            "+.push.apple.com",
            "+.lan",
            "+.local",
            // An ECH outer name is a cover, not a replacement destination.
            "+.cloudflare-ech.com",
        ],
    );
}

pub(super) fn mapping_entry<'a>(map: &'a mut Mapping, key: &str) -> &'a mut Mapping {
    let entry = map.entry(Value::String(key.into())).or_insert(Value::Null);
    if !entry.is_mapping() {
        *entry = Value::Mapping(Mapping::new());
    }
    entry.as_mapping_mut().unwrap()
}

pub(super) fn sequence_entry<'a>(map: &'a mut Mapping, key: &str) -> &'a mut Vec<Value> {
    let entry = map.entry(Value::String(key.into())).or_insert(Value::Null);
    if !entry.is_sequence() {
        *entry = Value::Sequence(Vec::new());
    }
    entry.as_sequence_mut().unwrap()
}

pub(super) fn merge_domains(map: &mut Mapping, key: &str, domains: &[&str]) {
    let existing = sequence_entry(map, key);
    for domain in domains {
        if !existing.iter().any(|v| {
            v.as_str()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case(domain))
        }) {
            existing.push((*domain).into());
        }
    }
}

/// Aligns `dns.fake-ip-filter` and `dns.nameserver-policy` with user-defined Direct / Proxy / AI
/// domain rules so a domain marked `DIRECT` receives real local/domestic IPs (without leaking
/// plaintext DHCP DNS when encrypted DoH is enabled) and a domain marked `PROXY` / `AI` resolves
/// cleanly through the chosen outbound group even if it previously belonged to domestic filters.
pub(super) fn apply_user_rule_dns_overrides(
    map: &mut Mapping,
    user_rules: &[UserRule],
    encrypted_domestic_doh: bool,
    primary_group: &str,
    ai_group: Option<&str>,
) {
    if user_rules.is_empty() {
        return;
    }
    let Some(Value::Mapping(dns_map)) = map.get_mut(Value::String("dns".into())) else {
        return;
    };
    let is_fake_ip = dns_map
        .get(Value::String("enhanced-mode".into()))
        .and_then(Value::as_str)
        .is_some_and(|m| m.eq_ignore_ascii_case("fake-ip"));
    let domestic_dns: Vec<Value> = if encrypted_domestic_doh {
        vec![
            Value::String("https://223.5.5.5/dns-query#DIRECT".into()),
            Value::String("https://1.12.12.12/dns-query#DIRECT".into()),
        ]
    } else {
        vec![
            #[cfg(windows)]
            Value::String("dhcp://system".into()),
            Value::String("223.5.5.5#DIRECT".into()),
            Value::String("119.29.29.29#DIRECT".into()),
        ]
    };
    let make_proxied_dns = |grp: &str| {
        let tag = encode_dns_proxy_tag(grp);
        vec![
            Value::String(format!("tcp://8.8.8.8#{tag}")),
            Value::String(format!("tcp://1.1.1.1#{tag}")),
        ]
    };
    let primary_dns = make_proxied_dns(primary_group);
    let ai_dns = make_proxied_dns(ai_group.unwrap_or(primary_group));

    for rule in user_rules {
        let pattern = match rule.kind {
            UserRuleKind::DomainSuffix => format!("+.{}", rule.value),
            UserRuleKind::Domain => rule.value.clone(),
            UserRuleKind::ProcessName | UserRuleKind::IpCidr => continue,
        };
        match rule.action {
            UserRuleAction::Direct => {
                if is_fake_ip {
                    let filter_seq = sequence_entry(dns_map, "fake-ip-filter");
                    if !filter_seq
                        .iter()
                        .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&pattern)))
                    {
                        filter_seq.push(Value::String(pattern.clone()));
                    }
                }
                let policy = mapping_entry(dns_map, "nameserver-policy");
                policy.insert(Value::String(pattern), Value::Sequence(domestic_dns.clone()));
            }
            UserRuleAction::Proxy => {
                if is_fake_ip
                    && let Some(Value::Sequence(filter_seq)) =
                        dns_map.get_mut(Value::String("fake-ip-filter".into()))
                    {
                        filter_seq.retain(|v| {
                            !v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&pattern))
                        });
                    }
                let policy = mapping_entry(dns_map, "nameserver-policy");
                policy.insert(Value::String(pattern), Value::Sequence(primary_dns.clone()));
            }
            UserRuleAction::Ai => {
                if is_fake_ip
                    && let Some(Value::Sequence(filter_seq)) =
                        dns_map.get_mut(Value::String("fake-ip-filter".into()))
                    {
                        filter_seq.retain(|v| {
                            !v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&pattern))
                        });
                    }
                let policy = mapping_entry(dns_map, "nameserver-policy");
                policy.insert(Value::String(pattern), Value::Sequence(ai_dns.clone()));
            }
            UserRuleAction::Reject => {}
        }
    }
}
