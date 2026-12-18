use serde_yaml_ng::{Mapping, Value};
use std::collections::HashSet;
use std::net::Ipv4Addr;

use super::uri::percent_decode_simple;
use crate::config::{ProxyMode, UserRule, UserRuleAction, UserRuleKind};
use crate::global_rules::{
    CAPTIVE_PORTAL_DOMAINS, CompiledAiMeta, LAN_PRIVATE_DOMAINS, NTP_DIRECT_DOMAINS,
    VERTEX_AI_REGIONAL_HOSTS,
};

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
            let base = s
                .trim()
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            matches!(base.as_str(), "system" | "dhcp://system")
        }
        Value::Sequence(seq) => seq.iter().any(value_contains_system_dns),
        Value::Mapping(map) => map.values().any(value_contains_system_dns),
        _ => false,
    }
}

pub(super) fn value_contains_missing_rule_set(
    val: &Value,
    active_providers: &HashSet<String>,
) -> bool {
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

/// Returns true if a DNS server string is an unproxied (`#DIRECT` or bare) overseas public
/// resolver blocked/poisoned by the GFW in Mainland China (e.g. `1.1.1.1`, `8.8.8.8`,
/// `dns.google`, `cloudflare-dns.com`).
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

fn is_domestic_public_dns(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.contains("223.5.5.5")
        || lower.contains("223.6.6.6")
        || lower.contains("119.29.29.29")
        || lower.contains("119.28.28.28")
        || lower.contains("1.12.12.12")
        || lower.contains("120.53.53.53")
        || lower.contains("114.114.114.114")
        || lower.contains("180.76.76.76")
        || lower.contains("alidns.com")
        || lower.contains("doh.pub")
        || lower.contains("dnspod.cn")
        || lower.contains("360.cn")
}

/// Validates that an imported `fake-ip-range` stays safely inside RFC 2544 `198.18.0.0/15` so
/// synthetic Fake-IPs never collide with `tun.route-exclude-address` (RFC1918/CGNAT/loopback).
fn is_safe_fake_ip_range(raw: &str) -> bool {
    let Some((ip_str, mask_str)) = raw.trim().split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(prefix) = mask_str.trim().parse::<u8>() else {
        return false;
    };
    let oct = ip.octets();
    oct[0] == 198 && (oct[1] == 18 || oct[1] == 19) && (15..=24).contains(&prefix)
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

fn desktop_lan_dns(domestic_dns: &[Value]) -> Vec<Value> {
    // Private/LAN/corporate domains must resolve via physical local DNS on desktop without
    // racing concurrently against public domestic resolvers (prevents leaking `.corp`/`.lan`
    // hostnames to AliDNS/DNSPod and prevents faster NXDOMAIN races).
    #[cfg(windows)]
    {
        let _ = domestic_dns;
        vec![Value::String("dhcp://system".into())]
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(iface) = crate::macos::primary_physical_interface() {
            vec![Value::String(format!("dhcp://{iface}"))]
        } else {
            domestic_dns.to_vec()
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        domestic_dns.to_vec()
    }
}

fn captive_portal_dns(domestic_dns: &[Value]) -> Vec<Value> {
    // Hotel/airport captive portals block external UDP/53 & DoH until login and rely on local
    // DHCP DNS to answer portal probes; keep domestic DNS as fallback after DHCP.
    #[cfg(windows)]
    {
        let mut servers = Vec::with_capacity(domestic_dns.len() + 1);
        servers.push(Value::String("dhcp://system".into()));
        servers.extend(domestic_dns.iter().cloned());
        servers
    }
    #[cfg(target_os = "macos")]
    {
        let mut servers = Vec::with_capacity(domestic_dns.len() + 1);
        if let Some(iface) = crate::macos::primary_physical_interface() {
            servers.push(Value::String(format!("dhcp://{iface}")));
        }
        servers.extend(domestic_dns.iter().cloned());
        servers
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        domestic_dns.to_vec()
    }
}

fn tailscale_magic_dns(lan_dns: &[Value]) -> Vec<Value> {
    let mut servers = Vec::with_capacity(lan_dns.len() + 1);
    servers.push(Value::String("100.100.100.100#DIRECT".into()));
    servers.extend(lan_dns.iter().cloned());
    servers
}

fn insert_default_lan_and_domestic_policies(
    policy: &mut Mapping,
    mode: ProxyMode,
    domestic_dns: &[Value],
    active_providers: &HashSet<String>,
    preserve_existing: bool,
) {
    let lan_dns = desktop_lan_dns(domestic_dns);
    let ts_dns = tailscale_magic_dns(&lan_dns);
    let portal_dns = captive_portal_dns(domestic_dns);

    let mut set_policy = |key: &str, val: Vec<Value>| {
        let k = Value::String(key.into());
        if preserve_existing && policy.contains_key(&k) {
            return;
        }
        policy.insert(k, Value::Sequence(val));
    };

    for domain in LAN_PRIVATE_DOMAINS {
        let key = format!("+.{domain}");
        if *domain == "ts.net" {
            set_policy(&key, ts_dns.clone());
        } else {
            set_policy(&key, lan_dns.clone());
        }
    }
    for domain in CAPTIVE_PORTAL_DOMAINS {
        set_policy(&format!("+.{domain}"), portal_dns.clone());
    }
    for domain in NTP_DIRECT_DOMAINS {
        set_policy(&format!("+.{domain}"), domestic_dns.to_vec());
    }

    for priv_rs in ["private_domain", "orbsi_geosite_private"] {
        if active_providers.contains(priv_rs) {
            #[cfg(windows)]
            let private_dns = {
                let mut v = vec![Value::String("dhcp://system".into())];
                v.extend(domestic_dns.iter().cloned());
                v
            };
            #[cfg(target_os = "macos")]
            let private_dns = {
                let mut v = lan_dns.clone();
                if v.iter().all(|s| s.as_str().is_some_and(|x| x.starts_with("dhcp://"))) {
                    v.extend(domestic_dns.iter().cloned());
                }
                v
            };
            #[cfg(not(any(windows, target_os = "macos")))]
            let private_dns = domestic_dns.to_vec();
            set_policy(&format!("rule-set:{priv_rs}"), private_dns);
        }
    }

    if mode != ProxyMode::Global {
        let mut has_cn_provider = false;
        for rs in [
            "cn_domain",
            "icloud",
            "apple_cn",
            "microsoft_cn",
            "steam_cn",
            "orbsi_geosite_cn",
            "orbsi_geosite_icloud",
            "orbsi_geosite_apple_cn",
            "orbsi_geosite_microsoft_cn",
            "orbsi_geosite_steam_cn",
        ] {
            if active_providers.contains(rs) {
                if rs == "cn_domain" || rs == "orbsi_geosite_cn" {
                    has_cn_provider = true;
                }
                set_policy(&format!("rule-set:{rs}"), domestic_dns.to_vec());
            }
        }
        if !has_cn_provider || !preserve_existing {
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
                set_policy(domain, domestic_dns.to_vec());
            }
        }
    }
}

/// Sanitizes an imported subscription's `dns:` block when `override_dns == false` and TUN is active:
/// - Replaces unsafe/broken/leaking DNS configs (missing, disabled, non-`fake-ip` / `redir-host`,
///   `fake-ip-filter-mode: whitelist`, out-of-range `fake-ip-range`, unproxied blocked overseas
///   `nameserver`, domestic-only `nameserver` without split policy, unbundled `geosite:`/`geoip:`/
///   MMDB `fallback`, missing `rule-set:`, or `system` DNS in any field including `fallback`) with
///   Orbsi's instant, leak-proof `fake-ip` DNS.
/// - Preserves clean self-contained `fake-ip` DNS blocks with `ipv6` & `prefer-h3: false` aligned,
///   unreachable overseas resolvers pruned from `default-nameserver` & `proxy-server-nameserver`,
///   stale `#group` tags repaired (including `fallback`), essential Fake-IP filters & LAN/domestic
///   policies merged, and SSOT AI DNS policies applied.
pub(super) fn harden_imported_dns(
    map: &mut Mapping,
    ipv6: bool,
    mode: ProxyMode,
    primary_group: &str,
    ai_group: Option<&str>,
    ai_meta: &CompiledAiMeta,
    active_providers: &HashSet<String>,
) {
    let key = Value::String("dns".into());
    // In Direct mode, always use Orbsi's direct-capable DNS so dead proxy nodes never break DNS.
    if mode == ProxyMode::Direct {
        map.insert(
            key,
            build_stable_tun_dns(
                ipv6,
                false,
                mode,
                primary_group,
                None,
                ai_meta,
                active_providers,
            ),
        );
        return;
    }

    let needs_replacement = match map.get(&key) {
        Some(Value::Mapping(dns_map)) => {
            let disabled = dns_map
                .get(Value::String("enable".into()))
                .and_then(|v| v.as_bool())
                == Some(false);
            let is_fake_ip = dns_map
                .get(Value::String("enhanced-mode".into()))
                .and_then(|v| v.as_str())
                .is_some_and(|m| m.eq_ignore_ascii_case("fake-ip"));
            let is_whitelist_filter = dns_map
                .get(Value::String("fake-ip-filter-mode".into()))
                .and_then(|v| v.as_str())
                .is_some_and(|m| m.eq_ignore_ascii_case("whitelist"));
            let unsafe_fake_ip_range = dns_map
                .get(Value::String("fake-ip-range".into()))
                .and_then(|v| v.as_str())
                .is_some_and(|r| !is_safe_fake_ip_range(r));
            let nameservers = dns_map
                .get(Value::String("nameserver".into()))
                .and_then(|v| v.as_sequence());
            let missing_nameserver = nameservers.is_none_or(|s| s.is_empty());
            let has_unproxied_overseas_ns = nameservers.is_some_and(|seq| {
                seq.iter()
                    .filter_map(Value::as_str)
                    .any(is_unproxied_overseas_bootstrap_dns)
            });
            let has_fallback = dns_map
                .get(Value::String("fallback".into()))
                .and_then(|v| v.as_sequence())
                .is_some_and(|s| !s.is_empty());
            let has_policy = dns_map
                .get(Value::String("nameserver-policy".into()))
                .and_then(|v| v.as_mapping())
                .is_some_and(|m| !m.is_empty());
            let domestic_only_ns = !has_fallback
                && !has_policy
                && nameservers.is_some_and(|seq| {
                    !seq.is_empty()
                        && seq
                            .iter()
                            .filter_map(Value::as_str)
                            .all(is_domestic_public_dns)
                });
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
                "fallback",
            ]
            .iter()
            .any(|k| {
                dns_map
                    .get(Value::String((*k).into()))
                    .is_some_and(value_contains_system_dns)
            });
            disabled
                || !is_fake_ip
                || is_whitelist_filter
                || unsafe_fake_ip_range
                || missing_nameserver
                || has_unproxied_overseas_ns
                || domestic_only_ns
                || uses_unbundled_geo
                || uses_missing_ruleset
                || uses_system_dns
        }
        _ => true,
    };

    if needs_replacement {
        map.insert(
            key,
            build_stable_tun_dns(
                ipv6,
                false,
                mode,
                primary_group,
                ai_group,
                ai_meta,
                active_providers,
            ),
        );
        return;
    }

    let valid_targets = collect_valid_dns_proxy_targets(map);
    let encoded_primary = encode_dns_proxy_tag(primary_group);
    let domestic_dns = vec![
        Value::String("223.5.5.5#DIRECT".into()),
        Value::String("119.29.29.29#DIRECT".into()),
    ];
    if let Some(Value::Mapping(dns_map)) = map.get_mut(&key) {
        dns_map.insert(Value::String("enable".into()), Value::Bool(true));
        dns_map.insert(Value::String("ipv6".into()), Value::Bool(ipv6));
        dns_map.insert(Value::String("prefer-h3".into()), Value::Bool(false));
        for field in [
            "nameserver",
            "direct-nameserver",
            "proxy-server-nameserver",
            "nameserver-policy",
            "fallback",
        ] {
            if let Some(v) = dns_map.get_mut(Value::String(field.into())) {
                repair_dns_value_proxy_tags(v, &valid_targets, &encoded_primary);
            }
        }
        let default_ns_key = Value::String("default-nameserver".into());
        let cleaned_default_ns: Vec<Value> = dns_map
            .get(&default_ns_key)
            .and_then(|v| v.as_sequence())
            .into_iter()
            .flatten()
            .filter(|v| {
                v.as_str()
                    .is_none_or(|s| !is_unproxied_overseas_bootstrap_dns(s))
            })
            .cloned()
            .collect();
        if cleaned_default_ns.is_empty() {
            dns_map.insert(
                default_ns_key,
                Value::Sequence(vec![
                    Value::String("223.5.5.5".into()),
                    Value::String("119.29.29.29".into()),
                ]),
            );
        } else {
            dns_map.insert(default_ns_key, Value::Sequence(cleaned_default_ns));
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
        let has_domestic_proxy_ns = current_proxy_ns
            .iter()
            .any(|v| v.as_str().is_some_and(is_domestic_public_dns));
        if current_proxy_ns.is_empty() {
            dns_map.insert(proxy_ns_key, Value::Sequence(domestic_dns.clone()));
        } else if !has_domestic_proxy_ns {
            let mut merged = domestic_dns.clone();
            merged.extend(current_proxy_ns);
            dns_map.insert(proxy_ns_key, Value::Sequence(merged));
        } else {
            dns_map.insert(proxy_ns_key, Value::Sequence(current_proxy_ns));
        }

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
            dns_map.insert(direct_ns_key, Value::Sequence(domestic_dns.clone()));
        }

        // Preserve user's `fake-ip-filter`, merging essential LAN/portal/NTP/STUN/Tailscale filters.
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

        // Merge missing LAN/Tailscale/Captive/domestic policies without overriding explicit entries.
        let policy_key = Value::String("nameserver-policy".into());
        let entry = dns_map
            .entry(policy_key)
            .or_insert_with(|| Value::Mapping(Mapping::new()));
        if !entry.is_mapping() {
            *entry = Value::Mapping(Mapping::new());
        }
        if let Some(policy) = entry.as_mapping_mut() {
            insert_default_lan_and_domestic_policies(
                policy,
                mode,
                &domestic_dns,
                active_providers,
                true,
            );
            if let Some(ai_grp) = ai_group {
                insert_ai_dns_policies(policy, ai_grp, ai_meta, active_providers);
            }
        }
    }
}

const ESSENTIAL_FAKE_IP_FILTERS: &[&str] = &[
    // Multi-level local / LAN / corporate / mesh-VPN suffixes (use `+.` so `svc.cluster.local` matches!)
    "+.lan",
    "+.local",
    "+.localhost",
    "localhost",
    "+.test",
    "+.home.arpa",
    "+.corp",
    "+.internal",
    "+.intranet",
    "+.ts.net",
    "host.docker.internal",
    "+.docker.internal",
    "+.nip.io",
    "+.sslip.io",
    "+.lvh.me",
    "+.localtest.me",
    // Captive portals & OS connectivity probes (Apple / Windows NCSI / Android / Firefox / CN OEM)
    "captive.apple.com",
    "+.captive.apple.com",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
    "connect.rom.miui.com",
    "connectivitycheck.platform.hicloud.com",
    // NTP time sync & Apple Push
    "time.apple.com",
    "+.time.apple.com",
    "time.windows.com",
    "time.android.com",
    "+.pool.ntp.org",
    "time.cloudflare.com",
    "time.nist.gov",
    "+.push.apple.com",
    // Local SSO loopback endpoints
    "localhost.ptlogin2.qq.com",
    "localhost.sec.qq.com",
    "localhost.work.weixin.qq.com",
    "localhost.weixin.qq.com",
    // WebRTC STUN / Discord Voice / Game Consoles
    "+.stun.*.*",
    "+.stun.*.*.*",
    "+.stun.*.*.*.*",
    "stun.l.google.com",
    "stun1.l.google.com",
    "stun2.l.google.com",
    "stun3.l.google.com",
    "stun4.l.google.com",
    "*.discord.media",
    "lens.l.google.com",
    "*.srv.nintendo.net",
    "+.stun.playstation.net",
    "xbox.*.*.microsoft.com",
    "*.*.xboxlive.com",
];

/// Dynamically binds AI DNS resolution to `ai_group` directly from `CompiledAiMeta` (extracted
/// from the active compiled rules), guaranteeing 100% single-source-of-truth parity with both
/// built-in and user-customized `global-rules.yaml`.
pub(super) fn insert_ai_dns_policies(
    policy: &mut Mapping,
    ai_group: &str,
    ai_meta: &CompiledAiMeta,
    active_providers: &HashSet<String>,
) {
    let ai_tag = encode_dns_proxy_tag(ai_group);
    let ai_dns = vec![
        Value::String(format!("tcp://8.8.8.8#{ai_tag}")),
        Value::String(format!("tcp://1.1.1.1#{ai_tag}")),
    ];
    for domain in &ai_meta.domains {
        policy.insert(Value::String(domain.clone()), Value::Sequence(ai_dns.clone()));
    }
    for rs in &ai_meta.domain_rule_sets {
        if active_providers.contains(rs) {
            policy.insert(
                Value::String(format!("rule-set:{rs}")),
                Value::Sequence(ai_dns.clone()),
            );
        }
    }
    if ai_meta.has_vertex_ai_regex {
        for host in VERTEX_AI_REGIONAL_HOSTS {
            policy.insert(Value::String((*host).into()), Value::Sequence(ai_dns.clone()));
        }
    }
}

/// Builds Orbsi's low-latency, poison-proof `fake-ip` TUN DNS block:
/// - Answers overseas domains in <3ms (`198.18.0.1/16`), eliminating serial TCP DNS handshake
///   delay AND preventing Windows multi-homed (`SMHNR`) fallback to poisoned LAN DNS.
/// - Excludes LAN, Tailscale (`100.100.100.100#DIRECT`), Captive Portal (`dhcp://` first),
///   APNs, NTP, STUN, local SSO, and (in non-Global mode) offline bundled `.mrs` domestic rulesets
///   from Fake-IP so domestic and system traffic always receives real IPs via `#DIRECT`.
/// - In `ProxyMode::Direct`, resolves directly via domestic DNS so a dead proxy node never stalls DNS.
pub(super) fn build_stable_tun_dns(
    ipv6: bool,
    encrypted_domestic_doh: bool,
    mode: ProxyMode,
    primary_group: &str,
    ai_group: Option<&str>,
    ai_meta: &CompiledAiMeta,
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

    for priv_rs in ["private_domain", "orbsi_geosite_private"] {
        if active_providers.contains(priv_rs) {
            fake_ip_filter.push(Value::String(format!("rule-set:{priv_rs}")));
        }
    }

    if mode != ProxyMode::Global {
        let mut has_cn_provider = false;
        for rs in [
            "cn_domain",
            "icloud",
            "apple_cn",
            "microsoft_cn",
            "steam_cn",
            "orbsi_geosite_cn",
            "orbsi_geosite_icloud",
            "orbsi_geosite_apple_cn",
            "orbsi_geosite_microsoft_cn",
            "orbsi_geosite_steam_cn",
        ] {
            if active_providers.contains(rs) {
                if rs == "cn_domain" || rs == "orbsi_geosite_cn" {
                    has_cn_provider = true;
                }
                fake_ip_filter.push(Value::String(format!("rule-set:{rs}")));
            }
        }
        if !has_cn_provider {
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
                fake_ip_filter.push(Value::String(domain.into()));
            }
        }
    }

    let mut policy = Mapping::new();
    insert_default_lan_and_domestic_policies(&mut policy, mode, &domestic_dns, active_providers, false);

    if mode == ProxyMode::Rule
        && let Some(ai_grp) = ai_group
    {
        insert_ai_dns_policies(&mut policy, ai_grp, ai_meta, active_providers);
    }

    let default_nameservers: Vec<Value> = if mode == ProxyMode::Direct {
        domestic_dns.clone()
    } else {
        let proxy_tag = encode_dns_proxy_tag(primary_group);
        vec![
            Value::String(format!("tcp://8.8.8.8#{proxy_tag}")),
            Value::String(format!("tcp://1.1.1.1#{proxy_tag}")),
        ]
    };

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
    if ipv6 {
        dns.insert(
            Value::String("fake-ip-range6".into()),
            Value::String("fc00::/18".into()),
        );
    }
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
        Value::Sequence(default_nameservers),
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
                ports.extend([Value::from(80), Value::from(8080), Value::from(8880)]);
            }
        } else if ports.is_empty() {
            ports.extend([Value::from(443), Value::from(8443)]);
        } else if !ports
            .iter()
            .any(|p| p.as_u64() == Some(443) || p.as_str() == Some("443"))
        {
            ports.push(443.into());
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
            "+.home.arpa",
            "+.ts.net",
            "+.corp",
            "+.internal",
            "+.intranet",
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
/// domain rules, strictly respecting the active `ProxyMode`:
/// - `Direct` mode never binds Proxy/AI UserRules to proxied DNS.
/// - `Global` mode binds `Ai` UserRules to `primary_group` (matching Safe Global routing).
/// - `Direct` UserRules include local DHCP on both Windows and macOS when `!encrypted_domestic_doh`.
pub(super) fn apply_user_rule_dns_overrides(
    map: &mut Mapping,
    user_rules: &[UserRule],
    mode: ProxyMode,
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
        #[cfg(target_os = "macos")]
        let dhcp: Option<Value> = crate::macos::primary_physical_interface()
            .map(|iface| Value::String(format!("dhcp://{iface}")));
        #[cfg(windows)]
        let dhcp: Option<Value> = Some(Value::String("dhcp://system".into()));
        #[cfg(not(any(windows, target_os = "macos")))]
        let dhcp: Option<Value> = None;

        dhcp.into_iter()
            .chain([
                Value::String("223.5.5.5#DIRECT".into()),
                Value::String("119.29.29.29#DIRECT".into()),
            ])
            .collect()
    };
    let make_proxied_dns = |grp: &str| {
        let tag = encode_dns_proxy_tag(grp);
        vec![
            Value::String(format!("tcp://8.8.8.8#{tag}")),
            Value::String(format!("tcp://1.1.1.1#{tag}")),
        ]
    };
    let primary_dns = make_proxied_dns(primary_group);
    let ai_dns = if mode == ProxyMode::Rule {
        make_proxied_dns(ai_group.unwrap_or(primary_group))
    } else {
        primary_dns.clone()
    };

    for rule in user_rules {
        if !rule.enabled {
            continue;
        }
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
                if mode == ProxyMode::Direct {
                    continue;
                }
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
                if mode == ProxyMode::Direct {
                    continue;
                }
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
