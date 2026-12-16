use base64::Engine as _;
use serde_yaml_ng::{Mapping, Value};
use std::collections::{HashMap, HashSet};
use url::Url;

use crate::config::{AppSettings, NodeItem, ProxyMode, UserRule, UserRuleAction, UserRuleKind};

mod download_hosts;

#[derive(Debug, Clone)]
pub struct ParsedProfile {
    pub normalized_yaml: String,
    pub nodes: Vec<NodeItem>,
    pub primary_group: String,
}

/// Optional dedicated AI outlet merged into the runtime Mihomo config alongside the daily profile.
#[derive(Debug, Clone)]
pub struct AiOutletConfig {
    /// Raw YAML of the AI subscription (may be the same or a different profile from daily).
    pub raw_yaml: String,
    /// Selected node display name inside the AI subscription.
    pub selected_node: Option<String>,
    /// True when the AI subscription is a different profile from the daily subscription.
    /// When false, the AI `select` group references the daily subscription's nodes directly.
    pub distinct_profile: bool,
}

#[derive(Debug, Clone)]
pub struct RuntimeConfigOptions {
    pub controller_addr: String,
    pub controller_secret: String,
    pub mode: ProxyMode,
    pub override_dns: bool,
    pub ipv6: bool,
    pub tun_enable: bool,
    pub selected_node: Option<String>,
    /// Optional global rules YAML (`rule-providers` + `rules`) that overrides the subscription's
    /// bundled rules when `tun_enable == true`. Target `PROXY` is rewritten to `primary_group`,
    /// and target `AI` is rewritten to `ai_group` (or `primary_group` if no dedicated AI outlet).
    pub global_rules_yaml: Option<String>,
    /// Optional dedicated AI outlet (can reference another subscription or a separate node in the
    /// active subscription) used when `tun_enable == true`.
    pub ai_outlet: Option<AiOutletConfig>,
}

#[derive(Debug, Clone)]
pub struct RuntimeConfigResult {
    pub yaml: String,
    pub primary_group: String,
    pub nodes: Vec<NodeItem>,
    /// Runtime Mihomo `select` group name for the dedicated AI outlet (if configured).
    pub ai_group: Option<String>,
    /// Maps each AI subscription display node name -> its actual proxy name inside Mihomo's
    /// runtime `proxies:` list (handles any name collision with daily nodes).
    pub ai_node_map: HashMap<String, String>,
    /// Resolved runtime proxy name initially selected inside `ai_group`.
    pub ai_initial_node: Option<String>,
    uses_rule_bundle: bool,
}

impl RuntimeConfigResult {
    /// Use the same runtime home for portable staging, the platform helpers and the core.
    pub fn prepare_home(&self, home: &std::path::Path) -> Result<(), String> {
        if self.uses_rule_bundle {
            crate::rule_bundle::install(home)
                .map_err(|e| format!("写入离线分流规则失败: {e}"))?;
        }
        Ok(())
    }
}

/// Parses a Clash/Mihomo YAML config, a plain URI list, or a Base64-encoded subscription
/// into a normalized Clash/Mihomo YAML and extracts all real proxy nodes.
pub fn parse_subscription_content(raw: &str) -> Result<ParsedProfile, String> {
    parse_mapping(subscription_mapping(raw)?)
}

pub(crate) fn serialize_yaml_or_json(val: &Value) -> Result<String, String> {
    serde_json::to_string(val)
        .or_else(|_| serde_yaml_ng::to_string(val))
        .map_err(|e| format!("序列化配置失败: {e}"))
}

pub(crate) fn parse_value_fast(trimmed: &str) -> Result<Value, ()> {
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            return Ok(val);
        }
    }
    serde_yaml_ng::from_str::<Value>(trimmed).map_err(|_| ())
}

#[derive(serde::Deserialize)]
struct LightProxy {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "type", default)]
    kind: Option<String>,
}

#[derive(serde::Deserialize)]
struct LightNodesDoc {
    #[serde(default)]
    proxies: Vec<LightProxy>,
    #[serde(rename = "proxy-providers", default)]
    proxy_providers: Option<serde::de::IgnoredAny>,
}

fn nodes_from_light_doc(doc: LightNodesDoc) -> Option<Vec<NodeItem>> {
    if doc.proxy_providers.is_some() || doc.proxies.is_empty() {
        return None;
    }
    let mut seen = HashSet::with_capacity(doc.proxies.len());
    let mut nodes = Vec::with_capacity(doc.proxies.len());
    for item in doc.proxies {
        let Some(name) = item.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if !seen.insert(name.to_string()) {
            continue;
        }
        let raw_type = item.kind.as_deref().unwrap_or("proxy");
        if matches!(raw_type.trim().to_ascii_lowercase().as_str(), "direct" | "pass") {
            continue;
        }
        nodes.push(NodeItem {
            name: name.to_string(),
            protocol: short_protocol_badge(raw_type),
            region_code: infer_region_code(name),
            delay_ms: None,
            delay_error: None,
        });
    }
    (!nodes.is_empty()).then_some(nodes)
}

pub(crate) fn parse_mapping(map: Mapping) -> Result<ParsedProfile, String> {
    let (map, nodes, primary_group) = normalize(map)?;
    let normalized_yaml = serialize_yaml_or_json(&Value::Mapping(map))
        .map_err(|e| format!("生成规范配置失败: {e}"))?;
    Ok(ParsedProfile { normalized_yaml, nodes, primary_group })
}

/// Loading an existing profile into the list only needs its nodes.
pub fn subscription_nodes(raw: &str) -> Result<Vec<NodeItem>, String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("订阅内容为空，请检查链接或 YAML 文件".to_string());
    }
    // Fast path: deserialize only `proxies: [{name, type}]`, skipping large `rules:` /
    // `proxy-groups:` blocks completely when no `proxy-providers` or YAML merge anchors exist.
    if trimmed.starts_with('{') {
        if let Ok(doc) = serde_json::from_str::<LightNodesDoc>(trimmed) {
            if let Some(nodes) = nodes_from_light_doc(doc) {
                return Ok(nodes);
            }
        }
    } else if !looks_like_proxy_uri_list(trimmed)
        && !trimmed.contains("proxy-providers")
        && !trimmed.contains("<<:")
    {
        if let Ok(doc) = serde_yaml_ng::from_str::<LightNodesDoc>(trimmed) {
            if let Some(nodes) = nodes_from_light_doc(doc) {
                return Ok(nodes);
            }
        }
    }
    let mut map = subscription_mapping(raw)?;
    crate::providers::expand(&mut map)?;
    checked_nodes(&map)
}

/// Builds a minimal 3-key validation config (`proxies`, `proxy-groups`, `rules: [MATCH,DIRECT]`)
/// in a single pass for `mihomo -t`, avoiding a redundant full serialize + re-parse round-trip.
pub fn build_validation_config(raw_yaml: &str) -> Result<String, String> {
    let (mut map, _, primary_group) = normalized_mapping(raw_yaml)?;
    neutralize_auto_switch_groups(&mut map, &primary_group);
    map.retain(|key, _| matches!(key.as_str(), Some("proxies" | "proxy-groups")));
    map.insert(
        Value::String("rules".into()),
        Value::Sequence(vec![Value::String("MATCH,DIRECT".into())]),
    );
    serialize_yaml_or_json(&Value::Mapping(map)).map_err(|_| "无法生成校验配置".to_string())
}

pub(crate) fn subscription_mapping(raw: &str) -> Result<Mapping, String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("订阅内容为空，请检查链接或 YAML 文件".to_string());
    }

    // 1. Check plain proxy URI list before invoking YAML parser on non-YAML input.
    if !looks_like_proxy_uri_list(trimmed) {
        if let Ok(Value::Mapping(mut map)) = parse_value_fast(trimmed) {
            if map.contains_key(Value::String("proxies".into()))
                || map.contains_key(Value::String("proxy-providers".into()))
            {
                apply_provider_merges(&mut map, trimmed.contains("<<:"))?;
                return Ok(map);
            }
        }
    }

    // 2. Try plain URI lines or Base64-decoded URI lines / YAML
    let decoded_text = if looks_like_proxy_uri_list(trimmed) {
        trimmed.to_string()
    } else if let Some(decoded) = try_decode_base64_text(trimmed) {
        // Sometimes subscriptions base64-encode a full YAML or JSON config!
        let dec_trimmed = decoded.trim().trim_start_matches('\u{feff}');
        if !looks_like_proxy_uri_list(dec_trimmed) {
            if let Ok(Value::Mapping(mut map)) = parse_value_fast(dec_trimmed) {
                if map.contains_key("proxies") || map.contains_key("proxy-providers") {
                    apply_provider_merges(&mut map, dec_trimmed.contains("<<:"))?;
                    return Ok(map);
                }
            }
        }
        decoded
    } else {
        return Err("无法识别该配置格式：请提供标准 Clash / Mihomo YAML 或通用订阅链接".to_string());
    };

    let proxies = parse_uri_lines(&decoded_text);
    if proxies.is_empty() {
        return Err("未在订阅内容中解析出可用节点（支持 YAML、VLESS/VMess/Trojan/SS/Hysteria2/TUIC/AnyTLS）".to_string());
    }

    let mut root = Mapping::new();
    root.insert(
        Value::String("proxies".into()),
        Value::Sequence(proxies),
    );
    Ok(root)
}

fn apply_provider_merges(map: &mut Mapping, has_yaml_merge: bool) -> Result<(), String> {
    if has_yaml_merge || map.contains_key("proxy-providers") {
        let mut doc = Value::Mapping(std::mem::take(map));
        doc.apply_merge().map_err(|_| "无法展开配置的 YAML 引用".to_string())?;
        if let Value::Mapping(merged) = doc { *map = merged; }
    }
    Ok(())
}

fn checked_nodes(map: &Mapping) -> Result<Vec<NodeItem>, String> {
    let nodes = extract_nodes_from_mapping(map);
    if nodes.is_empty() {
        return Err("配置文件中没有找到任何可用节点（proxies 为空）".to_string());
    }
    Ok(nodes)
}

fn normalized_mapping(raw: &str) -> Result<(Mapping, Vec<NodeItem>, String), String> {
    normalize(subscription_mapping(raw)?)
}

fn normalize(mut map: Mapping) -> Result<(Mapping, Vec<NodeItem>, String), String> {
    crate::providers::expand(&mut map)?;
    let nodes = checked_nodes(&map)?;
    let primary_group = detect_or_inject_primary_group(&mut map, &nodes);
    ensure_rules_exist(&mut map, &primary_group);
    Ok((map, nodes, primary_group))
}

/// Optional user-level policy overrides applied on top of `RuntimeConfigOptions`.
#[derive(Debug, Clone)]
pub struct RuntimePolicyOverrides {
    pub user_rules: Vec<UserRule>,
    pub block_ads: bool,
    pub local_proxy_port: Option<u16>,
    pub allow_lan: bool,
}

impl Default for RuntimePolicyOverrides {
    fn default() -> Self {
        Self {
            user_rules: Vec::new(),
            block_ads: true,
            local_proxy_port: None,
            allow_lan: false,
        }
    }
}

impl RuntimePolicyOverrides {
    pub fn from_settings(settings: &AppSettings) -> Self {
        Self {
            user_rules: settings.user_rules.clone(),
            block_ads: settings.block_ads,
            local_proxy_port: settings.local_proxy_port,
            allow_lan: settings.allow_lan,
        }
    }
}

/// Builds the exact runtime YAML passed to Mihomo v1.19.34.
/// Strictly enforces:
/// - Pure TUN mode (mixed-port/port/socks-port disabled unless `local_proxy_port` is opted in)
/// - Zero background auto-switch (`url-test` / `fallback` / `load-balance` neutralized into passive
///   `select` delegates to `primary_group` so active connections never drop mid-session)
/// - Anti-freeze Windows TUN defaults (`stack: mixed`, `mtu: 1500`, `find-process-mode: off` unless
///   rules reference `PROCESS-*`, TCP keep-alive 15s, `geodata-loader: memconservative`)
/// - Fake-IP DNS and hostname recovery for TUN, retaining compatible imported DNS settings
/// - Fast disconnected speed-test probe (`!tun_enable` strips `rule-providers` so probing starts in <1s)
/// - IPv6 OFF by default (enforces `ipv6: false` unless enabled)
pub fn build_runtime_config(
    raw_yaml: &str,
    opts: &RuntimeConfigOptions,
) -> Result<RuntimeConfigResult, String> {
    build_runtime_config_with_policy(raw_yaml, opts, &RuntimePolicyOverrides::default())
}

pub fn build_runtime_config_with_policy(
    raw_yaml: &str,
    opts: &RuntimeConfigOptions,
    policy: &RuntimePolicyOverrides,
) -> Result<RuntimeConfigResult, String> {
    let (mut map, nodes, mut primary_group) = normalized_mapping(raw_yaml)?;

    // When `use_global_rules` is OFF and `providers::expand` injected a synthetic "Orbsi" selector
    // that the subscription's own `rules` do not reference, align `primary_group` with the
    // subscription's `MATCH` target `select` group (ensuring all nodes exist in it) so switching
    // nodes in Orbsi actually controls traffic in Rule mode.
    if opts.tun_enable && opts.global_rules_yaml.is_none() {
        primary_group = align_primary_group_with_subscription_rules(&mut map, &nodes, primary_group);
    }

    // Remote updates can arrive unattended and feed a privileged (root / LocalSystem) Mihomo core.
    // Enforce an explicit top-level allowlist so untrusted subscriptions can never inject `tls`
    // custom CAs, `ntp.write-to-system`, `external-doh-server`, `authentication`, `iptables`,
    // `listeners`, `tunnels`, `external-ui`, `geox-url`, or secondary controllers.
    map.retain(|k, _| {
        matches!(
            k.as_str(),
            Some(
                "proxies"
                    | "proxy-groups"
                    | "rules"
                    | "sub-rules"
                    | "rule-providers"
                    | "dns"
                    | "sniffer"
                    | "hosts"
            )
        )
    });
    if let Some(dns) = map.get_mut("dns").and_then(Value::as_mapping_mut) {
        dns.remove("listen");
    }
    // Core controller & pure-TUN inbound hygiene (no system proxy ports needed)
    map.insert(
        Value::String("external-controller".into()),
        Value::String(opts.controller_addr.clone()),
    );
    map.insert(
        Value::String("secret".into()),
        Value::String(opts.controller_secret.clone()),
    );
    let mixed_port = if opts.tun_enable {
        policy.local_proxy_port.filter(|&p| p >= 1024).unwrap_or(0)
    } else {
        0
    };
    map.insert(Value::String("port".into()), Value::Number(0.into()));
    map.insert(Value::String("socks-port".into()), Value::Number(0.into()));
    map.insert(
        Value::String("mixed-port".into()),
        Value::Number(u64::from(mixed_port).into()),
    );
    map.insert(Value::String("redir-port".into()), Value::Number(0.into()));
    map.insert(Value::String("tproxy-port".into()), Value::Number(0.into()));
    map.insert(
        Value::String("allow-lan".into()),
        Value::Bool(mixed_port > 0 && policy.allow_lan),
    );
    if mixed_port > 0 && !policy.allow_lan {
        map.insert(Value::String("bind-address".into()), Value::String("127.0.0.1".into()));
    } else {
        map.remove(Value::String("bind-address".into()));
    }
    map.insert(
        Value::String("mode".into()),
        Value::String(opts.mode.as_mihomo_str().into()),
    );
    map.insert(Value::String("ipv6".into()), Value::Bool(opts.ipv6));
    map.insert(
        Value::String("log-level".into()),
        Value::String(if opts.tun_enable { "info" } else { "warning" }.into()),
    );
    map.insert(Value::String("unified-delay".into()), Value::Bool(true));
    map.insert(Value::String("tcp-concurrent".into()), Value::Bool(true));
    map.insert(Value::String("keep-alive-idle".into()), Value::Number(15.into()));
    map.insert(
        Value::String("keep-alive-interval".into()),
        Value::Number(15.into()),
    );
    map.insert(Value::String("disable-keep-alive".into()), Value::Bool(false));
    map.insert(
        Value::String("geodata-loader".into()),
        Value::String("memconservative".into()),
    );
    map.insert(Value::String("geodata-mode".into()), Value::Bool(false));
    map.insert(Value::String("geo-auto-update".into()), Value::Bool(false));
    map.remove(Value::String("geox-url".into()));

    // Disable persistent cache.db node/fake-ip state so Orbsi is always the single source of truth
    // and stale Fake-IP entries can never survive across reconnects.
    let mut profile_map = Mapping::new();
    profile_map.insert(Value::String("store-selected".into()), Value::Bool(false));
    profile_map.insert(Value::String("store-fake-ip".into()), Value::Bool(false));
    map.insert(Value::String("profile".into()), Value::Mapping(profile_map));

    // Neutralize background url-test / fallback / load-balance groups so Mihomo never wastes CPU/RAM
    // probing dozens of nodes in the background or silently switches nodes mid-connection.
    neutralize_auto_switch_groups(&mut map, &primary_group);

    // Put selected node first inside primary select group so Mihomo boots straight onto it
    let initial_node = opts.selected_node.as_ref()
        .filter(|selected| nodes.iter().any(|node| node.name == **selected))
        .cloned().or_else(|| pick_default_node(&nodes));
    if let Some(target_node) = initial_node.as_deref() {
        promote_selected_node(&mut map, &primary_group, target_node);
        pin_global_selector(&mut map, &nodes, target_node);
    }

    let mut uses_rule_bundle = false;
    let mut ai_group: Option<String> = None;
    let mut ai_node_map: HashMap<String, String> = HashMap::new();
    let mut ai_initial_node: Option<String> = None;
    if !opts.tun_enable {
        // Temporary disconnected speed-test probe: strip remote rule-providers, sub-rules, and
        // imported `dns:` (which may trigger synchronous MMDB/GeoSite downloads via `fallback`)
        // so probing starts in <100ms using the OS resolver.
        map.remove(Value::String("rule-providers".into()));
        map.remove(Value::String("sub-rules".into()));
        map.remove(Value::String("dns".into()));
        map.insert(
            Value::String("rules".into()),
            Value::Sequence(vec![Value::String("MATCH,DIRECT".into())]),
        );
        map.insert(
            Value::String("find-process-mode".into()),
            Value::String("off".into()),
        );
    } else {
        // Merge optional dedicated AI outlet (either a second subscription or a separate node
        // inside the active subscription) into a dedicated `select` group before compiling rules.
        if let Some(ref ai_cfg) = opts.ai_outlet {
            let injected = inject_ai_outlet(&mut map, &nodes, ai_cfg)?;
            ai_group = Some(injected.group_name);
            ai_node_map = injected.node_map;
            ai_initial_node = injected.initial_node;
        }

        // When global rules are enabled, replace the subscription's rules & rule-providers with
        // Orbsi's global rules YAML (rewriting target `PROXY` -> `primary_group` and `AI` ->
        // `ai_group.unwrap_or(primary_group)`) before converting any remaining unbundled GeoDB
        // rules, attaching the offline `.mrs` bundle, hardening rule-providers, and checking PROCESS-*.
        if let Some(ref global_yaml) = opts.global_rules_yaml {
            crate::global_rules::apply_global_rules_with_options(
                &mut map,
                global_yaml,
                &primary_group,
                ai_group.as_deref(),
                policy.block_ads,
            )?;
        }

        // Prepend user-defined override rules at index 0 so they always take top precedence
        // (both with built-in global rules and with subscription rules) without editing
        // `global-rules.yaml` or blocking future built-in rule upgrades.
        crate::global_rules::prepend_user_rules_to_mapping(
            &mut map,
            &policy.user_rules,
            &primary_group,
            ai_group.as_deref(),
        );

        // Convert any unbundled `GEOIP`/`GEOSITE` rules (e.g. when `use_global_rules == false` or
        // inside a customized `global-rules.yaml`) into proxied MetaCubeX `.mrs` rule-providers and
        // drop unbundled `IP-ASN` rules so Mihomo NEVER blocks startup downloading MMDB/GeoSite
        // directly from GitHub before the proxy tunnel is even up.
        rewrite_unbundled_geo_rules(&mut map);

        // Attach the offline `BundleMRS.7z` snapshot AFTER `rewrite_unbundled_geo_rules` so both
        // built-in rules AND subscription-converted MetaCubeX `.mrs` providers start offline instantly.
        uses_rule_bundle = crate::rule_bundle::attach(&mut map);

        // Route remote HTTP rule-providers through primary_group with confined local cache paths
        // (and reject `type: file` providers from untrusted subscriptions).
        harden_rule_providers(&mut map, &primary_group, opts.global_rules_yaml.is_none());

        // Only enable OS socket-table process inspection if compiled rules actually match PROCESS-*.
        let has_proc_rules = rules_use_process_matching(&map);
        map.insert(
            Value::String("find-process-mode".into()),
            Value::String(if has_proc_rules { "strict" } else { "off" }.into()),
        );
    }

    // DNS policy:
    // - tun_enable == false: `dns:` was stripped above for instant non-TUN latency probing.
    // - override_dns == true: inject Orbsi's instant `fake-ip` DNS with encrypted domestic DoH
    //   for real-IP domestic/LAN domains and proxied `#<primary_group>` TCP DNS for overseas.
    // - override_dns == false (DEFAULT): preserve valid imported YAML `dns:` verbatim (aligning
    //   `dns.ipv6`, pruning unreachable `#DIRECT` overseas resolvers from `proxy-server-nameserver`,
    //   and repairing stale `#group` tags). Whenever the imported `dns:` is missing, disabled,
    //   lacks `nameserver`, relies on Mihomo's unbundled MMDB/GeoIP/GeoSite (including
    //   `dns.fallback` where Mihomo defaults `fallback-filter.geoip` to `true`!), or references a
    //   `rule-set:` missing from the active `rule-providers`, inject Orbsi's stable `fake-ip` DNS
    //   so DNS answers in <3ms without Windows multi-homed LAN-DNS leaks or MMDB stalls.
    if opts.tun_enable {
        let active_providers = collect_active_rule_providers(&map);
        // Only bind built-in AI domain DNS to `Orbsi-AI` when built-in Rule mode actually routes
        // those domains to `Orbsi-AI` (avoids cross-country DNS/TCP split in Global mode or when
        // subscription rules are active without `Orbsi-AI`).
        let ai_dns_group = if opts.mode == ProxyMode::Rule && opts.global_rules_yaml.is_some() {
            ai_group.as_deref()
        } else {
            None
        };
        if opts.override_dns {
            map.insert(
                Value::String("dns".into()),
                build_stable_tun_dns(
                    opts.ipv6,
                    true,
                    opts.mode,
                    &primary_group,
                    ai_dns_group,
                    &active_providers,
                ),
            );
        } else {
            harden_imported_dns(
                &mut map,
                opts.ipv6,
                opts.mode,
                &primary_group,
                ai_dns_group,
                &active_providers,
            );
        }
        apply_user_rule_dns_overrides(
            &mut map,
            &policy.user_rules,
            opts.override_dns,
            &primary_group,
            ai_group.as_deref(),
        );
        download_hosts::apply(&mut map);
        ensure_sniffer(&mut map);
    }

    // Pure TUN Virtual NIC block (Mihomo v1.19.34 Windows defaults with full LAN/broadcast bypass)
    map.insert(
        Value::String("tun".into()),
        build_tun_value(opts.tun_enable, opts.ipv6),
    );

    let yaml = serialize_yaml_or_json(&Value::Mapping(map))
        .map_err(|e| format!("序列化运行配置失败: {e}"))?;

    Ok(RuntimeConfigResult {
        yaml,
        primary_group,
        nodes,
        ai_group,
        ai_node_map,
        ai_initial_node,
        uses_rule_bundle,
    })
}

struct InjectedAiOutlet {
    group_name: String,
    node_map: HashMap<String, String>,
    initial_node: Option<String>,
}

/// Injects an independent `select` proxy group for the dedicated AI outlet, merging nodes from
/// another subscription cleanly without clobbering daily proxy names.
fn inject_ai_outlet(
    map: &mut Mapping,
    daily_nodes: &[NodeItem],
    ai_cfg: &AiOutletConfig,
) -> Result<InjectedAiOutlet, String> {
    let mut used: HashSet<String> = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "PASS-RULE",
        "GLOBAL",
        "COMPATIBLE",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    if let Some(proxies) = map.get("proxies").and_then(Value::as_sequence) {
        for entry in proxies {
            if let Some(name) = entry.get("name").and_then(Value::as_str) {
                used.insert(name.trim().to_owned());
            }
        }
    }
    if let Some(groups) = map.get("proxy-groups").and_then(Value::as_sequence) {
        for entry in groups {
            if let Some(name) = entry.get("name").and_then(Value::as_str) {
                used.insert(name.trim().to_owned());
            }
        }
    }

    let group_name = deduplicate_name("Orbsi-AI", &mut used);
    let mut node_map: HashMap<String, String> = HashMap::new();
    let mut group_members: Vec<String> = Vec::new();

    let selected_display = if !ai_cfg.distinct_profile {
        for n in daily_nodes {
            node_map.insert(n.name.clone(), n.name.clone());
            group_members.push(n.name.clone());
        }
        ai_cfg
            .selected_node
            .as_ref()
            .filter(|s| node_map.contains_key(s.as_str()))
            .cloned()
            .or_else(|| pick_default_node(daily_nodes))
    } else {
        let mut ai_map = subscription_mapping(&ai_cfg.raw_yaml)
            .map_err(|e| format!("AI 专线订阅解析失败: {e}"))?;
        crate::providers::expand(&mut ai_map)
            .map_err(|e| format!("AI 专线订阅解析失败: {e}"))?;
        let ai_nodes = checked_nodes(&ai_map)
            .map_err(|e| format!("AI 专线订阅解析失败: {e}"))?;
        let ai_raw_proxies = match ai_map.remove("proxies") {
            Some(Value::Sequence(v)) => v,
            _ => Vec::new(),
        };

        // Pass 1: allocate conflict-free runtime names for every proxy in the AI subscription,
        // moving owned proxy mappings instead of deep-cloning them.
        let mut renamed: Vec<(String, Mapping)> = Vec::with_capacity(ai_raw_proxies.len());
        let mut dedup_next: HashMap<String, usize> = HashMap::new();
        for entry in ai_raw_proxies {
            let Value::Mapping(pm) = entry else { continue };
            let orig = pm
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if orig.is_empty() {
                continue;
            }
            let runtime_name = if used.contains(orig) {
                deduplicate_name_indexed(&format!("{orig} [AI]"), &mut used, &mut dedup_next)
            } else {
                used.insert(orig.to_owned());
                orig.to_owned()
            };
            node_map.entry(orig.to_owned()).or_insert_with(|| runtime_name.clone());
            renamed.push((runtime_name, pm));
        }
        if renamed.is_empty() {
            return Err("AI 专线订阅中没有可用节点".to_string());
        }

        // Pass 2: rewrite `name` and any internal `dialer-proxy` chain references, then append.
        let proxies_entry = map
            .entry(Value::String("proxies".into()))
            .or_insert_with(|| Value::Sequence(Vec::new()));
        if !proxies_entry.is_sequence() {
            *proxies_entry = Value::Sequence(Vec::new());
        }
        let target_proxies = proxies_entry
            .as_sequence_mut()
            .expect("proxies ensured as sequence");
        for (runtime_name, mut pm) in renamed {
            pm.insert(Value::String("name".into()), Value::String(runtime_name.clone()));
            if let Some(dialer) = pm.get("dialer-proxy").and_then(Value::as_str)
                && let Some(remapped) = node_map.get(dialer.trim())
            {
                pm.insert(
                    Value::String("dialer-proxy".into()),
                    Value::String(remapped.clone()),
                );
            }
            target_proxies.push(Value::Mapping(pm));
            group_members.push(runtime_name);
        }

        ai_cfg
            .selected_node
            .as_ref()
            .filter(|s| node_map.contains_key(s.as_str()))
            .cloned()
            .or_else(|| pick_default_node(&ai_nodes))
    };

    let initial_node = selected_display
        .as_deref()
        .and_then(|d| node_map.get(d))
        .cloned()
        .or_else(|| group_members.first().cloned());

    if let Some(ref target) = initial_node
        && let Some(pos) = group_members.iter().position(|n| n == target)
        && pos > 0
    {
        let chosen = group_members.remove(pos);
        group_members.insert(0, chosen);
    }

    let mut ai_group_map = Mapping::new();
    ai_group_map.insert(Value::String("name".into()), Value::String(group_name.clone()));
    ai_group_map.insert(Value::String("type".into()), Value::String("select".into()));
    ai_group_map.insert(
        Value::String("proxies".into()),
        Value::Sequence(group_members.into_iter().map(Value::String).collect()),
    );

    let groups_entry = map
        .entry(Value::String("proxy-groups".into()))
        .or_insert_with(|| Value::Sequence(Vec::new()));
    if !groups_entry.is_sequence() {
        *groups_entry = Value::Sequence(Vec::new());
    }
    groups_entry
        .as_sequence_mut()
        .expect("proxy-groups ensured as sequence")
        .push(Value::Mapping(ai_group_map));

    Ok(InjectedAiOutlet {
        group_name,
        node_map,
        initial_node,
    })
}

fn build_tun_value(enable: bool, ipv6: bool) -> Value {
    let mut tun = Mapping::new();
    tun.insert(Value::String("enable".into()), Value::Bool(enable));
    #[cfg(not(any(target_os = "macos", target_os = "android")))]
    tun.insert(Value::String("device".into()), Value::String("Orbsi".into()));
    #[cfg(target_os = "android")]
    {
        tun.insert("file-descriptor".into(), Value::Number(3.into()));
        tun.insert("inet4-address".into(), Value::Sequence(vec!["198.18.0.1/30".into()]));
        if ipv6 {
            tun.insert("inet6-address".into(), Value::Sequence(vec!["fdfe:dcba:9876::1/126".into()]));
        }
    }
    #[cfg(target_os = "macos")]
    {
        // Native Mihomo (sing-tun) utun managed by the privileged LaunchDaemon helper:
        // `auto-route: true` applies `route-exclude-address` and tracks Wi-Fi/Ethernet switches;
        // `dns-mode: native` registers ephemeral 198.18.0.2 DNS via SCDynamicStoreAddTemporaryValue
        // so LAN gateway DNS (e.g. 192.168.1.1) never leaks and macOS auto-cleans on exit/crash.
        tun.insert("inet4-address".into(), Value::Sequence(vec!["198.18.0.1/30".into()]));
        if ipv6 {
            tun.insert("inet6-address".into(), Value::Sequence(vec!["fdfe:dcba:9876::1/126".into()]));
        }
        tun.insert("dns-mode".into(), Value::String("native".into()));
    }
    #[cfg(not(any(target_os = "macos", target_os = "android")))]
    let _ = ipv6;
    // `mixed` stack uses OS native `system` stack for TCP (high throughput, low RAM) and
    // gVisor for UDP (reliable NAT/broadcast/QUIC handling, matching Clash Meta / FlClash).
    tun.insert(Value::String("stack".into()), Value::String(if cfg!(target_os = "android") { "gvisor" } else { "mixed" }.into()));
    // Standard 1500 MTU prevents jumbo-frame PMTU blackholes on Wi-Fi, PPPoE, and Hyper-V NICs.
    tun.insert(Value::String("mtu".into()), Value::Number(1500.into()));
    tun.insert(Value::String("auto-route".into()), Value::Bool(!cfg!(target_os = "android")));
    tun.insert(
        Value::String("auto-detect-interface".into()),
        Value::Bool(!cfg!(target_os = "android")),
    );
    tun.insert(Value::String("strict-route".into()), Value::Bool(false));
    tun.insert(
        Value::String("endpoint-independent-nat".into()),
        Value::Bool(true),
    );
    tun.insert(
        Value::String("dns-hijack".into()),
        Value::Sequence(vec![
            Value::String("any:53".into()),
            Value::String("tcp://any:53".into()),
        ]),
    );
    // Complete RFC local / LAN / CGNAT / multicast / broadcast exclusion set so LAN discovery
    // protocols (KDE Connect UDP 1716 -> 255.255.255.255, LocalSend, AirDrop, mDNS, SSDP, SMB,
    // Tailscale) bypass TUN cleanly instead of being swallowed by a `240.0.0.0/4` complement route.
    let excludes = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ];
    tun.insert(
        Value::String("route-exclude-address".into()),
        Value::Sequence(excludes.into_iter().map(|s| Value::String(s.into())).collect()),
    );
    Value::Mapping(tun)
}

/// Encodes characters that have special syntactic meaning inside Mihomo DNS URL fragments
/// (`#proxy&param=val`), keeping ASCII, spaces, CJK, and emoji readable.
fn encode_dns_proxy_tag(primary_group: &str) -> String {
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

fn value_contains_missing_rule_set(val: &Value, active_providers: &HashSet<String>) -> bool {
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

fn collect_active_rule_providers(map: &Mapping) -> HashSet<String> {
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
fn harden_imported_dns(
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

fn insert_ai_dns_policies(policy: &mut Mapping, ai_group: &str) {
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
fn build_stable_tun_dns(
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
fn ensure_sniffer(map: &mut Mapping) {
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

fn mapping_entry<'a>(map: &'a mut Mapping, key: &str) -> &'a mut Mapping {
    let entry = map.entry(Value::String(key.into())).or_insert(Value::Null);
    if !entry.is_mapping() {
        *entry = Value::Mapping(Mapping::new());
    }
    entry.as_mapping_mut().unwrap()
}

fn sequence_entry<'a>(map: &'a mut Mapping, key: &str) -> &'a mut Vec<Value> {
    let entry = map.entry(Value::String(key.into())).or_insert(Value::Null);
    if !entry.is_sequence() {
        *entry = Value::Sequence(Vec::new());
    }
    entry.as_sequence_mut().unwrap()
}

fn merge_domains(map: &mut Mapping, key: &str, domains: &[&str]) {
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

fn neutralize_auto_switch_groups(map: &mut Mapping, primary_group: &str) {
    let Some(Value::Sequence(groups)) = map.get_mut(Value::String("proxy-groups".into())) else {
        return;
    };

    let mut neutralized: HashSet<String> = HashSet::new();
    for g in groups.iter_mut() {
        let Some(gm) = g.as_mapping_mut() else { continue };
        let gname = gm
            .get(Value::String("name".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if gname.is_empty() || gname == primary_group {
            continue;
        }
        let gtype = gm
            .get(Value::String("type".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if matches!(
            gtype.to_ascii_lowercase().as_str(),
            "url-test" | "fallback" | "load-balance"
        ) {
            neutralized.insert(gname);
            gm.insert(Value::String("type".into()), Value::String("select".into()));
            for probe_key in [
                "url",
                "interval",
                "tolerance",
                "timeout",
                "lazy",
                "expected-status",
                "max-failed-times",
                "strategy",
            ] {
                gm.remove(Value::String(probe_key.into()));
            }
            gm.insert(
                Value::String("proxies".into()),
                Value::Sequence(vec![Value::String(primary_group.to_string())]),
            );
        }
    }

    if neutralized.is_empty() {
        return;
    }

    // Remove neutralized group names from remaining select groups so `auto_group -> primary_group`
    // can never form a dependency cycle in Mihomo.
    for g in groups.iter_mut() {
        let Some(gm) = g.as_mapping_mut() else { continue };
        let gname = gm
            .get(Value::String("name".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if neutralized.contains(gname) {
            continue;
        }
        if let Some(Value::Sequence(proxies)) = gm.get_mut(Value::String("proxies".into())) {
            let had_any = !proxies.is_empty();
            proxies.retain(|v| v.as_str().is_none_or(|s| !neutralized.contains(s)));
            if had_any && proxies.is_empty() {
                proxies.push(Value::String(primary_group.to_string()));
            }
        }
    }
}

/// Converts unbundled `GEOIP` / `GEOSITE` rules in `rules` and `sub-rules` into proxied MetaCubeX
/// `.mrs` `rule-providers`, and removes unbundled `IP-ASN` rules so Mihomo never stalls startup
/// attempting to download `country.mmdb`, `geosite.dat`, or `ASN.mmdb` directly from GitHub.
fn rewrite_unbundled_geo_rules(map: &mut Mapping) {
    let mut injected_providers: Vec<(String, &'static str, String)> = Vec::new();

    if let Some(Value::Sequence(rules)) = map.get_mut(Value::String("rules".into())) {
        rewrite_rule_sequence(rules, &mut injected_providers);
    }
    if let Some(Value::Mapping(sub_rules)) = map.get_mut(Value::String("sub-rules".into())) {
        for (_, v) in sub_rules.iter_mut() {
            if let Value::Sequence(seq) = v {
                rewrite_rule_sequence(seq, &mut injected_providers);
            }
        }
    }

    if injected_providers.is_empty() {
        return;
    }

    let rp_key = Value::String("rule-providers".into());
    let entry = map
        .entry(rp_key)
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    if !entry.is_mapping() {
        *entry = Value::Mapping(Mapping::new());
    }
    if let Some(providers) = entry.as_mapping_mut() {
        for (name, behavior, url) in injected_providers {
            let pkey = Value::String(name);
            if providers.contains_key(&pkey) {
                continue;
            }
            let mut pm = Mapping::new();
            pm.insert(Value::String("type".into()), Value::String("http".into()));
            pm.insert(
                Value::String("behavior".into()),
                Value::String(behavior.into()),
            );
            pm.insert(Value::String("format".into()), Value::String("mrs".into()));
            pm.insert(Value::String("url".into()), Value::String(url));
            pm.insert(Value::String("interval".into()), Value::Number(86400.into()));
            providers.insert(pkey, Value::Mapping(pm));
        }
    }
}

fn rewrite_rule_sequence(
    rules: &mut Vec<Value>,
    injected: &mut Vec<(String, &'static str, String)>,
) {
    let mut out = Vec::with_capacity(rules.len());
    for item in rules.drain(..) {
        let Some(s) = item.as_str() else {
            out.push(item);
            continue;
        };
        if let Some(rewritten) = rewrite_single_geo_rule(s, injected) {
            out.push(Value::String(rewritten));
        }
    }
    *rules = out;
}

fn safe_provider_slug(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else if c == '!' {
                'n'
            } else {
                '_'
            }
        })
        .collect()
}

fn register_geoip_provider(
    raw_code: &str,
    injected: &mut Vec<(String, &'static str, String)>,
) -> Option<String> {
    let lower = raw_code.trim().to_ascii_lowercase();
    if lower.is_empty()
        || !lower
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return None;
    }
    let mrs_name = if lower == "lan" { "private" } else { lower.as_str() };
    let provider_name = format!("orbsi_geoip_{}", safe_provider_slug(mrs_name));
    let url = format!(
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/{mrs_name}.mrs"
    );
    injected.push((provider_name.clone(), "ipcidr", url));
    Some(provider_name)
}

fn register_geosite_provider(
    raw_cat: &str,
    injected: &mut Vec<(String, &'static str, String)>,
) -> Option<String> {
    let lower = raw_cat.trim().to_ascii_lowercase();
    if lower.is_empty()
        || !lower
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '!' | '@'))
    {
        return None;
    }
    let provider_name = format!("orbsi_geosite_{}", safe_provider_slug(&lower));
    let url = format!(
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{lower}.mrs"
    );
    injected.push((provider_name.clone(), "domain", url));
    Some(provider_name)
}

/// Returns `Some(rewritten_rule)` or `None` if the rule must be dropped (e.g. unbundled `IP-ASN`).
fn rewrite_single_geo_rule(
    rule: &str,
    injected: &mut Vec<(String, &'static str, String)>,
) -> Option<String> {
    let trimmed = rule.trim();
    let upper = trimmed.to_ascii_uppercase();

    // Unbundled `ASN.mmdb` rules (top-level or inside compound AND/OR/NOT) would stall startup.
    if upper.starts_with("IP-ASN,") || upper.contains("(IP-ASN,") {
        return None;
    }

    if let Some((head, rest)) = trimmed.split_once(',') {
        let head_upper = head.trim().to_ascii_uppercase();
        if head_upper == "GEOIP" {
            let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
            if parts.len() >= 2 {
                let provider = register_geoip_provider(parts[0], injected)?;
                let mut rebuilt = format!("RULE-SET,{provider},{}", parts[1]);
                for extra in &parts[2..] {
                    if !extra.is_empty() {
                        rebuilt.push(',');
                        rebuilt.push_str(extra);
                    }
                }
                return Some(rebuilt);
            }
            return None;
        }
        if head_upper == "GEOSITE" {
            let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
            if parts.len() >= 2 {
                let provider = register_geosite_provider(parts[0], injected)?;
                let mut rebuilt = format!("RULE-SET,{provider},{}", parts[1]);
                for extra in &parts[2..] {
                    if !extra.is_empty() {
                        rebuilt.push(',');
                        rebuilt.push_str(extra);
                    }
                }
                return Some(rebuilt);
            }
            return None;
        }
    }

    // Compound logic rules like `AND,((NETWORK,TCP),(GEOIP,CN)),DIRECT` or `NOT,((GEOSITE,cn)),Proxy`
    if upper.contains("(GEOIP,") || upper.contains("(GEOSITE,") {
        return rewrite_compound_geo_atoms(trimmed, injected);
    }

    Some(trimmed.to_string())
}

fn rewrite_compound_geo_atoms(
    rule: &str,
    injected: &mut Vec<(String, &'static str, String)>,
) -> Option<String> {
    let mut out = String::with_capacity(rule.len() + 32);
    let bytes = rule.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            let rest = &rule[i + 1..];
            let rest_upper = rest.to_ascii_uppercase();
            let atom_kind = if rest_upper.starts_with("GEOIP,") {
                Some(("GEOIP", 6usize))
            } else if rest_upper.starts_with("GEOSITE,") {
                Some(("GEOSITE", 8usize))
            } else {
                None
            };
            if let Some((kind, prefix_len)) = atom_kind {
                if let Some(close_rel) = rest.find(')') {
                    let arg_raw = &rest[prefix_len..close_rel];
                    let (code, suffix) = match arg_raw.split_once(',') {
                        Some((c, s)) => (c.trim(), Some(s.trim())),
                        None => (arg_raw.trim(), None),
                    };
                    let provider = if kind == "GEOIP" {
                        register_geoip_provider(code, injected)?
                    } else {
                        register_geosite_provider(code, injected)?
                    };
                    out.push_str("(RULE-SET,");
                    out.push_str(&provider);
                    if let Some(s) = suffix.filter(|s| !s.is_empty()) {
                        out.push(',');
                        out.push_str(s);
                    }
                    out.push(')');
                    i += 1 + close_rel + 1;
                    continue;
                }
            }
        }
        let ch = rule[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

fn harden_rule_providers(map: &mut Mapping, primary_group: &str, strip_file_providers: bool) {
    let valid_groups: HashSet<String> = map
        .get(Value::String("proxy-groups".into()))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|g| {
                    g.as_mapping()?
                        .get(Value::String("name".into()))?
                        .as_str()
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();

    let Some(Value::Mapping(providers)) = map.get_mut(Value::String("rule-providers".into())) else {
        return;
    };
    if strip_file_providers {
        providers.retain(|_, v| {
            !v.as_mapping()
                .and_then(|pm| pm.get("type"))
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("file"))
        });
    }
    let mut used_paths: HashSet<String> = HashSet::new();
    for (k, v) in providers.iter_mut() {
        let Some(pm) = v.as_mapping_mut() else { continue };
        let is_http = pm
            .get(Value::String("type".into()))
            .and_then(|t| t.as_str())
            .is_some_and(|t| t.eq_ignore_ascii_case("http"));
        if !is_http {
            continue;
        }
        let url_str = pm
            .get(Value::String("url".into()))
            .and_then(|u| u.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_github_hosted = url_str.contains("githubusercontent.com")
            || url_str.contains("github.com")
            || url_str.contains("jsdelivr.net");
        let proxy_key = Value::String("proxy".into());
        let needs_proxy_override = match pm.get(&proxy_key).and_then(|p| p.as_str()) {
            None => true,
            Some(p) if p.trim().is_empty() => true,
            Some(p) if p.eq_ignore_ascii_case("DIRECT") && is_github_hosted => true,
            Some(p) if !p.eq_ignore_ascii_case("DIRECT") && !valid_groups.contains(p) => true,
            _ => false,
        };
        if needs_proxy_override {
            pm.insert(proxy_key, Value::String(primary_group.to_string()));
        }
        // Always confine HTTP rule-provider cache paths under `./ruleset/` so an untrusted
        // subscription cannot overwrite `./config.yaml` or `./BundleMRS.7z` or escape via `..`.
        let name = k.as_str().unwrap_or("ruleset");
        let base_safe: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' })
            .collect();
        let base_safe = if base_safe.is_empty() { "ruleset".to_string() } else { base_safe };
        let ext = pm
            .get(Value::String("format".into()))
            .and_then(|f| f.as_str())
            .filter(|f| f.eq_ignore_ascii_case("mrs"))
            .map(|_| "mrs")
            .unwrap_or("yaml");
        let mut candidate = format!("./ruleset/{base_safe}.{ext}");
        let mut suffix = 2u32;
        while !used_paths.insert(candidate.to_ascii_lowercase()) {
            candidate = format!("./ruleset/{base_safe}_{suffix}.{ext}");
            suffix += 1;
        }
        pm.insert(Value::String("path".into()), Value::String(candidate));
    }
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn rules_use_process_matching(map: &Mapping) -> bool {
    let has_proc = |seq: &[Value]| {
        seq.iter()
            .any(|r| r.as_str().is_some_and(|s| contains_ascii_ignore_case(s, "PROCESS-")))
    };
    if map
        .get(Value::String("rules".into()))
        .and_then(Value::as_sequence)
        .is_some_and(|seq| has_proc(seq))
    {
        return true;
    }
    if let Some(Value::Mapping(sub_rules)) = map.get(Value::String("sub-rules".into())) {
        return sub_rules
            .values()
            .filter_map(Value::as_sequence)
            .any(|seq| has_proc(seq));
    }
    false
}

fn extract_nodes_from_mapping(map: &Mapping) -> Vec<NodeItem> {
    let Some(Value::Sequence(proxies)) = map.get(Value::String("proxies".into())) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut nodes = Vec::new();
    for item in proxies {
        let Value::Mapping(pm) = item else { continue };
        let Some(name) = pm
            .get(Value::String("name".into()))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if !seen.insert(name.to_string()) {
            continue;
        }
        let raw_type = pm
            .get(Value::String("type".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("proxy");
        // A subscription can define direct/pass adapters for its own rules.
        // They must never become the automatic fallback when a node disappears.
        if matches!(raw_type.trim().to_ascii_lowercase().as_str(), "direct" | "pass") {
            continue;
        }
        nodes.push(NodeItem {
            name: name.to_string(),
            protocol: short_protocol_badge(raw_type),
            region_code: infer_region_code(name),
            delay_ms: None,
            delay_error: None,
        });
    }
    nodes
}

// Group names are interpolated into comma-delimited rule strings. Keep unsafe groups
// intact for references from the subscription, but never use them as rule targets.
fn valid_rule_target(name: &str) -> bool {
    !name.is_empty() && name.trim() == name && !name.contains([',', '\r', '\n'])
}

fn detect_or_inject_primary_group(map: &mut Mapping, nodes: &[NodeItem]) -> String {
    let node_names: HashSet<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
    let preferred_hints = [
        "orbsi",
        "节点选择",
        "手动选择",
        "代理",
        "proxy",
        "select",
        "main",
        "si",
        "ai",
    ];

    if let Some(Value::Sequence(groups)) = map.get(Value::String("proxy-groups".into())) {
        let mut best: Option<(usize, String)> = None;
        for g in groups {
            let Value::Mapping(gm) = g else { continue };
            let gtype = gm
                .get(Value::String("type".into()))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !gtype.eq_ignore_ascii_case("select") {
                continue;
            }
            let Some(gname) = gm.get(Value::String("name".into())).and_then(|v| v.as_str()) else {
                continue;
            };
            if !valid_rule_target(gname) {
                continue;
            }
            let gproxies = gm
                .get(Value::String("proxies".into()))
                .and_then(|v| v.as_sequence());
            let direct_node_hits = gproxies
                .map(|seq| {
                    seq.iter()
                        .filter_map(|v| v.as_str())
                        .filter(|p| node_names.contains(*p))
                        .count()
                })
                .unwrap_or(0);
            if direct_node_hits == 0 {
                continue;
            }
            let lower = gname.to_lowercase();
            let hint_bonus = if preferred_hints.iter().any(|h| lower.contains(h)) {
                10_000
            } else {
                0
            };
            let score = hint_bonus + direct_node_hits;
            if best.as_ref().is_none_or(|(b, _)| score > *b) {
                best = Some((score, gname.to_string()));
            }
        }
        if let Some((_, chosen)) = best {
            return chosen;
        }
    }

    // Fallback for real-world airport YAMLs where the top `select` group (e.g. `节点选择`
    // referenced by `MATCH,节点选择`) only lists sub-groups like `[自动选择, 香港节点]` rather
    // than direct nodes: attach all direct nodes into that existing `select` group so clicking
    // any node in Orbsi actually routes traffic through it instead of creating an orphan group.
    let match_target: Option<String> = map
        .get(Value::String("rules".into()))
        .and_then(|v| v.as_sequence())
        .and_then(|rules| {
            rules.iter().rev().find_map(|r| {
                let s = r.as_str()?.trim();
                let rest = s
                    .strip_prefix("MATCH,")
                    .or_else(|| s.strip_prefix("match,"))?;
                let target = rest.split(',').next()?.trim();
                if target.is_empty()
                    || target.eq_ignore_ascii_case("DIRECT")
                    || target.eq_ignore_ascii_case("REJECT")
                {
                    None
                } else {
                    Some(target.to_string())
                }
            })
        });

    if let Some(Value::Sequence(groups)) = map.get_mut(Value::String("proxy-groups".into())) {
        let mut target_idx: Option<usize> = None;
        if let Some(ref mt) = match_target && valid_rule_target(mt) {
            target_idx = groups.iter().position(|g| {
                g.as_mapping().is_some_and(|gm| {
                    gm.get(Value::String("type".into()))
                        .and_then(|v| v.as_str())
                        .is_some_and(|t| t.eq_ignore_ascii_case("select"))
                        && gm
                            .get(Value::String("name".into()))
                            .and_then(|v| v.as_str())
                            == Some(mt.as_str())
                })
            });
        }
        if target_idx.is_none() {
            target_idx = groups.iter().position(|g| {
                g.as_mapping().is_some_and(|gm| {
                    gm.get(Value::String("type".into()))
                        .and_then(|v| v.as_str())
                        .is_some_and(|t| t.eq_ignore_ascii_case("select"))
                        && gm
                            .get(Value::String("name".into()))
                            .and_then(|v| v.as_str())
                            .is_some_and(valid_rule_target)
                })
            });
        }
        if let Some(idx) = target_idx {
            if let Some(gm) = groups[idx].as_mapping_mut() {
                let gname = gm
                    .get(Value::String("name".into()))
                    .and_then(|v| v.as_str())
                    .unwrap_or("Orbsi")
                    .to_string();
                let key = Value::String("proxies".into());
                let entry = gm
                    .entry(key)
                    .or_insert_with(|| Value::Sequence(Vec::new()));
                if let Some(seq) = entry.as_sequence_mut() {
                    let existing: HashSet<String> = seq
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect();
                    for n in nodes {
                        if !existing.contains(&n.name) {
                            seq.push(Value::String(n.name.clone()));
                        }
                    }
                }
                return gname;
            }
        }
    }

    // A node or an existing non-select group may already own the default name.
    let mut taken = node_names;
    if let Some(groups) = map.get("proxy-groups").and_then(Value::as_sequence) {
        taken.extend(groups.iter().filter_map(|g| g.get("name")?.as_str()));
    }
    let mut name = "Orbsi".to_owned();
    for n in 2.. {
        if !taken.contains(name.as_str()) {
            break;
        }
        name = format!("Orbsi-{n}");
    }
    let mut group = Mapping::new();
    group.insert(Value::String("name".into()), Value::String(name.clone()));
    group.insert(Value::String("type".into()), Value::String("select".into()));
    group.insert(
        Value::String("proxies".into()),
        Value::Sequence(
            nodes
                .iter()
                .map(|n| Value::String(n.name.clone()))
                .collect(),
        ),
    );
    let key = Value::String("proxy-groups".into());
    if let Some(Value::Sequence(seq)) = map.get_mut(&key) {
        seq.insert(0, Value::Mapping(group));
    } else {
        map.insert(key, Value::Sequence(vec![Value::Mapping(group)]));
    }
    name
}

fn ensure_rules_exist(map: &mut Mapping, primary_group: &str) {
    let key = Value::String("rules".into());
    let has_rules = map
        .get(&key)
        .and_then(|v| v.as_sequence())
        .is_some_and(|s| !s.is_empty());
    if has_rules {
        return;
    }
    let rules = vec![
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string(),
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string(),
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string(),
        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve".to_string(),
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string(),
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string(),
        "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve".to_string(),
        "IP-CIDR,240.0.0.0/4,DIRECT,no-resolve".to_string(),
        "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve".to_string(),
        "IP-CIDR6,::1/128,DIRECT,no-resolve".to_string(),
        "IP-CIDR6,fc00::/7,DIRECT,no-resolve".to_string(),
        "IP-CIDR6,fe80::/10,DIRECT,no-resolve".to_string(),
        "IP-CIDR6,ff00::/8,DIRECT,no-resolve".to_string(),
        "DOMAIN-SUFFIX,local,DIRECT".to_string(),
        "DOMAIN-SUFFIX,lan,DIRECT".to_string(),
        format!("DOMAIN-SUFFIX,openai.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,chatgpt.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,oaistatic.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,oaiusercontent.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,anthropic.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,claude.ai,{primary_group}"),
        format!("DOMAIN-SUFFIX,gemini.google.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,googleapis.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,google.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,github.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,githubusercontent.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,huggingface.co,{primary_group}"),
        format!("DOMAIN-SUFFIX,x.ai,{primary_group}"),
        format!("DOMAIN-SUFFIX,cursor.sh,{primary_group}"),
        "DOMAIN-SUFFIX,cn,DIRECT".to_string(),
        "DOMAIN-SUFFIX,baidu.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,qq.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,weixin.qq.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,taobao.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,jd.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,bilibili.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,zhihu.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,douyin.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,aliyun.com,DIRECT".to_string(),
        format!("MATCH,{primary_group}"),
        // The minimal built-in policy for node-only subscriptions must also fail closed.
        "MATCH,REJECT".to_string(),
    ];
    map.insert(
        key,
        Value::Sequence(rules.into_iter().map(Value::String).collect()),
    );
}

/// With store-selected disabled, Mihomo otherwise selects DIRECT between loading
/// a configuration and receiving the first selector PUT. Bind the chosen node in
/// the payload itself, including for ordinary URL refreshes and cold starts.
fn pin_global_selector(map: &mut Mapping, nodes: &[NodeItem], selected: &str) {
    let Some(groups) = map.get_mut("proxy-groups").and_then(Value::as_sequence_mut) else {
        return;
    };
    // Do not delegate to a group that might itself refer to GLOBAL.
    let mut choices = vec![Value::String(selected.into())];
    choices.extend(nodes.iter().filter(|n| n.name != selected).map(|n| Value::String(n.name.clone())));
    let mut global = Mapping::new();
    global.insert("name".into(), "GLOBAL".into());
    global.insert("type".into(), "select".into());
    global.insert("proxies".into(), Value::Sequence(choices));
    groups.retain(|g| g.get("name").and_then(Value::as_str) != Some("GLOBAL"));
    groups.push(Value::Mapping(global));
}

fn promote_selected_node(map: &mut Mapping, group_name: &str, selected_node: &str) {
    let Some(Value::Sequence(groups)) = map.get_mut(Value::String("proxy-groups".into())) else {
        return;
    };
    for g in groups {
        let Value::Mapping(gm) = g else { continue };
        let is_target = gm
            .get(Value::String("name".into()))
            .and_then(|v| v.as_str())
            .is_some_and(|n| n == group_name);
        if !is_target {
            continue;
        }
        if let Some(Value::Sequence(proxies)) = gm.get_mut(Value::String("proxies".into())) {
            if let Some(pos) = proxies
                .iter()
                .position(|v| v.as_str() == Some(selected_node))
            {
                let item = proxies.remove(pos);
                proxies.insert(0, item);
            } else {
                proxies.insert(0, Value::String(selected_node.to_string()));
            }
        }
    }
}

pub fn short_protocol_badge(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "hysteria2" | "hy2" => "HY2".into(),
        "hysteria" => "HY1".into(),
        "vless" => "VLESS".into(),
        "vmess" => "VMess".into(),
        "ss" | "shadowsocks" => "SS".into(),
        "ssr" => "SSR".into(),
        "trojan" => "Trojan".into(),
        "tuic" => "TUIC".into(),
        "wireguard" | "wg" => "WG".into(),
        "anytls" => "AnyTLS".into(),
        "socks5" => "SOCKS".into(),
        "http" => "HTTP".into(),
        other => other.to_ascii_uppercase(),
    }
}

/// Strong subscription status/banner markers that never appear in real regional proxy nodes.
const STRONG_INFO_NODE_MARKERS: &[&str] = &[
    "剩余流量",
    "已用流量",
    "流量剩余",
    "本月流量",
    "套餐到期",
    "过期时间",
    "到期时间",
    "到期日期",
    "有效期至",
    "账号到期",
    "距离下次重置",
    "下次重置",
    "重置剩余",
    "流量重置",
    "最新官网",
    "永久官网",
    "官方网址",
    "官方网站",
    "官网:",
    "官网：",
    "防失联",
    "发布页",
    "备用地址",
    "最新地址",
    "电报群",
    "tg群",
    "交流群",
    "通知群",
    "订阅更新",
    "更新订阅",
    "重置流量",
    "到期提醒",
];

const fn ascii_letter_mask(s: &str) -> u32 {
    let bytes = s.as_bytes();
    let mut mask = 0u32;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b >= b'a' && b <= b'z' {
            mask |= 1u32 << (b - b'a');
        }
        i += 1;
    }
    mask
}

/// Infers an ISO-like region code from a node name so the compact World Map can place a live beacon.
pub fn infer_region_code(name: &str) -> String {
    // Lowercase ASCII bytes onto the stack for typical node names (<= 128 B) to avoid heap allocs,
    // and compute an ASCII letter bitmask + non-ASCII flag in a single pass.
    let mut stack_buf = [0u8; 128];
    let mut heap_buf = Vec::new();
    let bytes = name.as_bytes();
    let mut letter_mask = 0u32;
    let mut has_non_ascii = false;
    let lower_bytes: &[u8] = if bytes.len() <= stack_buf.len() {
        for (dst, &b) in stack_buf.iter_mut().zip(bytes.iter()) {
            let lb = b.to_ascii_lowercase();
            *dst = lb;
            if lb >= b'a' && lb <= b'z' {
                letter_mask |= 1u32 << (lb - b'a');
            } else if lb >= 0x80 {
                has_non_ascii = true;
            }
        }
        &stack_buf[..bytes.len()]
    } else {
        heap_buf.reserve(bytes.len());
        for &b in bytes {
            let lb = b.to_ascii_lowercase();
            heap_buf.push(lb);
            if lb >= b'a' && lb <= b'z' {
                letter_mask |= 1u32 << (lb - b'a');
            } else if lb >= 0x80 {
                has_non_ascii = true;
            }
        }
        &heap_buf
    };
    // Lowercasing ASCII bytes preserves UTF-8 validity.
    let lower = unsafe { std::str::from_utf8_unchecked(lower_bytes) };

    if has_non_ascii && STRONG_INFO_NODE_MARKERS.iter().any(|m| lower.contains(m)) {
        return "GLOBAL".to_string();
    }

    const CHECKS: &[(&str, &[&str], &[(&str, u32)])] = &[
        (
            "JP",
            &["日本", "东京", "大阪", "🇯🇵"],
            &[
                ("tokyo", ascii_letter_mask("tokyo")),
                ("osaka", ascii_letter_mask("osaka")),
                ("japan", ascii_letter_mask("japan")),
            ],
        ),
        (
            "SG",
            &["新加坡", "狮城", "🇸🇬"],
            &[("singapore", ascii_letter_mask("singapore"))],
        ),
        (
            "HK",
            &["香港", "🇭🇰"],
            &[
                ("hong kong", ascii_letter_mask("hong kong")),
                ("hongkong", ascii_letter_mask("hongkong")),
            ],
        ),
        (
            "TW",
            &["台湾", "台北", "高雄", "🇹🇼"],
            &[
                ("taiwan", ascii_letter_mask("taiwan")),
                ("taipei", ascii_letter_mask("taipei")),
            ],
        ),
        (
            "KR",
            &["韩国", "首尔", "🇰🇷"],
            &[
                ("korea", ascii_letter_mask("korea")),
                ("seoul", ascii_letter_mask("seoul")),
            ],
        ),
        (
            "US",
            &["美国", "硅谷", "洛杉矶", "西雅图", "纽约", "圣何塞", "芝加哥", "达拉斯", "🇺🇸"],
            &[
                ("united states", ascii_letter_mask("united states")),
                ("usa", ascii_letter_mask("usa")),
                ("silicon", ascii_letter_mask("silicon")),
                ("los angeles", ascii_letter_mask("los angeles")),
                ("seattle", ascii_letter_mask("seattle")),
                ("new york", ascii_letter_mask("new york")),
                ("san jose", ascii_letter_mask("san jose")),
            ],
        ),
        (
            "UK",
            &["英国", "伦敦", "🇬🇧"],
            &[
                ("london", ascii_letter_mask("london")),
                ("united kingdom", ascii_letter_mask("united kingdom")),
                ("britain", ascii_letter_mask("britain")),
            ],
        ),
        (
            "DE",
            &["德国", "法兰克福", "🇩🇪"],
            &[
                ("germany", ascii_letter_mask("germany")),
                ("frankfurt", ascii_letter_mask("frankfurt")),
            ],
        ),
        (
            "FR",
            &["法国", "巴黎", "🇫🇷"],
            &[
                ("france", ascii_letter_mask("france")),
                ("paris", ascii_letter_mask("paris")),
            ],
        ),
        (
            "NL",
            &["荷兰", "阿姆斯特丹", "🇳🇱"],
            &[
                ("netherlands", ascii_letter_mask("netherlands")),
                ("amsterdam", ascii_letter_mask("amsterdam")),
            ],
        ),
        (
            "CA",
            &["加拿大", "多伦多", "温哥华", "🇨🇦"],
            &[
                ("canada", ascii_letter_mask("canada")),
                ("toronto", ascii_letter_mask("toronto")),
                ("vancouver", ascii_letter_mask("vancouver")),
            ],
        ),
        (
            "AU",
            &["澳大利亚", "澳洲", "悉尼", "墨尔本", "🇦🇺"],
            &[
                ("australia", ascii_letter_mask("australia")),
                ("sydney", ascii_letter_mask("sydney")),
                ("melbourne", ascii_letter_mask("melbourne")),
            ],
        ),
        (
            "IN",
            &["印度", "孟买", "🇮🇳"],
            &[
                ("india", ascii_letter_mask("india")),
                ("mumbai", ascii_letter_mask("mumbai")),
            ],
        ),
    ];
    for &(code, non_ascii_kws, ascii_kws) in CHECKS {
        if has_non_ascii && non_ascii_kws.iter().any(|k| lower.contains(k)) {
            return code.to_string();
        }
        if ascii_kws
            .iter()
            .any(|&(k, req)| (letter_mask & req) == req && lower.contains(k))
        {
            return code.to_string();
        }
    }
    // Fallback token checks for isolated 2-letter codes like "US 01", "[JP]", "SG-2".
    // Guard `"gb"` against Gigabyte traffic quantities like "998.78 GB" or "500 GB".
    let mut prev_ends_with_digit = false;
    for token in lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
    {
        match token {
            "jp" => return "JP".into(),
            "sg" => return "SG".into(),
            "hk" => return "HK".into(),
            "tw" => return "TW".into(),
            "kr" => return "KR".into(),
            "us" => return "US".into(),
            "uk" => return "UK".into(),
            "gb" if !prev_ends_with_digit => return "UK".into(),
            "de" => return "DE".into(),
            "fr" => return "FR".into(),
            "nl" => return "NL".into(),
            "ca" => return "CA".into(),
            "au" => return "AU".into(),
            "in" => return "IN".into(),
            _ => {}
        }
        prev_ends_with_digit = token.as_bytes().last().is_some_and(u8::is_ascii_digit);
    }
    "GLOBAL".to_string()
}

/// Detects airport subscription status/banner placeholder entries (e.g. `剩余流量：998.78 GB`,
/// `套餐到期：2026-12-31`, `最新官网：...`) that should remain visible for user reference but
/// must NOT be auto-selected as the active proxy node.
pub fn is_info_placeholder_node(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if STRONG_INFO_NODE_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    // For generic English/short info words, require no country/region hint so real regional nodes
    // (e.g. "HK Traffic 01") are never misclassified.
    if infer_region_code(trimmed) == "GLOBAL" {
        const WEAK_INFO_MARKERS: &[&str] = &[
            "expire",
            "expired",
            "remaining",
            "data left",
            "bandwidth",
            "traffic",
            "reset in",
            "website",
            "客服",
            "公告",
            "使用说明",
        ];
        if WEAK_INFO_MARKERS.iter().any(|m| lower.contains(m)) {
            return true;
        }
    }
    false
}

/// Picks the best default active node from `nodes`, skipping airport status/traffic placeholder
/// entries whenever at least one real proxy node exists.
pub fn pick_default_node(nodes: &[NodeItem]) -> Option<String> {
    nodes
        .iter()
        .find(|n| !is_info_placeholder_node(&n.name))
        .or_else(|| nodes.first())
        .map(|n| n.name.clone())
}

/// Aligns `dns.fake-ip-filter` and `dns.nameserver-policy` with user-defined Direct / Proxy / AI
/// domain rules so a domain marked `DIRECT` receives real local/domestic IPs (without leaking
/// plaintext DHCP DNS when encrypted DoH is enabled) and a domain marked `PROXY` / `AI` resolves
/// cleanly through the chosen outbound group even if it previously belonged to domestic filters.
fn apply_user_rule_dns_overrides(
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
                if is_fake_ip {
                    if let Some(Value::Sequence(filter_seq)) =
                        dns_map.get_mut(Value::String("fake-ip-filter".into()))
                    {
                        filter_seq.retain(|v| {
                            !v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&pattern))
                        });
                    }
                }
                let policy = mapping_entry(dns_map, "nameserver-policy");
                policy.insert(Value::String(pattern), Value::Sequence(primary_dns.clone()));
            }
            UserRuleAction::Ai => {
                if is_fake_ip {
                    if let Some(Value::Sequence(filter_seq)) =
                        dns_map.get_mut(Value::String("fake-ip-filter".into()))
                    {
                        filter_seq.retain(|v| {
                            !v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&pattern))
                        });
                    }
                }
                let policy = mapping_entry(dns_map, "nameserver-policy");
                policy.insert(Value::String(pattern), Value::Sequence(ai_dns.clone()));
            }
            UserRuleAction::Reject => {}
        }
    }
}

/// When `use_global_rules == false` and a `proxy-providers` expansion injected a synthetic
/// `"Orbsi"` selector that the subscription's own rules never reference, point `primary_group`
/// at the subscription's `MATCH` target `select` group (with all nodes ensured inside it) so
/// switching nodes in the UI actually routes traffic.
fn align_primary_group_with_subscription_rules(
    map: &mut Mapping,
    nodes: &[NodeItem],
    current_primary: String,
) -> String {
    let rules_ref_primary = map
        .get(Value::String("rules".into()))
        .and_then(Value::as_sequence)
        .is_some_and(|rules| {
            rules.iter().any(|r| {
                r.as_str().is_some_and(|line| {
                    let trimmed = line.trim();
                    let parts: Vec<&str> = trimmed.split(',').collect();
                    parts.iter().any(|p| p.trim() == current_primary)
                })
            })
        });
    if rules_ref_primary {
        return current_primary;
    }
    let match_target: Option<String> = map
        .get(Value::String("rules".into()))
        .and_then(Value::as_sequence)
        .and_then(|rules| {
            rules.iter().rev().find_map(|r| {
                let s = r.as_str()?.trim();
                let rest = s
                    .strip_prefix("MATCH,")
                    .or_else(|| s.strip_prefix("match,"))?;
                let target = rest.split(',').next()?.trim();
                if target.is_empty()
                    || target.eq_ignore_ascii_case("DIRECT")
                    || target.eq_ignore_ascii_case("REJECT")
                {
                    None
                } else {
                    Some(target.to_string())
                }
            })
        });
    let Some(target_name) = match_target else {
        return current_primary;
    };
    if !valid_rule_target(&target_name) {
        return current_primary;
    }
    let Some(Value::Sequence(groups)) = map.get_mut(Value::String("proxy-groups".into())) else {
        return current_primary;
    };
    let Some(gm) = groups.iter_mut().find_map(|g| {
        let gm = g.as_mapping_mut()?;
        let is_select = gm
            .get(Value::String("type".into()))
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("select"));
        let is_name = gm
            .get(Value::String("name".into()))
            .and_then(Value::as_str)
            == Some(target_name.as_str());
        (is_select && is_name).then_some(gm)
    }) else {
        return current_primary;
    };
    let entry = gm
        .entry(Value::String("proxies".into()))
        .or_insert_with(|| Value::Sequence(Vec::new()));
    if let Some(seq) = entry.as_sequence_mut() {
        let existing: HashSet<String> = seq
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        for n in nodes {
            if !existing.contains(&n.name) {
                seq.push(Value::String(n.name.clone()));
            }
        }
    }
    target_name
}

pub fn looks_like_inline_subscription_text(s: &str) -> bool {
    let trimmed = s.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return false;
    }
    if looks_like_proxy_uri_list(trimmed) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("clash://")
        || lower.starts_with("orbsi://")
        || lower.starts_with("clash-verge://")
        || lower.starts_with("mihomo://")
    {
        return false;
    }
    if trimmed.contains('\n')
        && (trimmed.contains("proxies:") || trimmed.contains("proxy-providers:"))
    {
        return true;
    }
    if let Some(decoded) = try_decode_base64_text(trimmed) {
        let dec = decoded.trim();
        if looks_like_proxy_uri_list(dec)
            || dec.contains("proxies:")
            || dec.contains("proxy-providers:")
        {
            return true;
        }
    }
    false
}

pub fn looks_like_proxy_uri_list(s: &str) -> bool {
    let schemes = [
        "ss://",
        "vmess://",
        "vless://",
        "trojan://",
        "hysteria2://",
        "hy2://",
        "tuic://",
        "anytls://",
    ];
    s.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .take(5)
        .any(|line| schemes.iter().any(|p| line.get(..p.len()).is_some_and(|s| s.eq_ignore_ascii_case(p))))
}

pub fn decode_percent_utf8(s: &str) -> String {
    percent_decode_simple(s)
}

pub fn decode_base64_utf8(input: &str) -> Option<String> {
    try_decode_base64_text(input)
}

fn try_decode_base64_text(input: &str) -> Option<String> {
    let mut compact = Vec::with_capacity(input.len());
    let mut url_safe = false;
    let mut has_pad = false;
    for &b in input.as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'-' || b == b'_' {
            url_safe = true;
        } else if b == b'=' {
            has_pad = true;
        }
        compact.push(b);
    }
    if compact.len() < 8 {
        return None;
    }
    let decoded = if url_safe {
        if has_pad {
            base64::engine::general_purpose::URL_SAFE
                .decode(&compact)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&compact))
        } else {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&compact)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&compact))
        }
    } else if has_pad {
        base64::engine::general_purpose::STANDARD
            .decode(&compact)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&compact))
    } else {
        base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(&compact)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&compact))
    }
    .ok()?;
    String::from_utf8(decoded).ok()
}

fn parse_uri_lines(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut used_names = HashSet::new();
    let mut next_suffix = HashMap::new();
    let mut idx = 1usize;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(mut node) = parse_single_uri(line, idx) {
            if let Some(base_name) = node
                .get(Value::String("name".into()))
                .and_then(|v| v.as_str())
                .map(str::to_string)
            {
                let unique = deduplicate_name_indexed(&base_name, &mut used_names, &mut next_suffix);
                if unique != base_name {
                    node.insert("name".into(), unique.into());
                }
            }
            out.push(Value::Mapping(node));
            idx += 1;
        }
    }
    out
}

pub(crate) fn deduplicate_name_indexed(
    base: &str,
    used: &mut HashSet<String>,
    next_suffix: &mut HashMap<String, usize>,
) -> String {
    if !used.contains(base) {
        let owned = base.to_string();
        used.insert(owned.clone());
        return owned;
    }
    let mut n = next_suffix.get(base).copied().unwrap_or(2);
    loop {
        let cand = format!("{base} ({n})");
        n += 1;
        if used.insert(cand.clone()) {
            next_suffix.insert(base.to_string(), n);
            return cand;
        }
    }
}

pub(crate) fn deduplicate_name(base: &str, used: &mut HashSet<String>) -> String {
    if !used.contains(base) {
        let owned = base.to_string();
        used.insert(owned.clone());
        return owned;
    }
    let mut n = 2usize;
    loop {
        let cand = format!("{base} ({n})");
        if used.insert(cand.clone()) {
            return cand;
        }
        n += 1;
    }
}

fn is_truthy_flag(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

fn split_alpn_list(v: &str) -> Vec<Value> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_string()))
        .collect()
}

fn insert_transport_opts(
    m: &mut Mapping,
    network: &str,
    path: Option<&str>,
    host: Option<&str>,
    service_name: Option<&str>,
) {
    match network.to_ascii_lowercase().as_str() {
        "ws" | "httpupgrade" => {
            m.insert("network".into(), "ws".into());
            let mut ws = Mapping::new();
            ws.insert(
                "path".into(),
                path.filter(|s| !s.is_empty()).unwrap_or("/").into(),
            );
            if let Some(h) = host.filter(|s| !s.is_empty()) {
                let mut headers = Mapping::new();
                headers.insert("Host".into(), h.into());
                ws.insert("headers".into(), Value::Mapping(headers));
            }
            if network.eq_ignore_ascii_case("httpupgrade") {
                ws.insert("v2ray-http-upgrade".into(), Value::Bool(true));
            }
            m.insert("ws-opts".into(), Value::Mapping(ws));
        }
        "grpc" => {
            m.insert("network".into(), "grpc".into());
            if let Some(sn) = service_name
                .or(path)
                .filter(|s| !s.is_empty())
                .map(|s| s.trim_start_matches('/'))
            {
                let mut grpc = Mapping::new();
                grpc.insert("grpc-service-name".into(), sn.into());
                m.insert("grpc-opts".into(), Value::Mapping(grpc));
            }
        }
        "h2" | "http" => {
            m.insert("network".into(), network.to_ascii_lowercase().into());
        }
        _ => {}
    }
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_single_uri(line: &str, idx: usize) -> Option<Mapping> {
    if let Some(rest) = strip_prefix_ascii_ci(line, "vmess://") {
        let json_str = try_decode_base64_text(rest)?;
        let v: serde_json::Value = serde_json::from_str(&json_str).ok()?;
        let server = v.get("add")?.as_str()?.trim().to_string();
        let port = v
            .get("port")
            .and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.parse().ok())))?;
        let uuid = v.get("id")?.as_str()?.trim().to_string();
        let aid = v
            .get("aid")
            .and_then(|a| a.as_u64().or_else(|| a.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(0);
        let cipher = v
            .get("scy")
            .and_then(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("auto");
        let name = v
            .get("ps")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("VMess {idx:02}"));
        let mut m = Mapping::new();
        m.insert("name".into(), name.into());
        m.insert("type".into(), "vmess".into());
        m.insert("server".into(), server.into());
        m.insert("port".into(), Value::Number(port.into()));
        m.insert("uuid".into(), uuid.into());
        m.insert("alterId".into(), Value::Number(aid.into()));
        m.insert("cipher".into(), cipher.into());
        m.insert("udp".into(), Value::Bool(true));

        let tls_on = v
            .get("tls")
            .and_then(|t| t.as_str())
            .is_some_and(|t| t.eq_ignore_ascii_case("tls"));
        let host = v.get("host").and_then(|s| s.as_str()).map(str::trim);
        let sni = v
            .get("sni")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let path = v.get("path").and_then(|s| s.as_str()).map(str::trim);
        if tls_on {
            m.insert("tls".into(), Value::Bool(true));
            if let Some(sn) = sni.or(host.filter(|s| !s.is_empty())) {
                m.insert("servername".into(), sn.into());
            }
        }
        if let Some(fp) = v.get("fp").and_then(|s| s.as_str()).filter(|s| !s.is_empty()) {
            m.insert("client-fingerprint".into(), fp.into());
        }
        if let Some(alpn) = v.get("alpn").and_then(|s| s.as_str()) {
            let list = split_alpn_list(alpn);
            if !list.is_empty() {
                m.insert("alpn".into(), Value::Sequence(list));
            }
        }
        if let Some(net) = v.get("net").and_then(|s| s.as_str()) {
            insert_transport_opts(&mut m, net, path, host, path);
        }
        return Some(m);
    }

    // Support legacy full-base64 Shadowsocks URIs: ss://<base64(method:pass@host:port)>#name
    if let Some(rest) = strip_prefix_ascii_ci(line, "ss://") {
        let (main_part, frag_part) = rest.split_once('#').unwrap_or((rest, ""));
        if !main_part.contains('@') {
            if let Some(decoded) = try_decode_base64_text(main_part) {
                if let Some((creds, host_port)) = decoded.rsplit_once('@') {
                    if let Some((cipher, password)) = creds.split_once(':') {
                        if let Some((host, port_str)) = host_port.rsplit_once(':') {
                            if let Ok(port) = port_str.parse::<u64>() {
                                let name = if frag_part.is_empty() {
                                    format!("SS {idx:02}")
                                } else {
                                    percent_decode_simple(frag_part)
                                };
                                let mut m = Mapping::new();
                                m.insert("name".into(), name.into());
                                m.insert("type".into(), "ss".into());
                                m.insert("server".into(), host.trim_matches(['[', ']']).into());
                                m.insert("port".into(), Value::Number(port.into()));
                                m.insert("cipher".into(), cipher.into());
                                m.insert("password".into(), password.into());
                                m.insert("udp".into(), Value::Bool(true));
                                return Some(m);
                            }
                        }
                    }
                }
            }
        }
    }

    let url = Url::parse(line).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str()?.trim_matches(['[', ']']).to_string();
    let port = url.port().unwrap_or(443);
    let fragment = url
        .fragment()
        .map(percent_decode_simple)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{} {idx:02}", short_protocol_badge(&scheme)));

    let query_get = |name: &str| -> Option<String> {
        url.query_pairs()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.into_owned())
            .filter(|v| !v.is_empty())
    };

    match scheme.as_str() {
        "vless" => {
            let mut m = Mapping::new();
            m.insert("name".into(), fragment.into());
            m.insert("type".into(), "vless".into());
            m.insert("server".into(), host.into());
            m.insert("port".into(), Value::Number(port.into()));
            m.insert("uuid".into(), percent_decode_simple(url.username()).into());
            m.insert("udp".into(), Value::Bool(true));

            let security = query_get("security").unwrap_or_default();
            if security.eq_ignore_ascii_case("tls") || security.eq_ignore_ascii_case("reality") {
                m.insert("tls".into(), Value::Bool(true));
            }
            if security.eq_ignore_ascii_case("reality") {
                if let Some(pbk) = query_get("pbk") {
                    let mut ropts = Mapping::new();
                    ropts.insert("public-key".into(), pbk.into());
                    if let Some(sid) = query_get("sid") {
                        ropts.insert("short-id".into(), sid.into());
                    }
                    m.insert("reality-opts".into(), Value::Mapping(ropts));
                }
            }
            if let Some(sni) = query_get("sni") {
                m.insert("servername".into(), sni.into());
            }
            if let Some(flow) = query_get("flow") {
                m.insert("flow".into(), flow.into());
            }
            if let Some(fp) = query_get("fp") {
                m.insert("client-fingerprint".into(), fp.into());
            }
            if let Some(alpn) = query_get("alpn") {
                let list = split_alpn_list(&alpn);
                if !list.is_empty() {
                    m.insert("alpn".into(), Value::Sequence(list));
                }
            }
            if query_get("allowInsecure")
                .or_else(|| query_get("insecure"))
                .is_some_and(|v| is_truthy_flag(&v))
            {
                m.insert("skip-cert-verify".into(), Value::Bool(true));
            }
            if let Some(net) = query_get("type") {
                let path = query_get("path");
                let ws_host = query_get("host");
                let service_name = query_get("serviceName");
                insert_transport_opts(
                    &mut m,
                    &net,
                    path.as_deref(),
                    ws_host.as_deref(),
                    service_name.as_deref(),
                );
            }
            Some(m)
        }
        "trojan" | "anytls" => {
            let mut m = Mapping::new();
            let (name, password) = if scheme == "anytls" {
                // URI userinfo and fragment are not form data: a literal + stays a +.
                let decode = |s: &str| percent_encoding::percent_decode_str(s)
                    .decode_utf8().ok().map(|s| s.into_owned());
                if host.is_empty() || port == 0 || url.password().is_some()
                    || query_get("security").is_some_and(|s| s.eq_ignore_ascii_case("reality")) {
                    return None;
                }
                let name = url.fragment().and_then(decode)
                    .filter(|s| !s.trim().is_empty()).unwrap_or(fragment);
                (name, decode(url.username())?)
            } else {
                (fragment, percent_decode_simple(url.username()))
            };
            m.insert("name".into(), name.into());
            m.insert("type".into(), scheme.as_str().into());
            m.insert("server".into(), host.into());
            m.insert("port".into(), Value::Number(port.into()));
            m.insert("password".into(), password.into());
            m.insert("udp".into(), Value::Bool(true));
            if let Some(sni) = query_get("sni").or_else(|| query_get("peer")) {
                m.insert("sni".into(), sni.into());
            }
            if let Some(fp) = query_get("fp") {
                m.insert("client-fingerprint".into(), fp.into());
            }
            if let Some(alpn) = query_get("alpn") {
                let list = split_alpn_list(&alpn);
                if !list.is_empty() {
                    m.insert("alpn".into(), Value::Sequence(list));
                }
            }
            if query_get("allowInsecure")
                .or_else(|| query_get("insecure"))
                .is_some_and(|v| is_truthy_flag(&v))
            {
                m.insert("skip-cert-verify".into(), Value::Bool(true));
            }
            if scheme == "trojan" && let Some(net) = query_get("type") {
                let path = query_get("path");
                let ws_host = query_get("host");
                let service_name = query_get("serviceName");
                insert_transport_opts(
                    &mut m,
                    &net,
                    path.as_deref(),
                    ws_host.as_deref(),
                    service_name.as_deref(),
                );
            }
            Some(m)
        }
        "hysteria2" | "hy2" => {
            let mut m = Mapping::new();
            m.insert("name".into(), fragment.into());
            m.insert("type".into(), "hysteria2".into());
            m.insert("server".into(), host.into());
            m.insert("port".into(), Value::Number(port.into()));
            let password = match url.password() {
                Some(pw) => format!(
                    "{}:{}",
                    percent_decode_simple(url.username()),
                    percent_decode_simple(pw)
                ),
                None => percent_decode_simple(url.username()),
            };
            m.insert("password".into(), password.into());
            if let Some(sni) = query_get("sni") {
                m.insert("sni".into(), sni.into());
            }
            if let Some(mport) = query_get("mport") {
                m.insert("ports".into(), mport.into());
            }
            if let Some(obfs) = query_get("obfs") {
                m.insert("obfs".into(), obfs.into());
                if let Some(obfs_pw) = query_get("obfs-password") {
                    m.insert("obfs-password".into(), obfs_pw.into());
                }
            }
            if let Some(alpn) = query_get("alpn") {
                let list = split_alpn_list(&alpn);
                if !list.is_empty() {
                    m.insert("alpn".into(), Value::Sequence(list));
                }
            }
            if query_get("insecure")
                .or_else(|| query_get("allowInsecure"))
                .is_some_and(|v| is_truthy_flag(&v))
            {
                m.insert("skip-cert-verify".into(), Value::Bool(true));
            }
            Some(m)
        }
        "tuic" => {
            let mut m = Mapping::new();
            m.insert("name".into(), fragment.into());
            m.insert("type".into(), "tuic".into());
            m.insert("server".into(), host.into());
            m.insert("port".into(), Value::Number(port.into()));
            m.insert("uuid".into(), percent_decode_simple(url.username()).into());
            if let Some(pw) = url.password() {
                m.insert("password".into(), percent_decode_simple(pw).into());
            }
            m.insert("udp".into(), Value::Bool(true));
            if let Some(sni) = query_get("sni") {
                m.insert("sni".into(), sni.into());
            }
            if let Some(cc) = query_get("congestion_control")
                .or_else(|| query_get("congestion-control"))
                .or_else(|| query_get("congestion-controller"))
            {
                m.insert("congestion-controller".into(), cc.into());
            }
            if let Some(urm) = query_get("udp_relay_mode").or_else(|| query_get("udp-relay-mode")) {
                m.insert("udp-relay-mode".into(), urm.into());
            }
            if let Some(alpn) = query_get("alpn") {
                let list = split_alpn_list(&alpn);
                if !list.is_empty() {
                    m.insert("alpn".into(), Value::Sequence(list));
                }
            }
            if query_get("allow_insecure")
                .or_else(|| query_get("allowInsecure"))
                .or_else(|| query_get("insecure"))
                .or_else(|| query_get("skip-cert-verify"))
                .is_some_and(|v| is_truthy_flag(&v))
            {
                m.insert("skip-cert-verify".into(), Value::Bool(true));
            }
            Some(m)
        }
        "ss" => {
            let (cipher, password) = if let Some(pw) = url.password() {
                (
                    percent_decode_simple(url.username()),
                    percent_decode_simple(pw),
                )
            } else if let Some(dec) =
                try_decode_base64_text(&percent_decode_simple(url.username()))
            {
                let (c, p) = dec.split_once(':')?;
                (c.to_string(), p.to_string())
            } else {
                return None;
            };
            let mut m = Mapping::new();
            m.insert("name".into(), fragment.into());
            m.insert("type".into(), "ss".into());
            m.insert("server".into(), host.into());
            m.insert("port".into(), Value::Number(port.into()));
            m.insert("cipher".into(), cipher.into());
            m.insert("password".into(), password.into());
            m.insert("udp".into(), Value::Bool(true));
            Some(m)
        }
        _ => None,
    }
}

fn percent_decode_simple(s: &str) -> String {
    // URI userinfo, path, and fragments are NOT application/x-www-form-urlencoded:
    // literal `+` (e.g. Base64 SIP002 / SS-2022 keys, passwords, group names) must remain `+`.
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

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
dns: {enable: true, listen: 0.0.0.0:5053, nameserver: [127.0.0.1]}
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
        assert_eq!(doc["dns"]["nameserver"][0], "127.0.0.1");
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
        // DNS preserved from user YAML (8.8.8.8 still present, NOT overwritten with alidns)
        let ns = parsed["dns"]["nameserver"][0].as_str();
        assert_eq!(ns, Some("8.8.8.8"));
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
        assert_eq!(parsed["mode"].as_str(), Some("global"));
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
        assert_eq!(parsed["tun"]["mtu"].as_u64(), Some(1500));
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
        assert!(!is_info_placeholder_node("香港 01"));
        assert!(!is_info_placeholder_node("US Traffic 01"));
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
            assert_eq!(sniffer["force-domain"][1].as_str(), override_dns.then_some("+.*"));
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
        assert_eq!(
            doc["dns"]["nameserver-policy"]["+.ts.net"][0].as_str(),
            Some("dhcp://system")
        );
        #[cfg(target_os = "macos")]
        {
            let ts_dns = doc["dns"]["nameserver-policy"]["+.ts.net"]
                .as_sequence()
                .expect("+.ts.net policy on macOS");
            assert!(!ts_dns.is_empty());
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
}
