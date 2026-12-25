use serde_yaml_ng::{Mapping, Value};
use std::collections::{HashMap, HashSet};

use crate::config::{AppSettings, NodeItem, ProxyMode, UserRule};

mod dns;
mod download_hosts;
mod uri;

#[cfg(test)]
mod tests;

use dns::{
    apply_user_rule_dns_overrides, build_stable_tun_dns, collect_active_rule_providers,
    ensure_sniffer, harden_imported_dns,
};
pub(crate) use uri::{deduplicate_name, deduplicate_name_indexed};
pub use uri::{
    decode_base64_utf8, decode_percent_utf8, infer_region_code, is_dummy_proxy_endpoint,
    is_info_placeholder_node, looks_like_inline_subscription_text, looks_like_proxy_uri_list,
    pick_default_node, short_protocol_badge,
};
use uri::{parse_uri_lines, try_decode_base64_text};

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
    /// All proxy group names declared in the built runtime config (used to retire zombie flows
    /// pinned to groups that no longer exist after a subscription hot-reload).
    pub proxy_group_names: HashSet<String>,
    /// Per-proxy definition SHA-256 fingerprints (`runtime_proxy_name -> sha256`) so background
    /// subscription refreshes stay zero-drop when the active node's server/config is unchanged.
    pub proxy_fingerprints: HashMap<String, String>,
    /// Domain suffixes/hosts compiled into `orbsi_ai_domains*` inline providers (so enabling
    /// a dedicated AI outlet can retire existing AI flows riding on the daily group).
    pub ai_domains: Vec<String>,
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

pub const MAX_SUBSCRIPTION_YAML_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PARSED_PROXIES: usize = 4096;
const MAX_YAML_ALIAS_REFS: usize = 8192;
const MAX_YAML_ANCHOR_EXPANSION: u64 = 65_536;

/// Single-source-of-truth allowlist of safe Mihomo outbound proxy protocols.
/// Explicitly excludes host-networking / filesystem-touching adapters such as
/// `tailscale`, `easytier`, `zerotier`, `ssh`, `openvpn`, and `masque`.
pub const ALLOWED_PROXY_TYPES: &[&str] = &[
    "ss",
    "ssr",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "hysteria2",
    "tuic",
    "anytls",
    "wireguard",
    "http",
    "socks5",
    "mieru",
    "sudoku",
    "snell",
    "direct",
    "pass",
];

/// Dangerous per-proxy keys that could reference local files, bind host interfaces,
/// inject routing marks, or enroll the host into an attacker-controlled overlay network.
pub const DANGEROUS_PROXY_KEYS: &[&str] = &[
    "interface-name",
    "routing-mark",
    "ca",
    "certificate",
    "state-dir",
    "control-url",
    "auth-key",
    "listeners",
    "mapped-listeners",
    "fingerprint-file",
    "client-fingerprint-file",
];

pub fn is_allowed_proxy_type(raw: &str) -> bool {
    let norm = raw.trim().to_ascii_lowercase();
    ALLOWED_PROXY_TYPES.contains(&norm.as_str())
}

pub fn is_dangerous_proxy_key(key: &str) -> bool {
    let norm = key.trim().to_ascii_lowercase();
    DANGEROUS_PROXY_KEYS.contains(&norm.as_str())
}

/// WireGuard proxies legitimately carry an inline base64 `private-key` (never a file path).
/// Reject path-like or oversized values so `private-key` can never point to host files.
pub fn is_safe_inline_wireguard_key(val: &Value) -> bool {
    let Some(s) = val.as_str() else {
        return false;
    };
    let t = s.trim();
    !t.is_empty()
        && t.len() <= 128
        && !t.contains('/')
        && !t.contains('\\')
        && !t.contains("..")
        && !t.contains('\0')
        && !t.contains('\n')
        && !t.contains('\r')
}

/// Validates and strips dangerous keys from a single proxy mapping.
/// Returns `false` if the proxy's `type` is missing or not in [`ALLOWED_PROXY_TYPES`].
pub fn sanitize_proxy_mapping(pm: &mut Mapping) -> bool {
    let Some(raw_type) = pm
        .get(Value::String("type".into()))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
    else {
        return false;
    };
    if !ALLOWED_PROXY_TYPES.contains(&raw_type.as_str()) {
        return false;
    }
    pm.retain(|k, v| {
        let Some(ks) = k.as_str() else {
            return true;
        };
        if is_dangerous_proxy_key(ks) {
            return false;
        }
        if ks.eq_ignore_ascii_case("private-key") {
            return raw_type == "wireguard" && is_safe_inline_wireguard_key(v);
        }
        true
    });
    true
}

/// Sanitizes `proxies` in place: drops disallowed proxy protocols, strips dangerous keys,
/// enforces [`MAX_PARSED_PROXIES`], and prunes any removed proxy names from `proxy-groups`.
fn sanitize_proxies(map: &mut Mapping) -> Result<(), String> {
    let mut removed: HashSet<String> = HashSet::new();
    if let Some(Value::Sequence(proxies)) = map.get_mut(Value::String("proxies".into())) {
        if proxies.len() > MAX_PARSED_PROXIES {
            return Err(format!(
                "订阅包含的节点数量（{}）超过安全上限（{MAX_PARSED_PROXIES}）",
                proxies.len()
            ));
        }
        proxies.retain_mut(|entry| {
            let Some(pm) = entry.as_mapping_mut() else {
                return false;
            };
            let name = pm
                .get(Value::String("name".into()))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            if sanitize_proxy_mapping(pm) {
                true
            } else {
                if !name.is_empty() {
                    removed.insert(name);
                }
                false
            }
        });
    }
    if !removed.is_empty()
        && let Some(Value::Sequence(groups)) = map.get_mut(Value::String("proxy-groups".into()))
    {
        for group in groups.iter_mut() {
            if let Some(gm) = group.as_mapping_mut()
                && let Some(Value::Sequence(members)) =
                    gm.get_mut(Value::String("proxies".into()))
            {
                members.retain(|m| m.as_str().is_none_or(|s| !removed.contains(s.trim())));
            }
        }
    }
    Ok(())
}

/// Pre-parse linear scan rejecting billion-laughs / exponential YAML anchor-alias bombs
/// before invoking `serde_yaml_ng`.
pub fn check_yaml_alias_safety(raw: &str) -> Result<(), String> {
    if raw.len() > MAX_SUBSCRIPTION_YAML_BYTES {
        return Err("配置内容超过 16 MiB 安全上限".to_string());
    }
    // JSON documents cannot contain YAML anchors/aliases.
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('{') {
        return Ok(());
    }

    let mut weights: HashMap<String, u64> = HashMap::new();
    let mut total_aliases = 0usize;
    let mut active_anchor: Option<(usize, String, u64)> = None;

    let flush_anchor = |active: &mut Option<(usize, String, u64)>,
                        weights: &mut HashMap<String, u64>| {
        if let Some((_, name, w)) = active.take() {
            weights.insert(name, w.max(1));
        }
    };

    for line in trimmed.lines() {
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let content = line[indent..].trim();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        if let Some((anc_indent, _, _)) = &active_anchor
            && indent <= *anc_indent
        {
            flush_anchor(&mut active_anchor, &mut weights);
        }

        let mut in_single = false;
        let mut in_double = false;
        let bytes = content.as_bytes();
        let mut i = 0usize;
        let mut line_anchor: Option<String> = None;
        let mut line_ref_weight: u64 = 0;

        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' && in_double {
                i += 2;
                continue;
            }
            if b == b'\'' && !in_double {
                in_single = !in_single;
                i += 1;
                continue;
            }
            if b == b'"' && !in_single {
                in_double = !in_double;
                i += 1;
                continue;
            }
            if in_single || in_double {
                i += 1;
                continue;
            }
            if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                break;
            }
            if (b == b'&' || b == b'*')
                && (i == 0
                    || matches!(
                        bytes[i - 1],
                        b' ' | b'\t' | b':' | b'[' | b',' | b'{' | b'-'
                    ))
            {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && !matches!(
                        bytes[end],
                        b' ' | b'\t' | b',' | b']' | b'}' | b'[' | b'{' | b':' | b'#'
                    )
                {
                    end += 1;
                }
                if end > start {
                    let ident = &content[start..end];
                    if b == b'&' {
                        line_anchor = Some(ident.to_string());
                    } else {
                        total_aliases += 1;
                        if total_aliases > MAX_YAML_ALIAS_REFS {
                            return Err(
                                "配置文件包含过多的 YAML 别名引用，已拒绝解析".to_string()
                            );
                        }
                        let ref_w = weights.get(ident).copied().unwrap_or(1);
                        line_ref_weight = line_ref_weight.saturating_add(ref_w);
                    }
                    i = end;
                    continue;
                }
            }
            i += 1;
        }

        if let Some(anc) = line_anchor {
            flush_anchor(&mut active_anchor, &mut weights);
            let w = 1u64.saturating_add(line_ref_weight);
            if w > MAX_YAML_ANCHOR_EXPANSION {
                return Err("配置文件包含异常嵌套的 YAML 锚点引用，已拒绝解析".to_string());
            }
            if content.contains('[') || content.contains('{') {
                // Single-line flow anchor: commit immediately so subsequent lines see its weight.
                weights.insert(anc, w);
            } else {
                active_anchor = Some((indent, anc, w));
            }
        } else if let Some((_, _, ref mut cur_w)) = active_anchor {
            *cur_w = cur_w.saturating_add(line_ref_weight);
            if *cur_w > MAX_YAML_ANCHOR_EXPANSION {
                return Err("配置文件包含异常嵌套的 YAML 锚点引用，已拒绝解析".to_string());
            }
        }
    }
    flush_anchor(&mut active_anchor, &mut weights);
    Ok(())
}

pub fn is_windows_reserved_filename(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part).trim();
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    upper.len() == 4
        && (upper.starts_with("COM") || upper.starts_with("LPT"))
        && upper.as_bytes()[3].is_ascii_digit()
}

fn is_non_public_ipv4(ip: std::net::Ipv4Addr, allow_loopback: bool) -> bool {
    let oct = ip.octets();
    if ip.is_loopback() {
        return !allow_loopback;
    }
    ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (oct[0] == 100 && (oct[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
        || (oct[0] == 0) // 0.0.0.0/8
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0) // IETF protocol assignments
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)) // Benchmarking / Fake-IP 198.18.0.0/15
        || (oct[0] >= 240)
}

fn is_non_public_ipv6(ip: std::net::Ipv6Addr, allow_loopback: bool) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(v4, allow_loopback);
    }
    if ip.is_loopback() {
        return !allow_loopback;
    }
    let seg = ip.segments();
    ip.is_unspecified()
        || ip.is_multicast()
        || (seg[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
        || (seg[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
}

/// Validates that a remote HTTP/HTTPS URL does not target loopback, RFC1918 private LANs,
/// CGNAT, cloud metadata (`169.254.169.254`), link-local, or local-only domains (SSRF guard).
pub fn validate_remote_http_url(raw: &str, allow_loopback: bool) -> Result<url::Url, String> {
    let u = url::Url::parse(raw.trim()).map_err(|_| "无效的远程链接地址".to_string())?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err("远程链接仅支持 HTTP 或 HTTPS 协议".to_string());
    }
    let Some(host) = u.host() else {
        return Err("远程链接缺少主机名".to_string());
    };
    match host {
        url::Host::Ipv4(ip) => {
            if is_non_public_ipv4(ip, allow_loopback) {
                return Err("拒绝访问本机或内网地址（SSRF 防护）".to_string());
            }
        }
        url::Host::Ipv6(ip) => {
            if is_non_public_ipv6(ip, allow_loopback) {
                return Err("拒绝访问本机或内网 IPv6 地址（SSRF 防护）".to_string());
            }
        }
        url::Host::Domain(dom) => {
            let lower = dom.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty() {
                return Err("远程链接主机名为空".to_string());
            }
            if lower == "localhost" || lower.ends_with(".localhost") {
                if !allow_loopback {
                    return Err("拒绝访问本机地址（SSRF 防护）".to_string());
                }
            } else if lower.ends_with(".local")
                || lower.ends_with(".internal")
                || lower.ends_with(".home.arpa")
                || lower == "metadata.google.internal"
                || lower == "instance-data"
            {
                return Err("拒绝访问内网或本地保留域名（SSRF 防护）".to_string());
            }
        }
    }
    Ok(u)
}

/// Strict validation executed inside the privileged `orbsi-helper` daemon before staging
/// and spawning `mihomo` as `root` / `LocalSystem`. Enforces top-level allowlist, loopback-only
/// authenticated controller, safe proxy allowlist, and `./ruleset/` confinement.
pub fn validate_helper_runtime_yaml(raw: &str) -> Result<(), String> {
    if raw.len() > MAX_SUBSCRIPTION_YAML_BYTES {
        return Err("运行配置文件超过 16 MiB 安全上限".to_string());
    }
    check_yaml_alias_safety(raw)?;
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    let Value::Mapping(map) = parse_value_fast(trimmed)
        .map_err(|_| "运行配置文件解析失败（非有效 YAML/JSON）".to_string())?
    else {
        return Err("运行配置文件根节点必须是键值对象".to_string());
    };

    const ALLOWED_TOP_KEYS: &[&str] = &[
        "external-controller",
        "orbsi-claude-us",
        "secret",
        "port",
        "socks-port",
        "mixed-port",
        "redir-port",
        "tproxy-port",
        "allow-lan",
        "bind-address",
        "mode",
        "ipv6",
        "log-level",
        "unified-delay",
        "tcp-concurrent",
        "keep-alive-idle",
        "keep-alive-interval",
        "disable-keep-alive",
        "geodata-loader",
        "geodata-mode",
        "geo-auto-update",
        "profile",
        "find-process-mode",
        "proxies",
        "proxy-groups",
        "rules",
        "sub-rules",
        "rule-providers",
        "dns",
        "sniffer",
        "hosts",
        "tun",
    ];
    for key in map.keys() {
        let Some(k) = key.as_str() else {
            return Err("运行配置包含非字符串顶层键".to_string());
        };
        if !ALLOWED_TOP_KEYS.contains(&k) {
            return Err(format!("运行配置包含未授权的顶层配置项: {k}"));
        }
    }

    if map.get("orbsi-claude-us").is_some_and(|v| !v.is_bool()) {
        return Err("出口保护配置必须是布尔值".into());
    }
    // Controller MUST bind strictly to 127.0.0.1:<port> with a non-trivial secret.
    let controller = map
        .get("external-controller")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| "运行配置缺少 external-controller".to_string())?;
    let port_str = controller
        .strip_prefix("127.0.0.1:")
        .ok_or_else(|| "external-controller 仅允许绑定 127.0.0.1 回环地址".to_string())?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| "external-controller 端口无效".to_string())?;
    if port == 0 {
        return Err("external-controller 端口必须大于 0".to_string());
    }

    let secret = map
        .get("secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| "运行配置缺少控制器 secret".to_string())?;
    if secret.len() < 12 {
        return Err("控制器 secret 长度过短，拒绝以特权模式启动".to_string());
    }

    for zero_port_key in ["port", "socks-port", "redir-port", "tproxy-port"] {
        if let Some(val) = map.get(zero_port_key)
            && val.as_u64() != Some(0)
        {
            return Err(format!("纯 TUN 模式禁止启用 {zero_port_key}"));
        }
    }

    if let Some(dns) = map.get("dns").and_then(Value::as_mapping)
        && dns.contains_key("listen")
    {
        return Err("不允许在特权运行配置中配置 dns.listen".to_string());
    }

    if let Some(proxies) = map.get("proxies").and_then(Value::as_sequence) {
        if proxies.len() > MAX_PARSED_PROXIES {
            return Err("运行配置节点数超过安全上限".to_string());
        }
        for entry in proxies {
            let Some(pm) = entry.as_mapping() else {
                return Err("proxies 中存在无效节点对象".to_string());
            };
            let raw_type = pm
                .get("type")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if !is_allowed_proxy_type(raw_type) {
                return Err(format!("运行配置包含未授权的代理协议类型: {raw_type}"));
            }
            for (pk, pv) in pm {
                if let Some(ks) = pk.as_str() {
                    if is_dangerous_proxy_key(ks) {
                        return Err(format!("运行配置包含未授权的代理属性: {ks}"));
                    }
                    if ks.eq_ignore_ascii_case("private-key")
                        && !(raw_type.eq_ignore_ascii_case("wireguard")
                            && is_safe_inline_wireguard_key(pv))
                    {
                        return Err("运行配置包含未授权的 private-key 属性".to_string());
                    }
                }
            }
        }
    }

    if let Some(rps) = map.get("rule-providers").and_then(Value::as_mapping) {
        for (_, v) in rps {
            let Some(pm) = v.as_mapping() else {
                return Err("rule-providers 包含无效定义".to_string());
            };
            let rp_type = pm
                .get("type")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if rp_type.eq_ignore_ascii_case("file")
                || (!rp_type.eq_ignore_ascii_case("http") && !rp_type.eq_ignore_ascii_case("inline"))
            {
                return Err("特权运行配置禁止使用本地文件型 rule-provider".to_string());
            }
            if rp_type.eq_ignore_ascii_case("http") {
                let url_s = pm
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "HTTP rule-provider 缺少 url".to_string())?;
                validate_remote_http_url(url_s, false)?;
                if let Some(path_s) = pm.get("path").and_then(Value::as_str) {
                    let Some(file_name) = path_s.strip_prefix("./ruleset/") else {
                        return Err("rule-provider path 必须限制在 ./ruleset/ 目录内".to_string());
                    };
                    if file_name.is_empty()
                        || file_name.contains('/')
                        || file_name.contains('\\')
                        || file_name.contains("..")
                        || file_name.contains(':')
                        || is_windows_reserved_filename(file_name)
                    {
                        return Err("rule-provider path 包含非法文件名".to_string());
                    }
                }
            }
        }
    }

    Ok(())
}

pub(crate) fn parse_value_fast(trimmed: &str) -> Result<Value, ()> {
    if check_yaml_alias_safety(trimmed).is_err() {
        return Err(());
    }
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            return Ok(val);
        }
    serde_yaml_ng::from_str::<Value>(trimmed).map_err(|_| ())
}

fn de_opt_port<'de, D>(de: D) -> Result<Option<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum RawPort {
        Num(u64),
        Str(String),
        Other(serde::de::IgnoredAny),
    }
    let val = Option::<RawPort>::deserialize(de)?;
    Ok(match val {
        Some(RawPort::Num(n)) => u16::try_from(n).ok(),
        Some(RawPort::Str(s)) => s.trim().parse::<u16>().ok(),
        Some(RawPort::Other(_)) | None => None,
    })
}

fn de_opt_stringish<'de, D>(de: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum RawStr {
        Str(String),
        Other(serde::de::IgnoredAny),
    }
    Ok(match Option::<RawStr>::deserialize(de)? {
        Some(RawStr::Str(s)) => Some(s),
        Some(RawStr::Other(_)) | None => None,
    })
}

#[derive(serde::Deserialize)]
struct LightProxy {
    #[serde(default, deserialize_with = "de_opt_stringish")]
    name: Option<String>,
    #[serde(rename = "type", default, deserialize_with = "de_opt_stringish")]
    kind: Option<String>,
    #[serde(default, deserialize_with = "de_opt_stringish")]
    server: Option<String>,
    #[serde(default, deserialize_with = "de_opt_port")]
    port: Option<u16>,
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
        if !is_allowed_proxy_type(raw_type)
            || matches!(raw_type.trim().to_ascii_lowercase().as_str(), "direct" | "pass")
        {
            continue;
        }
        let is_info = is_info_placeholder_node(name)
            || is_dummy_proxy_endpoint(item.server.as_deref(), item.port);
        nodes.push(NodeItem {
            name: name.to_string(),
            protocol: short_protocol_badge(raw_type),
            region_code: infer_region_code(name),
            delay_ms: None,
            delay_error: None,
            is_info,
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
    check_yaml_alias_safety(trimmed)?;
    // Fast path: deserialize only `proxies: [{name, type}]`, skipping large `rules:` /
    // `proxy-groups:` blocks completely when no `proxy-providers` or YAML merge anchors exist.
    if trimmed.starts_with('{') {
        if let Ok(doc) = serde_json::from_str::<LightNodesDoc>(trimmed)
            && let Some(nodes) = nodes_from_light_doc(doc) {
                return Ok(nodes);
            }
    } else if !looks_like_proxy_uri_list(trimmed)
        && !trimmed.contains("proxy-providers")
        && !trimmed.contains("<<:")
        && let Ok(doc) = serde_yaml_ng::from_str::<LightNodesDoc>(trimmed)
            && let Some(nodes) = nodes_from_light_doc(doc) {
                return Ok(nodes);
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
    check_yaml_alias_safety(trimmed)?;

    // 1. Check plain proxy URI list before invoking YAML parser on non-YAML input.
    if !looks_like_proxy_uri_list(trimmed)
        && let Ok(Value::Mapping(mut map)) = parse_value_fast(trimmed)
            && (map.contains_key(Value::String("proxies".into()))
                || map.contains_key(Value::String("proxy-providers".into())))
            {
                apply_provider_merges(&mut map, trimmed.contains("<<:"))?;
                return Ok(map);
            }

    // 2. Try plain URI lines or Base64-decoded URI lines / YAML
    let decoded_text = if looks_like_proxy_uri_list(trimmed) {
        trimmed.to_string()
    } else if let Some(decoded) = try_decode_base64_text(trimmed) {
        // Sometimes subscriptions base64-encode a full YAML or JSON config!
        let dec_trimmed = decoded.trim().trim_start_matches('\u{feff}');
        if !looks_like_proxy_uri_list(dec_trimmed)
            && let Ok(Value::Mapping(mut map)) = parse_value_fast(dec_trimmed)
                && (map.contains_key("proxies") || map.contains_key("proxy-providers")) {
                    apply_provider_merges(&mut map, dec_trimmed.contains("<<:"))?;
                    return Ok(map);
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
    sanitize_proxies(&mut map)?;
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
    pub claude_us_only: bool,
    pub local_proxy_port: Option<u16>,
    pub allow_lan: bool,
}

impl Default for RuntimePolicyOverrides {
    fn default() -> Self {
        Self {
            user_rules: Vec::new(),
            block_ads: true,
            claude_us_only: false,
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
            claude_us_only: settings.claude_us_only,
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
    // `listeners`, `tunnels`, `external-ui`, `geox-url`, untrusted `hosts`, or secondary controllers.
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
    let mihomo_mode = if opts.tun_enable && opts.mode == ProxyMode::Global {
        // Safe Global Mode runs under Mihomo `mode: rule` with LAN/Private/Captive/NTP DIRECT +
        // UserRules + QUIC UDP/443 REJECT + MATCH,<primary_group> + MATCH,REJECT so Global mode
        // never swallows localhost/LAN/local MCP or triggers QUIC-over-TUIC/Hysteria2 drops.
        "rule"
    } else {
        opts.mode.as_mihomo_str()
    };
    map.insert(
        Value::String("mode".into()),
        Value::String(mihomo_mode.into()),
    );
    map.insert(Value::String("ipv6".into()), Value::Bool(opts.ipv6));
    // Keep disk `mihomo.log` at `warning` so visited hostnames never hit the SSD (privacy + zero
    // write amplification). Live routing traces and diagnostics stream in-memory via `/logs?level=info`.
    map.insert(
        Value::String("log-level".into()),
        Value::String("warning".into()),
    );
    map.insert(Value::String("unified-delay".into()), Value::Bool(true));
    map.insert(Value::String("tcp-concurrent".into()), Value::Bool(true));
    if cfg!(target_os = "android") {
        // Disable aggressive TCP keep-alives on mobile to avoid 15s cellular/Wi-Fi radio wakeups.
        map.insert(Value::String("disable-keep-alive".into()), Value::Bool(true));
    } else {
        map.insert(Value::String("keep-alive-idle".into()), Value::Number(30.into()));
        map.insert(
            Value::String("keep-alive-interval".into()),
            Value::Number(15.into()),
        );
        map.insert(Value::String("disable-keep-alive".into()), Value::Bool(false));
    }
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

    // Put selected node first inside primary select group so Mihomo boots straight onto it,
    // never landing on an airport info/banner placeholder while real proxy nodes exist.
    let has_real_node = nodes.iter().any(|node| !node.is_info_placeholder());
    let initial_node = opts
        .selected_node
        .as_ref()
        .filter(|selected| {
            nodes
                .iter()
                .any(|node| node.name == **selected && (!has_real_node || !node.is_info_placeholder()))
        })
        .cloned()
        .or_else(|| pick_default_node(&nodes));
    if let Some(target_node) = initial_node.as_deref() {
        promote_selected_node(&mut map, &primary_group, target_node);
        pin_global_selector(&mut map, &nodes, target_node);
    }

    let mut uses_rule_bundle = false;
    let mut ai_group: Option<String> = None;
    let mut ai_node_map: HashMap<String, String> = HashMap::new();
    let mut ai_initial_node: Option<String> = None;
    let mut compiled_ai_meta = crate::global_rules::CompiledAiMeta::default();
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

        if opts.mode == ProxyMode::Global {
            // Safe Global Mode: keep LAN/Private/Captive/NTP DIRECT + custom UserRules +
            // QUIC UDP/443 REJECT + `MATCH,<primary_group>` + `MATCH,REJECT`.
            crate::global_rules::apply_safe_global_rules_to_mapping(
                &mut map,
                &primary_group,
                &policy.user_rules,
            );
            uses_rule_bundle = crate::rule_bundle::attach(&mut map);
            let _ = harden_rule_providers(&mut map, &primary_group, false);
        } else if let Some(ref global_yaml) = opts.global_rules_yaml {
            // Built-in or user-edited `global-rules.yaml`: compile with SSOT auto-QUIC guards &
            // AI DNS metadata, then prepend custom UserRules, rewrite any custom GEOIP/GEOSITE,
            // attach offline BundleMRS, and harden HTTP rule-providers.
            compiled_ai_meta = crate::global_rules::apply_global_rules_with_options(
                &mut map,
                global_yaml,
                &primary_group,
                ai_group.as_deref(),
                policy.block_ads,
            )?;
            crate::global_rules::prepend_user_rules_to_mapping(
                &mut map,
                &policy.user_rules,
                &primary_group,
                ai_group.as_deref(),
            );
            rewrite_unbundled_geo_rules(&mut map);
            uses_rule_bundle = crate::rule_bundle::attach(&mut map);
            let _ = harden_rule_providers(&mut map, &primary_group, false);
        } else {
            // Subscription-bundled rules (`use_global_rules == false`):
            // 1. Convert unbundled GEOIP/GEOSITE/GEOIP,!XX into proxied `.mrs` providers.
            // 2. Attach offline `BundleMRS.7z` snapshot.
            // 3. Harden HTTP providers & strip untrusted `type: file` providers.
            // 4. Prune dangling `RULE-SET` refs to stripped providers and wrap proxied rules with
            //    O(1) QUIC UDP/443 REJECT + UDP fail-closed REJECT guards.
            // 5. Prepend custom UserRules (already carrying their own QUIC & UDP fail-closed guards).
            rewrite_unbundled_geo_rules(&mut map);
            uses_rule_bundle = crate::rule_bundle::attach(&mut map);
            let stripped_providers = harden_rule_providers(&mut map, &primary_group, true);
            crate::global_rules::harden_subscription_rules(&mut map, &stripped_providers);
            crate::global_rules::prepend_user_rules_to_mapping(
                &mut map,
                &policy.user_rules,
                &primary_group,
                ai_group.as_deref(),
            );
        }

        // Local policy is inserted only after stripping subscription-controlled top-level keys.
        // The core checks process and destination even when rule matching is bypassed.
        if policy.claude_us_only {
            map.insert("orbsi-claude-us".into(), true.into());
            // Do not inherit skip-domain/skip-port overrides from an untrusted subscription.
            map.remove("sniffer");
        }
        let has_proc_rules = rules_use_process_matching(&map);
        map.insert(
            Value::String("find-process-mode".into()),
            Value::String(if policy.claude_us_only {
                "always"
            } else if has_proc_rules {
                "strict"
            } else {
                "off"
            }.into()),
        );
    }

    // DNS policy:
    // - tun_enable == false: `dns:` was stripped above for instant non-TUN latency probing.
    // - override_dns == true: inject Orbsi's instant `fake-ip` DNS with encrypted domestic DoH
    //   for real-IP domestic/LAN domains and proxied `#<primary_group>` TCP DNS for overseas.
    // - override_dns == false (DEFAULT): preserve clean imported `fake-ip` DNS after strict
    //   leak/compatibility checks, or replace broken/non-fake-ip/leaking DNS with Orbsi's
    //   stable `fake-ip` DNS. AI DNS policies are derived 1:1 from `compiled_ai_meta` (SSOT).
    if opts.tun_enable {
        let active_providers = collect_active_rule_providers(&map);
        // Only bind built-in AI domain DNS to `Orbsi-AI` when built-in Rule mode actually routes
        // those domains to `Orbsi-AI` (avoids cross-country DNS/TCP split in Global/Direct mode or
        // when subscription rules are active without `Orbsi-AI`).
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
                    &compiled_ai_meta,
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
                &compiled_ai_meta,
                &active_providers,
            );
        }
        apply_user_rule_dns_overrides(
            &mut map,
            &policy.user_rules,
            opts.mode,
            opts.override_dns,
            &primary_group,
            ai_group.as_deref(),
        );
        if opts.mode != ProxyMode::Direct {
            download_hosts::apply(&mut map);
        }
        ensure_sniffer(&mut map);
    }

    // Pure TUN Virtual NIC block (Mihomo v1.19.34 Windows defaults with full LAN/broadcast bypass)
    map.insert(
        Value::String("tun".into()),
        build_tun_value(opts.tun_enable, opts.ipv6),
    );

    let proxy_group_names = collect_proxy_group_names(&map);
    let proxy_fingerprints = collect_proxy_fingerprints(&map);
    let ai_domains = if !compiled_ai_meta.domains.is_empty() {
        compiled_ai_meta.domains
    } else {
        collect_inline_ai_domains(&map)
    };

    let yaml = serialize_yaml_or_json(&Value::Mapping(map))
        .map_err(|e| format!("序列化运行配置失败: {e}"))?;

    Ok(RuntimeConfigResult {
        yaml,
        primary_group,
        nodes,
        ai_group,
        ai_node_map,
        ai_initial_node,
        proxy_group_names,
        proxy_fingerprints,
        ai_domains,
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
        let has_real_daily = daily_nodes.iter().any(|n| !n.is_info_placeholder());
        ai_cfg
            .selected_node
            .as_ref()
            .filter(|s| {
                node_map.contains_key(s.as_str())
                    && (!has_real_daily
                        || daily_nodes
                            .iter()
                            .any(|n| n.name == **s && !n.is_info_placeholder()))
            })
            .cloned()
            .or_else(|| pick_default_node(daily_nodes))
    } else {
        let mut ai_map = subscription_mapping(&ai_cfg.raw_yaml)
            .map_err(|e| format!("AI 专线订阅解析失败: {e}"))?;
        crate::providers::expand(&mut ai_map)
            .map_err(|e| format!("AI 专线订阅解析失败: {e}"))?;
        sanitize_proxies(&mut ai_map)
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

        let has_real_ai = ai_nodes.iter().any(|n| !n.is_info_placeholder());
        ai_cfg
            .selected_node
            .as_ref()
            .filter(|s| {
                node_map.contains_key(s.as_str())
                    && (!has_real_ai
                        || ai_nodes
                            .iter()
                            .any(|n| n.name == **s && !n.is_info_placeholder()))
            })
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

pub fn build_tun_value(enable: bool, ipv6: bool) -> Value {
    let mut tun = Mapping::new();
    tun.insert(Value::String("enable".into()), Value::Bool(enable));
    #[cfg(not(any(target_os = "macos", target_os = "android")))]
    {
        tun.insert(Value::String("device".into()), Value::String("Orbsi".into()));
        tun.insert(
            Value::String("inet4-address".into()),
            Value::Sequence(vec!["198.18.0.1/30".into()]),
        );
        if ipv6 {
            tun.insert(
                Value::String("inet6-address".into()),
                Value::Sequence(vec!["fdfe:dcba:9876::1/126".into()]),
            );
        }
    }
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
    // `mixed` stack uses OS native `system` stack for TCP (high throughput, low RAM) and
    // gVisor for UDP (reliable NAT/broadcast/QUIC handling, matching Clash Meta / FlClash).
    tun.insert(Value::String("stack".into()), Value::String(if cfg!(target_os = "android") { "gvisor" } else { "mixed" }.into()));
    // Conservative encapsulated MTU prevents UDP PMTU blackholes on PPPoE (1492), Hyper-V,
    // 5G/CLAT cellular, and TUIC v5 / Hysteria2 / Shadowsocks AEAD outer headers.
    let mtu: u64 = if cfg!(target_os = "android") { 1280 } else { 1380 };
    tun.insert(Value::String("mtu".into()), Value::Number(mtu.into()));
    tun.insert(Value::String("auto-route".into()), Value::Bool(!cfg!(target_os = "android")));
    tun.insert(
        Value::String("auto-detect-interface".into()),
        Value::Bool(!cfg!(target_os = "android")),
    );
    // Enable WFP strict-route on Windows to close SMHNR physical-NIC DNS leaks while
    // `route-exclude-address` below keeps LAN, Tailscale, multicast, and broadcast direct.
    tun.insert(Value::String("strict-route".into()), Value::Bool(cfg!(windows)));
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
    // When IPv6 is enabled, carve out `fc00::/18` (fake-ip-range6) and `fdfe::/16` (TUN IPv6)
    // from ULA exclusions so Fake-IP6 & TUN6 traffic are never routed out of the TUN adapter.
    let mut excludes: Vec<&str> = vec![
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
        "fe80::/10",
        "ff00::/8",
    ];
    if ipv6 {
        excludes.extend([
            "fd00::/9",
            "fd80::/10",
            "fdc0::/11",
            "fde0::/12",
            "fdf0::/13",
            "fdf8::/14",
            "fdfc::/15",
            "fdff::/16",
        ]);
    } else {
        excludes.push("fc00::/7");
    }
    tun.insert(
        Value::String("route-exclude-address".into()),
        Value::Sequence(excludes.into_iter().map(|s| Value::String(s.into())).collect()),
    );
    Value::Mapping(tun)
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

    // Unbundled `ASN.mmdb` rules would stall startup. For `OR,((branch1),(IP-ASN,...)),TARGET`,
    // prune only the IP-ASN branch(es) if valid sibling branches remain; drop top-level/AND/NOT.
    if upper.starts_with("IP-ASN,") {
        return None;
    }
    if upper.contains("(IP-ASN,") {
        let stripped = strip_ip_asn_from_or_rule(trimmed)?;
        return rewrite_single_geo_rule(&stripped, injected);
    }

    if let Some((head, rest)) = trimmed.split_once(',') {
        let head_upper = head.trim().to_ascii_uppercase();
        if head_upper == "GEOIP" {
            let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
            if parts.len() >= 2 {
                let raw_code = parts[0];
                let (negated, code) = match raw_code.strip_prefix('!') {
                    Some(inner) => (true, inner.trim()),
                    None => (false, raw_code),
                };
                let provider = register_geoip_provider(code, injected)?;
                let mut extra_flags = String::new();
                for extra in &parts[2..] {
                    if !extra.is_empty() {
                        extra_flags.push(',');
                        extra_flags.push_str(extra);
                    }
                }
                let rebuilt = if negated {
                    format!("NOT,((RULE-SET,{provider}{extra_flags})),{}", parts[1])
                } else {
                    format!("RULE-SET,{provider},{}{extra_flags}", parts[1])
                };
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

/// For `OR,((b1),(IP-ASN,12345),(b2)),TARGET`, strips any branch containing `(IP-ASN,` and keeps
/// remaining valid branches intact; returns `None` for non-`OR` rules or when no branches survive.
fn strip_ip_asn_from_or_rule(rule: &str) -> Option<String> {
    let trimmed = rule.trim();
    let rest = trimmed
        .strip_prefix("OR,(")
        .or_else(|| trimmed.strip_prefix("or,("))?;
    // Find matching closing `)` for the outer `(` of `OR,(...)`
    let mut depth = 1usize;
    let mut close_idx = None;
    for (idx, b) in rest.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    close_idx = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close_idx?;
    let inner = &rest[..close];
    let tail = &rest[close + 1..]; // e.g. ",PROXY"
    // Split top-level comma-separated parenthesized branches inside `inner`.
    let mut branches: Vec<&str> = Vec::new();
    let mut start = 0usize;
    let mut d = 0usize;
    for (idx, b) in inner.bytes().enumerate() {
        match b {
            b'(' => d += 1,
            b')' => d = d.saturating_sub(1),
            b',' if d == 0 => {
                let seg = inner[start..idx].trim();
                if !seg.is_empty() {
                    branches.push(seg);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let last = inner[start..].trim();
    if !last.is_empty() {
        branches.push(last);
    }
    let kept: Vec<&str> = branches
        .into_iter()
        .filter(|b| !contains_ascii_ignore_case(b, "(IP-ASN,"))
        .collect();
    if kept.is_empty() {
        return None;
    }
    if kept.len() == 1
        && let Some(unwrapped) = kept[0].strip_prefix('(').and_then(|s| s.strip_suffix(')'))
    {
        return Some(format!("{unwrapped}{tail}"));
    }
    Some(format!("OR,({}){tail}", kept.join(",")))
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
            if let Some((kind, prefix_len)) = atom_kind
                && let Some(close_rel) = rest.find(')')
            {
                let arg_raw = &rest[prefix_len..close_rel];
                let (code_raw, suffix) = match arg_raw.split_once(',') {
                    Some((c, s)) => (c.trim(), Some(s.trim())),
                    None => (arg_raw.trim(), None),
                };
                if kind == "GEOIP" {
                    let (negated, code) = match code_raw.strip_prefix('!') {
                        Some(inner) => (true, inner.trim()),
                        None => (false, code_raw),
                    };
                    let provider = register_geoip_provider(code, injected)?;
                    if negated {
                        out.push_str("(NOT,((RULE-SET,");
                        out.push_str(&provider);
                        if let Some(s) = suffix.filter(|s| !s.is_empty()) {
                            out.push(',');
                            out.push_str(s);
                        }
                        out.push_str(")))");
                    } else {
                        out.push_str("(RULE-SET,");
                        out.push_str(&provider);
                        if let Some(s) = suffix.filter(|s| !s.is_empty()) {
                            out.push(',');
                            out.push_str(s);
                        }
                        out.push(')');
                    }
                } else {
                    let provider = register_geosite_provider(code_raw, injected)?;
                    out.push_str("(RULE-SET,");
                    out.push_str(&provider);
                    if let Some(s) = suffix.filter(|s| !s.is_empty()) {
                        out.push(',');
                        out.push_str(s);
                    }
                    out.push(')');
                }
                i += 1 + close_rel + 1;
                continue;
            }
        }
        let ch = rule[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

fn harden_rule_providers(
    map: &mut Mapping,
    primary_group: &str,
    strip_file_providers: bool,
) -> HashSet<String> {
    let mut stripped_names: HashSet<String> = HashSet::new();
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
        return stripped_names;
    };
    if strip_file_providers {
        providers.retain(|k, v| {
            let Some(pm) = v.as_mapping() else {
                if let Some(name) = k.as_str() {
                    stripped_names.insert(name.to_owned());
                }
                return false;
            };
            let rp_type = pm
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("");
            let is_file = rp_type.eq_ignore_ascii_case("file");
            let unsafe_http = rp_type.eq_ignore_ascii_case("http")
                && pm
                    .get("url")
                    .and_then(Value::as_str)
                    .is_none_or(|u| validate_remote_http_url(u, false).is_err());
            if (is_file || unsafe_http)
                && let Some(name) = k.as_str()
            {
                stripped_names.insert(name.to_owned());
            }
            !is_file && !unsafe_http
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
        // Cap remote rule-provider size and polling cadence so an untrusted subscription
        // cannot OOM or hammer targets at interval: 1 from a privileged Mihomo process.
        const MAX_RULE_PROVIDER_BYTES: u64 = 16 * 1024 * 1024;
        let clamped_size = pm
            .get(Value::String("size-limit".into()))
            .and_then(Value::as_u64)
            .filter(|&v| v > 0 && v <= MAX_RULE_PROVIDER_BYTES)
            .unwrap_or(MAX_RULE_PROVIDER_BYTES);
        pm.insert(
            Value::String("size-limit".into()),
            Value::Number(clamped_size.into()),
        );
        let floored_interval = pm
            .get(Value::String("interval".into()))
            .and_then(Value::as_u64)
            .map(|v| v.max(3600))
            .unwrap_or(86400);
        pm.insert(
            Value::String("interval".into()),
            Value::Number(floored_interval.into()),
        );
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
        // subscription cannot overwrite `./config.yaml` or `./BundleMRS.7z` or escape via `..`,
        // and neutralize Windows reserved device filenames (`CON`, `NUL`, `COM1`, etc.).
        let name = k.as_str().unwrap_or("ruleset");
        let mut base_safe: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' })
            .collect();
        if base_safe.is_empty() {
            base_safe = "ruleset".to_string();
        } else if is_windows_reserved_filename(&base_safe) {
            base_safe = format!("rs_{base_safe}");
        }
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
    stripped_names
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
        let server = pm
            .get(Value::String("server".into()))
            .and_then(|v| v.as_str());
        let port = pm.get(Value::String("port".into())).and_then(|v| {
            v.as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u16>().ok()))
        });
        let is_info = is_info_placeholder_node(name) || is_dummy_proxy_endpoint(server, port);
        nodes.push(NodeItem {
            name: name.to_string(),
            protocol: short_protocol_badge(raw_type),
            region_code: infer_region_code(name),
            delay_ms: None,
            delay_error: None,
            is_info,
        });
    }
    nodes
}

fn collect_proxy_group_names(map: &Mapping) -> HashSet<String> {
    let mut names = HashSet::new();
    if let Some(groups) = map.get("proxy-groups").and_then(Value::as_sequence) {
        for entry in groups {
            if let Some(name) = entry
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                names.insert(name.to_owned());
            }
        }
    }
    names
}

fn collect_proxy_fingerprints(map: &Mapping) -> HashMap<String, String> {
    let mut raw_defs: HashMap<String, (String, Option<String>)> = HashMap::new();
    let Some(proxies) = map.get("proxies").and_then(Value::as_sequence) else {
        return HashMap::new();
    };
    for entry in proxies {
        let Some(name) = entry
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let dialer = entry
            .get("dialer-proxy")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Ok(serialized) = serde_json::to_string(entry) {
            raw_defs.insert(name.to_owned(), (serialized, dialer));
        }
    }
    // Hash each proxy together with its full `dialer-proxy` relay chain (cycle-safe) so updating
    // a relay node's server/credentials invalidates the landing node's fingerprint too.
    let mut out = HashMap::with_capacity(raw_defs.len());
    for name in raw_defs.keys() {
        let mut chain_buf = String::new();
        let mut visited: HashSet<&str> = HashSet::new();
        let mut cursor = Some(name.as_str());
        while let Some(cur) = cursor {
            if !visited.insert(cur) {
                chain_buf.push_str("\n[cycle]");
                break;
            }
            let Some((serialized, next_dialer)) = raw_defs.get(cur) else {
                chain_buf.push_str("\n[ref:");
                chain_buf.push_str(cur);
                chain_buf.push(']');
                break;
            };
            if !chain_buf.is_empty() {
                chain_buf.push_str("\n->");
            }
            chain_buf.push_str(serialized);
            cursor = next_dialer.as_deref();
        }
        out.insert(name.clone(), crate::core_binary::sha256_hex(chain_buf.as_bytes()));
    }
    out
}

fn collect_inline_ai_domains(map: &Mapping) -> Vec<String> {
    let mut domains = Vec::new();
    let Some(providers) = map.get("rule-providers").and_then(Value::as_mapping) else {
        return domains;
    };
    for (k, v) in providers {
        let Some(name) = k.as_str() else { continue };
        if !name.starts_with("orbsi_ai_domains") {
            continue;
        }
        let Some(payload) = v.get("payload").and_then(Value::as_sequence) else {
            continue;
        };
        for item in payload {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                domains.push(s.to_owned());
            }
        }
    }
    domains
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
        if let Some(idx) = target_idx
            && let Some(gm) = groups[idx].as_mapping_mut() {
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
        "IP-CIDR,0.0.0.0/8,DIRECT,no-resolve".to_string(),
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
        "DOMAIN-SUFFIX,home.arpa,DIRECT".to_string(),
        "DOMAIN-SUFFIX,ts.net,DIRECT".to_string(),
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
