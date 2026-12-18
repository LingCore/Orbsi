use base64::Engine as _;
use serde_yaml_ng::{Mapping, Value};
use std::collections::{HashMap, HashSet};
use url::Url;

use crate::config::NodeItem;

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
            if lb.is_ascii_lowercase() {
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
            if lb.is_ascii_lowercase() {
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

    type RegionCheck<'a> = (&'a str, &'a [&'a str], &'a [(&'a str, u32)]);
    const CHECKS: &[RegionCheck<'static>] = &[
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
            "推荐使用",
            "强烈推荐",
            "官方客户端",
            "客户端下载",
            "请使用",
        ];
        if WEAK_INFO_MARKERS.iter().any(|m| lower.contains(m)) {
            return true;
        }
    }
    false
}

/// Detects non-routable / public-DNS dummy endpoints (e.g. `8.8.8.8:8`, `0.0.0.0:80`,
/// `1.1.1.1:1`) commonly embedded by airport subscriptions for status/banner entries.
/// Preserves legitimate Cloudflare CDN-fronted nodes (`1.1.1.1:443`) and local relays (`127.0.0.1`).
pub fn is_dummy_proxy_endpoint(server: Option<&str>, port: Option<u16>) -> bool {
    if port == Some(0) {
        return true;
    }
    let Some(raw) = server.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let host = raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if matches!(
        host.as_str(),
        "0.0.0.0"
            | "::"
            | "8.8.8.8"
            | "8.8.4.4"
            | "9.9.9.9"
            | "114.114.114.114"
            | "114.114.115.115"
            | "223.5.5.5"
            | "223.6.6.6"
            | "119.29.29.29"
            | "180.76.76.76"
    ) {
        return true;
    }
    if matches!(host.as_str(), "1.1.1.1" | "1.0.0.1") && port.is_some_and(|p| p < 80) {
        return true;
    }
    false
}

/// Picks the best default active node from `nodes`, skipping airport status/traffic placeholder
/// entries whenever at least one real proxy node exists.
pub fn pick_default_node(nodes: &[NodeItem]) -> Option<String> {
    nodes
        .iter()
        .find(|n| !n.is_info_placeholder())
        .or_else(|| nodes.first())
        .map(|n| n.name.clone())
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

pub(super) fn try_decode_base64_text(input: &str) -> Option<String> {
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

pub(super) fn parse_uri_lines(text: &str) -> Vec<Value> {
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
        if !main_part.contains('@')
            && let Some(decoded) = try_decode_base64_text(main_part)
                && let Some((creds, host_port)) = decoded.rsplit_once('@')
                    && let Some((cipher, password)) = creds.split_once(':')
                        && let Some((host, port_str)) = host_port.rsplit_once(':')
                            && let Ok(port) = port_str.parse::<u64>() {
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
            if security.eq_ignore_ascii_case("reality")
                && let Some(pbk) = query_get("pbk") {
                    let mut ropts = Mapping::new();
                    ropts.insert("public-key".into(), pbk.into());
                    if let Some(sid) = query_get("sid") {
                        ropts.insert("short-id".into(), sid.into());
                    }
                    m.insert("reality-opts".into(), Value::Mapping(ropts));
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
            } else {
                let dec = try_decode_base64_text(&percent_decode_simple(url.username()))?;
                let (c, p) = dec.split_once(':')?;
                (c.to_string(), p.to_string())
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

pub(super) fn percent_decode_simple(s: &str) -> String {
    // URI userinfo, path, and fragments are NOT application/x-www-form-urlencoded:
    // literal `+` (e.g. Base64 SIP002 / SS-2022 keys, passwords, group names) must remain `+`.
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}
