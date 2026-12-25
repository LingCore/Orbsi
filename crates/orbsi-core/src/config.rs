use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl ProxyMode {
    pub fn as_mihomo_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Rule => "规则",
            Self::Global => "全局",
            Self::Direct => "直连",
        }
    }

    pub fn hint_zh(self) -> &'static str {
        match self {
            Self::Rule => "国内直连 · 海外走节点",
            Self::Global => "全部流量走节点",
            Self::Direct => "全部流量直连",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum MiniStyle {
    /// Tokline-inspired ultra-slim 31px single-line speed strip.
    #[default]
    Compact,
    /// Tokline-inspired narrow 42px stacked speed card with live background wave.
    Meter,
}

impl MiniStyle {
    pub fn toggled(self) -> Self {
        match self {
            Self::Compact => Self::Meter,
            Self::Meter => Self::Compact,
        }
    }
}

pub const DEFAULT_SUBSCRIPTION_USER_AGENT: &str =
    concat!("clash-verge/v2.0.0 mihomo/1.19.34 Orbsi/", env!("CARGO_PKG_VERSION"));

/// Validates and trims an optional custom HTTP User-Agent string.
/// Empty/whitespace input normalizes to `None` (use built-in default).
pub fn normalize_user_agent(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.len() > 256 || !s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err("User-Agent 仅支持单行可见 ASCII 字符（不超过 256 字符）".to_string());
    }
    Ok(Some(s.to_string()))
}

/// Resolves the effective User-Agent in priority order:
/// per-subscription custom UA -> global default UA -> built-in default UA.
pub fn effective_user_agent<'a>(
    per_profile: Option<&'a str>,
    global_default: Option<&'a str>,
) -> &'a str {
    per_profile
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| global_default.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or(DEFAULT_SUBSCRIPTION_USER_AGENT)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppProxyMode {
    #[default]
    All,
    BypassSelected,
    OnlySelected,
}

impl AppProxyMode {
    pub fn as_android_int(self) -> i32 {
        match self {
            Self::All => 0,
            Self::BypassSelected => 1,
            Self::OnlySelected => 2,
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::All => "全部应用",
            Self::BypassSelected => "绕过所选",
            Self::OnlySelected => "仅代理所选",
        }
    }

    pub fn hint_zh(self) -> &'static str {
        match self {
            Self::All => "设备上所有应用流量均由 VPN 接管",
            Self::BypassSelected => "勾选的应用直连不走 VPN（适合银行、微信、局域网工具）",
            Self::OnlySelected => "仅勾选的应用走 VPN，其余应用全部直连",
        }
    }

    pub fn summary_zh(self, count: usize) -> String {
        match self {
            Self::All => "全部应用".to_string(),
            Self::BypassSelected if count == 0 => "绕过所选（未选应用）".to_string(),
            Self::BypassSelected => format!("已绕过 {count} 个应用"),
            Self::OnlySelected if count == 0 => "仅代理所选（未选应用）".to_string(),
            Self::OnlySelected => format!("仅代理 {count} 个应用"),
        }
    }
}

/// Normalizes a list of Android package names: trims whitespace, removes malformed or duplicate
/// entries, and sorts deterministically so `settings.json` stays clean and diff-stable.
pub fn normalize_package_list(packages: &[String]) -> Vec<String> {
    let mut out: Vec<String> = packages
        .iter()
        .map(|s| s.trim())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 200
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
        .map(str::to_string)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Validates and trims a user-edited profile name.
pub fn normalize_profile_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("订阅名称不能为空".to_string());
    }
    if trimmed.chars().count() > 80 {
        return Err("订阅名称不能超过 80 个字符".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("订阅名称不能包含换行或控制字符".to_string());
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRuleKind {
    DomainSuffix,
    Domain,
    ProcessName,
    IpCidr,
}

impl UserRuleKind {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::DomainSuffix => "域名后缀",
            Self::Domain => "精确域名",
            Self::ProcessName => "进程名",
            Self::IpCidr => "IP 网段",
        }
    }

    pub fn mihomo_prefix(self) -> &'static str {
        match self {
            Self::DomainSuffix => "DOMAIN-SUFFIX",
            Self::Domain => "DOMAIN",
            Self::ProcessName => "PROCESS-NAME",
            Self::IpCidr => "IP-CIDR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRuleAction {
    Direct,
    Proxy,
    Ai,
    Reject,
}

impl UserRuleAction {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Direct => "直连",
            Self::Proxy => "代理",
            Self::Ai => "AI 专线",
            Self::Reject => "拦截",
        }
    }

    pub fn mihomo_target(self) -> &'static str {
        match self {
            Self::Direct => "DIRECT",
            Self::Proxy => "PROXY",
            Self::Ai => "AI",
            Self::Reject => "REJECT",
        }
    }
}

/// User-defined routing override layered ABOVE Orbsi's managed `global-rules.yaml`,
/// so one-click custom rules never opt the user out of automatic built-in rule upgrades.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRule {
    pub kind: UserRuleKind,
    pub value: String,
    pub action: UserRuleAction,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl UserRule {
    pub fn new(kind: UserRuleKind, raw_value: &str, action: UserRuleAction) -> Result<Self, String> {
        let trimmed = raw_value.trim();
        if trimmed.is_empty() || trimmed.len() > 253 {
            return Err("规则匹配值不能为空且不超过 253 个字符".to_string());
        }
        if trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, ',' | '\n' | '\r' | '(' | ')'))
        {
            return Err("规则匹配值不能包含逗号、括号或换行符".to_string());
        }
        let normalized = match kind {
            UserRuleKind::DomainSuffix | UserRuleKind::Domain => {
                let lowered = trimmed.to_ascii_lowercase();
                let cleaned = lowered
                    .strip_prefix("http://")
                    .or_else(|| lowered.strip_prefix("https://"))
                    .unwrap_or(&lowered)
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .trim_start_matches("*.")
                    .trim_start_matches("+.")
                    .trim_matches('.');
                // Strip optional :port suffix if pasted from connection target (require non-empty port!)
                let host = cleaned
                    .rsplit_once(':')
                    .filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
                    .map(|(h, _)| h)
                    .unwrap_or(cleaned);
                let valid_host = !host.is_empty()
                    && host.parse::<std::net::IpAddr>().is_err()
                    && !host.contains("..")
                    && host.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')
                    });
                if !valid_host {
                    return Err("请输入有效域名（例如 example.com）".to_string());
                }
                host.to_string()
            }
            UserRuleKind::ProcessName => trimmed.to_string(),
            UserRuleKind::IpCidr => {
                if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                    match ip {
                        std::net::IpAddr::V4(_) => format!("{ip}/32"),
                        std::net::IpAddr::V6(_) => format!("{ip}/128"),
                    }
                } else {
                    let Some((addr, mask)) = trimmed.split_once('/') else {
                        return Err("请输入有效 IP 或 CIDR（例如 10.0.0.0/8）".to_string());
                    };
                    let ip: std::net::IpAddr = addr
                        .parse()
                        .map_err(|_| "IP 地址格式无效".to_string())?;
                    let bits: u8 = mask
                        .parse()
                        .map_err(|_| "CIDR 掩码位数无效".to_string())?;
                    let max_bits = if ip.is_ipv4() { 32 } else { 128 };
                    if bits > max_bits {
                        return Err("CIDR 掩码超出范围".to_string());
                    }
                    format!("{ip}/{bits}")
                }
            }
        };
        Ok(Self {
            kind,
            value: normalized,
            action,
            enabled: true,
        })
    }

    pub fn to_mihomo_rule(&self) -> String {
        match self.kind {
            UserRuleKind::IpCidr => {
                let prefix = if self.value.contains(':') {
                    "IP-CIDR6"
                } else {
                    "IP-CIDR"
                };
                format!("{prefix},{},{},no-resolve", self.value, self.action.mihomo_target())
            }
            _ => format!(
                "{},{},{}",
                self.kind.mihomo_prefix(),
                self.value,
                self.action.mihomo_target()
            ),
        }
    }
}

/// Extracts a clean hostname or IP from a connection target like `api.example.com:443` or `[::1]:443`.
pub fn extract_target_host(target: &str) -> String {
    let trimmed = target.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ip, _)) = rest.split_once(']') {
            return ip.to_string();
        }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return host.trim_end_matches('.').to_string();
    }
    trimmed.trim_end_matches('.').to_string()
}

/// Unwraps `clash://install-config?url=...&name=...`, `orbsi://install-config?url=...`,
/// or `clash-verge://...` deep links into `(subscription_url, optional_name)`.
pub fn parse_deep_link_subscription_url(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let is_deep_link = lower.starts_with("clash://")
        || lower.starts_with("orbsi://")
        || lower.starts_with("clash-verge://")
        || lower.starts_with("mihomo://");
    if !is_deep_link {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    let mut sub_url: Option<String> = None;
    let mut name: Option<String> = None;
    for (k, v) in parsed.query_pairs() {
        let key = k.to_ascii_lowercase();
        if key == "url" && !v.trim().is_empty() {
            sub_url = Some(v.trim().to_string());
        } else if (key == "name" || key == "title") && !v.trim().is_empty() {
            name = Some(v.trim().to_string());
        }
    }
    let url = sub_url?;
    if url.starts_with("http://") || url.starts_with("https://") {
        Some((url, name))
    } else {
        None
    }
}

/// Validates and trims a remote subscription URL (`http://` or `https://`).
pub fn normalize_subscription_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some((unwrapped, _)) = parse_deep_link_subscription_url(trimmed) {
        return normalize_subscription_url(&unwrapped);
    }
    if trimmed.is_empty() {
        return Err("订阅链接不能为空".to_string());
    }
    if trimmed.len() > 4096 {
        return Err("订阅链接过长（不能超过 4096 字符）".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("订阅链接不能包含换行或控制字符".to_string());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| "订阅链接格式无效，请输入完整的 http:// 或 https:// 地址".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err("订阅链接必须以 http:// 或 https:// 开头并包含有效主机名".to_string());
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    /// Persist only an explicit compatibility choice. Old profiles start on Rust.
    #[serde(default)]
    pub use_mihomo: bool,
    #[serde(default)]
    pub mode: ProxyMode,
    /// Whether Orbsi applies its built-in global routing rules (`global-rules.yaml`) instead of
    /// relying on each subscription's bundled rules. Enabled by default so users only need to
    /// import proxy nodes; advanced users can edit `global-rules.yaml` externally.
    #[serde(default = "default_true")]
    pub use_global_rules: bool,
    /// Override DNS is strictly OFF by default.
    #[serde(default)]
    pub override_dns: bool,
    /// IPv6 is strictly OFF by default.
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub theme: ThemeMode,
    /// Preferred floating mini speed strip layout (`compact` 31px or `meter` 42px).
    #[serde(default)]
    pub mini_style: MiniStyle,
    /// Optional manual UI scale percentage (e.g. Some(100), Some(115), Some(130));
    /// None means Auto (follows Windows DPI × Windows TextScaleFactor, clamped to monitor work area).
    #[serde(default)]
    pub ui_scale_percent: Option<u16>,
    /// Whether the user has explicitly accepted the non-commercial disclaimer on first launch.
    #[serde(default)]
    pub disclaimer_accepted: bool,
    /// Whether the 2-step onboarding tutorial has been completed or skipped.
    #[serde(default)]
    pub onboarding_done: bool,
    /// Whether Orbsi launches silently to the system tray on Windows sign-in (`--autostart`).
    #[serde(default)]
    pub launch_on_startup: bool,
    /// Whether TUN was actively connected before Orbsi exited / Windows shut down;
    /// automatically restored on `--autostart` once the helper service and NIC are ready.
    #[serde(default)]
    pub last_connected: bool,
    /// Whether Orbsi checks for newer releases automatically.
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub selected_node: Option<String>,
    /// Optional dedicated profile ID for AI traffic (Claude / OpenAI / Gemini & anti-fraud).
    /// When `None`, AI traffic shares `active_profile_id` + `selected_node`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_profile_id: Option<String>,
    /// Selected node inside `ai_profile_id` for the dedicated AI outlet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_selected_node: Option<String>,
    /// Optional global default User-Agent for fetching subscription URLs and proxy-providers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_user_agent: Option<String>,
    /// Starred/pinned node names (surfaced to top of node list across refreshes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub favorite_nodes: Vec<String>,
    /// Android per-app VPN split-tunneling mode.
    #[serde(default)]
    pub android_app_proxy_mode: AppProxyMode,
    /// Android package names selected for BypassSelected / OnlySelected split tunneling.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub android_app_proxy_packages: Vec<String>,
    /// Event-driven smart failover: automatically switches to a fast healthy candidate node
    /// without dropping TUN when the active daily node dies or times out.
    #[serde(default = "default_true")]
    pub auto_failover: bool,
    /// Opt-in. Only applies while Orbsi controls the route.
    #[serde(default)]
    pub claude_us_only: bool,
    /// Built-in ad-blocking toggle (`RULE-SET,ads,REJECT`) without needing to hand-edit YAML.
    #[serde(default = "default_true")]
    pub block_ads: bool,
    /// Optional local mixed HTTP+SOCKS5 proxy port alongside pure TUN (default `None` = disabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_proxy_port: Option<u16>,
    /// Whether `local_proxy_port` accepts connections from other LAN devices (default `false`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_lan: bool,
    /// User-defined routing overrides prepended ahead of managed rules (never blocks rule upgrades).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_rules: Vec<UserRule>,
}

fn default_true() -> bool {
    true
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            use_mihomo: false,
            mode: ProxyMode::Rule,
            use_global_rules: true,
            override_dns: false,
            ipv6: false,
            theme: ThemeMode::Light,
            mini_style: MiniStyle::Compact,
            ui_scale_percent: None,
            disclaimer_accepted: false,
            onboarding_done: false,
            launch_on_startup: false,
            last_connected: false,
            auto_check_updates: true,
            active_profile_id: None,
            selected_node: None,
            ai_profile_id: None,
            ai_selected_node: None,
            subscription_user_agent: None,
            favorite_nodes: Vec::new(),
            android_app_proxy_mode: AppProxyMode::All,
            android_app_proxy_packages: Vec::new(),
            auto_failover: true,
            claude_us_only: false,
            block_ads: true,
            local_proxy_port: None,
            allow_lan: false,
            user_rules: Vec::new(),
        }
    }
}

impl AppSettings {
    pub fn engine_name(&self) -> &'static str {
        if self.use_mihomo { "Mihomo" } else { "Orbsi Rust" }
    }

    /// Keep the native client inside the VPN without changing saved per-app preferences.
    #[cfg(any(test, target_os = "android"))]
    pub(crate) fn vpn_packages(&self) -> Vec<String> {
        const CLIENT: &str = "com.anthropic.claude";
        let mut packages = self.android_app_proxy_packages.clone();
        if self.claude_us_only {
            match self.android_app_proxy_mode {
                AppProxyMode::BypassSelected => packages.retain(|p| p.trim() != CLIENT),
                AppProxyMode::OnlySelected if !packages.iter().any(|p| p.trim() == CLIENT) => {
                    packages.push(CLIENT.into());
                }
                _ => {}
            }
        }
        packages
    }

    pub fn is_favorite_node(&self, name: &str) -> bool {
        self.favorite_nodes.iter().any(|n| n == name)
    }

    /// Toggles a node in `favorite_nodes`, returning `true` if now favorited.
    pub fn toggle_favorite_node(&mut self, name: &str) -> bool {
        if let Some(pos) = self.favorite_nodes.iter().position(|n| n == name) {
            self.favorite_nodes.remove(pos);
            false
        } else {
            self.favorite_nodes.push(name.to_string());
            true
        }
    }

    /// Inserts or updates a user routing rule (matching on kind + case-insensitive value),
    /// placing the newest rule at the top so it always takes highest precedence.
    pub fn upsert_user_rule(&mut self, rule: UserRule) {
        self.user_rules.retain(|existing| {
            !(existing.kind == rule.kind && existing.value.eq_ignore_ascii_case(&rule.value))
        });
        self.user_rules.insert(0, rule);
    }

    pub fn remove_user_rule(&mut self, idx: usize) -> Option<UserRule> {
        (idx < self.user_rules.len()).then(|| self.user_rules.remove(idx))
    }

    pub fn toggle_user_rule(&mut self, idx: usize) -> Option<UserRule> {
        let rule = self.user_rules.get_mut(idx)?;
        rule.enabled = !rule.enabled;
        Some(rule.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProfileSource {
    Url {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_agent: Option<String>,
    },
    LocalFile { original_path: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMeta {
    pub id: String,
    pub name: String,
    pub source: ProfileSource,
    pub node_count: usize,
    pub primary_group: String,
    pub updated_at_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription: Option<SubscriptionInfo>,
    /// True when the user explicitly renamed this profile; refreshes must preserve `name`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub custom_name: bool,
    /// Optional user override for automatic subscription refresh interval (in hours).
    /// `None` follows server `profile-update-interval` (default 24h); `Some(0)` disables auto-update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update_hours: Option<u64>,
}

/// Optional server metadata. Only numeric values are persisted, never raw response headers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionInfo {
    pub interval_hours: Option<u64>,
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
}

impl ProfileMeta {
    pub fn subscription_due(&self) -> Option<u64> {
        if !matches!(self.source, ProfileSource::Url { .. }) {
            return None;
        }
        let hours = self
            .auto_update_hours
            .or_else(|| self.subscription.as_ref().and_then(|s| s.interval_hours))
            .filter(|&hours| hours <= 365 * 24)
            .unwrap_or(24);
        (hours > 0).then(|| self.updated_at_secs.saturating_add(hours * 3600))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DelayError {
    Certificate,
    Tls,
    Dns,
    Reset,
    Controller,
    TimedOut,
    Failed,
}

impl DelayError {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::TimedOut => "超时",
            _ => "失败",
        }
    }
}

pub type DelayResult = Result<u32, DelayError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeItem {
    pub name: String,
    pub protocol: String,
    pub region_code: String,
    pub delay_ms: Option<u32>,
    #[serde(default)]
    pub delay_error: Option<DelayError>,
    /// True when this entry is a subscription status/banner placeholder (detected from
    /// announcement markers or a dummy non-proxy endpoint like `8.8.8.8:8`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_info: bool,
}

impl NodeItem {
    pub fn set_delay(&mut self, result: DelayResult) {
        self.delay_ms = result.ok();
        self.delay_error = result.err();
    }

    pub fn is_info_placeholder(&self) -> bool {
        self.is_info || crate::parser::is_info_placeholder_node(&self.name)
    }
}

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub root: PathBuf,
    pub is_portable: bool,
    pub profiles_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub core_dir: PathBuf,
    pub updates_dir: PathBuf,
    pub settings_file: PathBuf,
    pub global_rules_file: PathBuf,
    pub profiles_index_file: PathBuf,
    pub update_state_file: PathBuf,
}

/// Portable mode follows Win顺's exact convention: when a `data` directory exists next to
/// `orbsi.exe`, all settings, profiles, runtime configs and update downloads stay inside
/// `<exe_dir>\data` instead of `%LOCALAPPDATA%\Orbsi`.
pub fn detect_portable_data_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join("data");
    let meta = fs::symlink_metadata(&candidate).ok()?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        Some(candidate)
    } else {
        None
    }
}

/// Written on the worker. Publishing is a same-directory rename, so deleted or
/// superseded refreshes can be discarded without touching the saved profile.
#[derive(Debug)]
pub struct StagedProfileYaml {
    pending: tempfile::TempPath,
    destination: PathBuf,
}
impl StagedProfileYaml {
    pub fn publish(&self) -> Result<(), String> {
        fs::rename(&self.pending, &self.destination).map_err(|e| format!("保存配置失败: {e}"))
    }
}

impl AppPaths {
    pub fn stage_profile_yaml(&self, id: &str, yaml: &str) -> Result<StagedProfileYaml, String> {
        use std::io::Write;
        let dest = self.validated_profile_yaml_path(id)?;
        let mut file = tempfile::NamedTempFile::new_in(&self.profiles_dir).map_err(|e| format!("创建配置临时文件失败: {e}"))?;
        file.write_all(yaml.as_bytes()).map_err(|e| format!("写入配置失败: {e}"))?;
        let _ = file.as_file().sync_data();
        Ok(StagedProfileYaml { pending: file.into_temp_path(), destination: dest })
    }

    pub fn default_app() -> Result<Self, String> {
        if let Some(custom) = std::env::var_os("ORBSI_DATA_DIR").filter(|s| !s.is_empty()) {
            return Self::from_root_with_mode(PathBuf::from(custom), false);
        }
        #[cfg(windows)]
        if let Some(portable_dir) = detect_portable_data_dir() {
            return Self::from_root_with_mode(portable_dir, true);
        }
        #[cfg(target_os = "android")]
        let base = crate::android::data_dir()?;
        #[cfg(not(target_os = "android"))]
        let base = dirs::data_local_dir()
            .ok_or_else(|| "无法定位应用数据目录".to_string())?;
        Self::from_root_with_mode(base.join("Orbsi"), false)
    }

    pub fn from_root(root: PathBuf) -> Result<Self, String> {
        Self::from_root_with_mode(root, false)
    }

    pub fn from_root_with_mode(root: PathBuf, is_portable: bool) -> Result<Self, String> {
        let profiles_dir = root.join("profiles");
        let runtime_dir = root.join("runtime");
        let core_dir = root.join("core");
        let updates_dir = root.join("Updates");
        fs::create_dir_all(&profiles_dir).map_err(|e| format!("创建配置目录失败: {e}"))?;
        fs::create_dir_all(&runtime_dir).map_err(|e| format!("创建运行目录失败: {e}"))?;
        fs::create_dir_all(&core_dir).map_err(|e| format!("创建内核目录失败: {e}"))?;
        fs::create_dir_all(&updates_dir).map_err(|e| format!("创建更新目录失败: {e}"))?;
        Ok(Self {
            settings_file: root.join("settings.json"),
            global_rules_file: root.join("global-rules.yaml"),
            profiles_index_file: profiles_dir.join("index.json"),
            update_state_file: root.join("update-state.json"),
            root,
            is_portable,
            profiles_dir,
            runtime_dir,
            core_dir,
            updates_dir,
        })
    }

    fn is_safe_profile_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 128
            && id != "."
            && id != ".."
            && !id.contains('/')
            && !id.contains('\\')
            && !id.contains('\0')
            && !id.contains("..")
    }

    fn validated_profile_yaml_path(&self, id: &str) -> Result<PathBuf, String> {
        if !Self::is_safe_profile_id(id) {
            return Err("无效的订阅配置标识".to_string());
        }
        Ok(self.profiles_dir.join(format!("{id}.yaml")))
    }

    pub fn profile_yaml_path(&self, id: &str) -> PathBuf {
        let safe = if Self::is_safe_profile_id(id) {
            id
        } else {
            "_invalid_"
        };
        self.profiles_dir.join(format!("{safe}.yaml"))
    }

    pub fn runtime_config_path(&self) -> PathBuf {
        self.runtime_dir.join("config.yaml")
    }

    pub fn runtime_log_path(&self) -> PathBuf {
        self.runtime_dir.join("mihomo.log")
    }

    pub fn load_settings(&self) -> AppSettings {
        let Ok(raw) = fs::read_to_string(&self.settings_file) else {
            return AppSettings::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), String> {
        let json = serde_json::to_string_pretty(settings)
            .map_err(|e| format!("序列化设置失败: {e}"))?;
        atomic_write(&self.settings_file, json.as_bytes())
    }

    /// Materializes `global-rules.yaml` with Orbsi's built-in template if it does not exist yet,
    /// and seamlessly upgrades unmodified previous built-in templates while preserving any user edits.
    pub fn ensure_global_rules_file(&self) -> Result<PathBuf, String> {
        let should_write = if !self.global_rules_file.exists() {
            true
        } else if let Ok(existing) = fs::read_to_string(&self.global_rules_file) {
            crate::global_rules::is_previous_unmodified_default(&existing)
        } else {
            false
        };
        if should_write {
            atomic_write(
                &self.global_rules_file,
                crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.as_bytes(),
            )?;
        }
        Ok(self.global_rules_file.clone())
    }

    /// Ensures `global-rules.yaml` exists and reads its current contents (including any user edits)
    /// in a single disk read on the steady-state path. Never silently overwrites an unreadable or
    /// non-UTF-8 user file — surfaces an explicit error instead.
    pub fn load_global_rules_yaml(&self) -> Result<String, String> {
        match fs::read_to_string(&self.global_rules_file) {
            Ok(existing) => {
                if !crate::global_rules::is_previous_unmodified_default(&existing) {
                    return Ok(existing);
                }
                atomic_write(
                    &self.global_rules_file,
                    crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.as_bytes(),
                )?;
                Ok(crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.to_string())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                atomic_write(
                    &self.global_rules_file,
                    crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.as_bytes(),
                )?;
                Ok(crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.to_string())
            }
            Err(e) => Err(format!(
                "读取全局规则文件 global-rules.yaml 失败（请确认文件为 UTF-8 编码或未损坏，可在设置中恢复默认）: {e}"
            )),
        }
    }

    /// Validate the chosen document before replacing the app-private template.
    #[cfg(target_os = "android")]
    pub fn import_global_rules(&self, yaml: &str) -> Result<(), String> {
        use std::io::Write;
        crate::global_rules::apply_global_rules_to_mapping(
            &mut serde_yaml_ng::Mapping::new(), yaml, "PROXY",
        )?;
        let mut file = tempfile::NamedTempFile::new_in(&self.root).map_err(|e| e.to_string())?;
        file.write_all(yaml.as_bytes()).map_err(|e| e.to_string())?;
        file.as_file().sync_all().map_err(|e| e.to_string())?;
        file.persist(&self.global_rules_file).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Restores Orbsi's built-in routing template.
    pub fn reset_global_rules_file(&self) -> Result<(), String> {
        atomic_write(
            &self.global_rules_file,
            crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.as_bytes(),
        )
    }

    pub fn load_profiles(&self) -> Vec<ProfileMeta> {
        let Ok(raw) = fs::read_to_string(&self.profiles_index_file) else {
            return Vec::new();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save_profiles_index(&self, profiles: &[ProfileMeta]) -> Result<(), String> {
        let json = serde_json::to_string_pretty(profiles)
            .map_err(|e| format!("序列化订阅列表失败: {e}"))?;
        atomic_write(&self.profiles_index_file, json.as_bytes())
    }

    pub fn save_profile_yaml(&self, id: &str, raw_yaml: &str) -> Result<(), String> {
        let path = self.validated_profile_yaml_path(id)?;
        atomic_write(&path, raw_yaml.as_bytes())
    }

    pub fn load_profile_yaml(&self, id: &str) -> Result<String, String> {
        let path = self.validated_profile_yaml_path(id)?;
        fs::read_to_string(path)
            .map_err(|e| format!("读取配置文件失败: {e}"))
    }

    pub fn remove_profile(&self, id: &str) -> Result<Vec<ProfileMeta>, String> {
        let mut profiles = self.load_profiles();
        profiles.retain(|p| p.id != id);
        if let Ok(path) = self.validated_profile_yaml_path(id) {
            let _ = fs::remove_file(path);
        }
        self.save_profiles_index(&profiles)?;
        Ok(profiles)
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn new_profile_id() -> String {
    // The clock can return the same timestamp to concurrent imports.
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("p-{nanos:x}-{:x}", SEQUENCE.fetch_add(1, Ordering::Relaxed))
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| "目标路径缺少父目录".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("创建临时文件失败: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tmp.as_file().set_permissions(fs::Permissions::from_mode(0o600));
    }
    tmp.write_all(bytes)
        .map_err(|e| format!("写入临时文件失败: {e}"))?;
    let _ = tmp.as_file().sync_data();
    tmp.persist(path)
        .map_err(|e| format!("替换目标文件失败: {}", e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_rule_validates_schemes_ipv6_brackets_and_parens() {
        let r = UserRule::new(
            UserRuleKind::DomainSuffix,
            "HTTPS://Example.COM:443/path",
            UserRuleAction::Direct,
        )
        .unwrap();
        assert_eq!(r.value, "example.com");

        assert!(UserRule::new(UserRuleKind::Domain, "[2001:db8::1]:443", UserRuleAction::Direct).is_err());
        assert!(UserRule::new(UserRuleKind::DomainSuffix, "foo)bar.com", UserRuleAction::Proxy).is_err());
        assert!(UserRule::new(UserRuleKind::ProcessName, "app(1)", UserRuleAction::Proxy).is_err());
        assert!(UserRule::new(UserRuleKind::ProcessName, "微信", UserRuleAction::Direct).is_ok());
    }

    #[test]
    fn settings_last_connected_defaults_false_and_persists_cleanly() {
        // Legacy v0.1.1 settings.json without `last_connected` must deserialize cleanly as false
        let legacy: AppSettings = serde_json::from_str(r#"{"launch_on_startup":true}"#).unwrap();
        assert!(legacy.launch_on_startup);
        assert!(!legacy.last_connected);

        let dir = std::env::temp_dir().join(format!("orbsi-cfg-test-{}", std::process::id()));
        let paths = AppPaths::from_root(dir.clone()).unwrap();
        let s = AppSettings {
            launch_on_startup: true,
            last_connected: true,
            ..Default::default()
        };
        paths.save_settings(&s).unwrap();
        let loaded = paths.load_settings();
        assert!(loaded.launch_on_startup);
        assert!(loaded.last_connected);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn custom_user_agent_validation_and_legacy_source_compat() {
        assert_eq!(normalize_user_agent(None).unwrap(), None);
        assert_eq!(normalize_user_agent(Some("   ")).unwrap(), None);
        assert_eq!(
            normalize_user_agent(Some("  clash.meta  ")).unwrap().as_deref(),
            Some("clash.meta")
        );
        assert!(normalize_user_agent(Some("bad\r\nheader")).is_err());
        assert!(normalize_user_agent(Some("中文UA")).is_err());
        assert!(normalize_user_agent(Some(&"a".repeat(257))).is_err());

        assert_eq!(
            effective_user_agent(Some("per-sub"), Some("global")),
            "per-sub"
        );
        assert_eq!(effective_user_agent(None, Some("global")), "global");
        assert_eq!(
            effective_user_agent(None, None),
            DEFAULT_SUBSCRIPTION_USER_AGENT
        );

        // Legacy profiles/index.json without `user_agent` must deserialize cleanly.
        let legacy: ProfileSource =
            serde_json::from_str(r#"{"kind":"url","url":"https://example.org/sub"}"#).unwrap();
        assert_eq!(
            legacy,
            ProfileSource::Url {
                url: "https://example.org/sub".into(),
                user_agent: None,
            }
        );
        assert!(!serde_json::to_string(&legacy).unwrap().contains("user_agent"));
    }

    #[test]
    fn v024_settings_defaults_favorites_and_app_proxy_compat() {
        let legacy: AppSettings = serde_json::from_str(r#"{"mode":"rule"}"#).unwrap();
        assert_eq!(legacy.android_app_proxy_mode, AppProxyMode::All);
        assert!(legacy.android_app_proxy_packages.is_empty());
        assert!(legacy.favorite_nodes.is_empty());

        let mut s = AppSettings::default();
        assert!(s.toggle_favorite_node("HK-01"));
        assert!(s.is_favorite_node("HK-01"));
        assert!(!s.toggle_favorite_node("HK-01"));
        assert!(!s.is_favorite_node("HK-01"));

        let cleaned = normalize_package_list(&[
            " com.tencent.mm ".into(),
            "com.eg.android.AlipayGphone".into(),
            "com.tencent.mm".into(),
            "bad pkg name".into(),
            "".into(),
        ]);
        assert_eq!(
            cleaned,
            vec!["com.eg.android.AlipayGphone", "com.tencent.mm"]
        );

        assert_eq!(normalize_profile_name("  主力机场  ").unwrap(), "主力机场");
        assert!(normalize_profile_name("   ").is_err());
        assert!(normalize_profile_name("a\nb").is_err());

        assert_eq!(
            normalize_subscription_url("  https://example.org/sub?token=abc  ").unwrap(),
            "https://example.org/sub?token=abc"
        );
        assert!(normalize_subscription_url("").is_err());
        assert!(normalize_subscription_url("ftp://example.org/sub").is_err());
        assert!(normalize_subscription_url("https://example.org/\nbad").is_err());

        // Dedicated AI outlet settings default to None on legacy settings.json
        assert_eq!(legacy.ai_profile_id, None);
        assert_eq!(legacy.ai_selected_node, None);

        // ProfileMeta auto_update_hours overrides server interval_hours and supports 0 = off
        let mut meta = ProfileMeta {
            id: "p-1".into(),
            name: "test".into(),
            source: ProfileSource::Url {
                url: "https://example.org/sub".into(),
                user_agent: None,
            },
            node_count: 1,
            primary_group: "G".into(),
            updated_at_secs: 1000,
            subscription: Some(SubscriptionInfo {
                interval_hours: Some(24),
                ..Default::default()
            }),
            custom_name: false,
            auto_update_hours: None,
        };
        assert_eq!(meta.subscription_due(), Some(1000 + 24 * 3600));
        meta.auto_update_hours = Some(6);
        assert_eq!(meta.subscription_due(), Some(1000 + 6 * 3600));
        meta.auto_update_hours = Some(0);
        assert_eq!(meta.subscription_due(), None);
    }

    #[test]
    fn user_rules_deep_links_and_v030_settings_compat() {
        // Legacy settings.json gets safe 10x UX defaults
        let legacy: AppSettings = serde_json::from_str(r#"{"mode":"rule"}"#).unwrap();
        assert!(legacy.auto_failover);
        assert!(!legacy.claude_us_only);
        assert!(!legacy.use_mihomo);
        assert!(legacy.block_ads);
        assert_eq!(legacy.local_proxy_port, None);
        assert!(!legacy.allow_lan);
        assert!(legacy.user_rules.is_empty());

        // UserRule validation & normalization
        let dom = UserRule::new(
            UserRuleKind::DomainSuffix,
            "https://*.Example.COM:443/path",
            UserRuleAction::Direct,
        )
        .unwrap();
        assert_eq!(dom.value, "example.com");
        assert_eq!(dom.to_mihomo_rule(), "DOMAIN-SUFFIX,example.com,DIRECT");
        assert!(UserRule::new(UserRuleKind::DomainSuffix, "1.2.3.4", UserRuleAction::Direct).is_err());
        assert!(UserRule::new(UserRuleKind::Domain, "bad,comma.com", UserRuleAction::Direct).is_err());

        let ip4 = UserRule::new(UserRuleKind::IpCidr, "10.20.30.40", UserRuleAction::Direct).unwrap();
        assert_eq!(ip4.to_mihomo_rule(), "IP-CIDR,10.20.30.40/32,DIRECT,no-resolve");
        let ip6 = UserRule::new(UserRuleKind::IpCidr, "2001:db8::1", UserRuleAction::Reject).unwrap();
        assert_eq!(ip6.to_mihomo_rule(), "IP-CIDR6,2001:db8::1/128,REJECT,no-resolve");
        assert!(UserRule::new(UserRuleKind::IpCidr, "10.0.0.1/99", UserRuleAction::Direct).is_err());

        let proc_rule = UserRule::new(UserRuleKind::ProcessName, "curl", UserRuleAction::Proxy).unwrap();
        assert_eq!(proc_rule.to_mihomo_rule(), "PROCESS-NAME,curl,PROXY");

        // Upsert deduplicates and puts newest override first
        let mut s = AppSettings::default();
        s.upsert_user_rule(dom.clone());
        s.upsert_user_rule(proc_rule.clone());
        let dom_proxy = UserRule::new(UserRuleKind::DomainSuffix, "example.com", UserRuleAction::Proxy).unwrap();
        s.upsert_user_rule(dom_proxy.clone());
        assert_eq!(s.user_rules.len(), 2);
        assert_eq!(s.user_rules[0], dom_proxy);
        assert_eq!(s.remove_user_rule(0), Some(dom_proxy));
        assert_eq!(s.user_rules.len(), 1);

        // Deep-link subscription unwrapping
        let dl = parse_deep_link_subscription_url(
            "clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fapi%3Ft%3D1&name=My%20Sub",
        )
        .unwrap();
        assert_eq!(dl.0, "https://sub.example.com/api?t=1");
        assert_eq!(dl.1.as_deref(), Some("My Sub"));
        assert_eq!(
            normalize_subscription_url("orbsi://import?url=https%3A%2F%2Fsub.example.com%2Fsub").unwrap(),
            "https://sub.example.com/sub"
        );
        assert!(parse_deep_link_subscription_url("clash://install-config?url=file:///etc/passwd").is_none());

        // Host extraction helper
        assert_eq!(extract_target_host("api.anthropic.com:443"), "api.anthropic.com");
        assert_eq!(extract_target_host("[2001:db8::1]:443"), "2001:db8::1");
    }
}
