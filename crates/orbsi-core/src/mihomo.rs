use futures_util::{stream, StreamExt};
use serde::Deserialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::net::{IpAddr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use tokio::task::AbortHandle;

#[cfg(not(target_os = "android"))]
use crate::diagnostics::{Errors, Health, Snapshot, sample_log};
use crate::config::{
    AppPaths, AppSettings, DEFAULT_SUBSCRIPTION_USER_AGENT, DelayError, DelayResult, NodeItem,
    ProxyMode, SubscriptionInfo, UserRule, UserRuleAction, UserRuleKind, normalize_user_agent,
};
use crate::core_binary::locate_backend;
#[cfg(any(windows, target_os = "macos"))]
use crate::core_binary::locate_helper_exe;
use crate::helper_proto::HelperPingResponse;
#[cfg(any(windows, target_os = "macos"))]
use crate::helper_proto::{helper_core_sha_matches, helper_ping_needs_upgrade};
use crate::parser::{
    AiOutletConfig, build_runtime_config, build_runtime_config_with_policy, decode_base64_utf8,
    decode_percent_utf8, pick_default_node, RuntimeConfigOptions, RuntimePolicyOverrides,
};
use crate::win_net::{
    flush_windows_dns_cache, has_operational_physical_nic, is_process_elevated, is_tun_adapter_up,
};
#[cfg(not(target_os = "macos"))]
use crate::win_net::{query_helper_state, HelperServiceState};

#[derive(Debug, Clone)]
pub struct FetchedSubscription {
    pub content: String,
    pub suggested_name: Option<String>,
    pub info: SubscriptionInfo,
}

#[derive(Debug, Clone, Default)]
pub struct TrafficSample {
    pub up_bytes_per_sec: u64,
    pub down_bytes_per_sec: u64,
    pub claude_blocked: bool,
}

/// Shared path events guard both outlets in one observation window.
#[derive(Clone, Copy, Debug)]
pub enum ProxyFlowScope {
    Daily,
    Ai,
    Both,
}

/// Declares which pre-existing connections should be retired when hot-reloading
/// Mihomo via `PUT /configs?force=true`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ReloadCleanup {
    /// Listener/port/DNS-only reload: leave active flows intact (still evicts any
    /// zombie flow whose outbound group no longer exists in the newly loaded config).
    #[default]
    None,
    /// Active main subscription switched: retire all non-DIRECT flows outside an
    /// unchanged dedicated AI outlet.
    PrimaryOutlet,
    /// Active main subscription refreshed in place: retire daily flows only when the
    /// primary group, active daily node, or its proxy definition actually changed.
    PrimaryOutletIfChanged,
    /// Dedicated AI outlet enabled, disabled, switched, or deleted: retire old AI
    /// group flows AND (when enabling from shared daily mode) AI-routed flows riding
    /// on the daily group, without interrupting daily browsing or DIRECT traffic.
    AiOutlet,
    /// Dedicated AI subscription refreshed in place: retire AI flows only when the
    /// AI group, active AI node, or its proxy definition actually changed.
    AiOutletIfChanged,
    /// Same-profile dual-outlet refresh: independently checks daily and AI definitions
    /// (including `dialer-proxy` relay chains) and retires whichever outlet(s) changed.
    OutletsIfChanged,
    /// Routing policy changed (global rules toggled/reloaded/reset): retire all
    /// proxied flows so updated rules apply immediately while keeping DIRECT safe.
    Proxied,
    /// DNS or global-rules overhaul: retire all non-LAN flows (both proxied and
    /// non-LAN DIRECT) while keeping localhost / LAN / Tailscale untouched.
    NonLan,
    /// `allow-lan` disabled on local mixed-port: evict active mixed-port sessions
    /// originating from non-loopback LAN clients without touching local TUN flows.
    NonLoopbackMixed,
    /// Proxy mode switch applied via hot-reload (e.g. Global <-> Rule/Direct DNS alignment):
    /// applies the same outlet cleanup semantics as `set_mode`.
    Mode(ProxyMode),
    /// Single custom rule added or removed (`Domain`, `DomainSuffix`, `ProcessName`, or `IpCidr`).
    UserRule(UserRule),
}

#[derive(Debug, Clone)]
pub struct ActiveSession {
    pub controller_addr: String,
    pub controller_secret: String,
    pub mode: ProxyMode,
    pub primary_group: String,
    pub ai_group: Option<String>,
    pub ai_node_map: HashMap<String, String>,
    pub active_primary_node: Option<String>,
    pub active_ai_node: Option<String>,
    pub proxy_fingerprints: HashMap<String, String>,
    pub core_version: String,
    pub using_helper: bool,
    pub helper_port: Option<u16>,
    pub home_dir: std::path::PathBuf,
    pub config_path: std::path::PathBuf,
    pub log_path: std::path::PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutletTrace {
    pub ip: String,
    pub country: String,
    pub latency_ms: u32,
    pub ai_restricted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutletVerification {
    pub daily: Result<OutletTrace, String>,
    pub ai: Result<OutletTrace, String>,
}

#[derive(Debug, Deserialize)]
struct MihomoVersionResp {
    engine: Option<String>,
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MihomoDelayResp {
    delay: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct MihomoTrafficResp {
    #[serde(default, rename = "claudeBlocked")]
    claude_blocked: bool,
    up: u64,
    down: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionTrace {
    pub id: String,
    pub target: String,
    pub host: String,
    pub sniff_host: String,
    pub dst_ip: String,
    pub process: String,
    pub network: String,
    pub rule: String,
    pub outbound: String,
    pub chains: Vec<String>,
    pub is_ai: bool,
    pub is_direct: bool,
    pub is_reject: bool,
    pub is_active: bool,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Default, Clone, Deserialize)]
struct MihomoConnMetadata {
    #[serde(default)]
    network: String,
    #[serde(rename = "type", default)]
    conn_type: String,
    #[serde(rename = "sourceIP", default)]
    source_ip: String,
    #[serde(default)]
    host: String,
    #[serde(rename = "sniffHost", default)]
    sniff_host: String,
    #[serde(rename = "destinationIP", default)]
    destination_ip: String,
    #[serde(rename = "destinationPort", default)]
    destination_port: String,
    #[serde(default)]
    process: String,
    #[serde(rename = "processPath", default)]
    process_path: String,
}

#[derive(Debug, Deserialize)]
struct MihomoConnectionsResp {
    connections: Option<Vec<MihomoConnItem>>,
}

#[derive(Debug, Default, Clone, Deserialize)]
struct MihomoConnItem {
    id: String,
    chains: Option<Vec<String>>,
    #[serde(default)]
    metadata: MihomoConnMetadata,
    #[serde(default)]
    rule: String,
    #[serde(rename = "rulePayload", default)]
    rule_payload: String,
    #[serde(default)]
    start: String,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
}

#[derive(Debug, Deserialize)]
struct MihomoRuleProvidersResp {
    providers: Option<std::collections::HashMap<String, MihomoRuleProviderItem>>,
}

#[derive(Debug, Deserialize)]
struct MihomoRuleProviderItem {
    #[serde(rename = "ruleCount")]
    rule_count: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct MihomoConfigStatusResp {
    tun: Option<MihomoTunStatus>,
}

#[derive(Debug, Deserialize)]
struct MihomoTunStatus {
    enable: Option<bool>,
}

#[cfg(target_os = "android")]
pub const ANDROID_STATE_DISCONNECTED: u8 = 0;
#[cfg(target_os = "android")]
pub const ANDROID_STATE_CONNECTING: u8 = 1;
#[cfg(target_os = "android")]
pub const ANDROID_STATE_CONNECTED: u8 = 2;
#[cfg(target_os = "android")]
pub const ANDROID_STATE_UNAVAILABLE: u8 = 3;

#[cfg(target_os = "android")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidVpnSnapshot {
    pub state: u8,
    pub core_version: Option<String>,
    pub node_name: Option<String>,
}

#[cfg(target_os = "android")]
impl Default for AndroidVpnSnapshot {
    fn default() -> Self {
        Self {
            state: ANDROID_STATE_DISCONNECTED,
            core_version: None,
            node_name: None,
        }
    }
}

#[derive(Clone)]
pub struct ProxyEngine {
    paths: AppPaths,
    http: reqwest::Client,
    inner: Arc<Mutex<EngineInner>>,
    lifecycle: Arc<Mutex<()>>,
    latest_operation: Arc<AtomicU64>,
    #[cfg(target_os = "android")]
    revoked_operation: Arc<AtomicU64>,
    #[cfg(target_os = "android")]
    android_state: Arc<tokio::sync::watch::Sender<AndroidVpnSnapshot>>,
}

struct TrafficStreamShared {
    claude_blocked: AtomicBool,
    up_bps: AtomicU64,
    down_bps: AtomicU64,
    /// Monotonic base instant (immune to NTP/wall-clock jumps).
    started: Instant,
    /// Elapsed milliseconds since `started` at the last valid traffic tick (or stream start).
    last_seen_ms: AtomicU64,
    /// `true` while the persistent `/traffic` stream is receiving frames; cleared after
    /// transient disconnects and restored automatically when backoff reconnect succeeds.
    alive: AtomicBool,
}

impl TrafficStreamShared {
    fn new() -> Self {
        Self {
            claude_blocked: AtomicBool::new(false),
            up_bps: AtomicU64::new(0),
            down_bps: AtomicU64::new(0),
            started: Instant::now(),
            last_seen_ms: AtomicU64::new(0),
            alive: AtomicBool::new(true),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        self.started.elapsed().as_millis().min(u64::MAX as u128) as u64
    }

    fn mark_seen(&self) {
        self.last_seen_ms.store(self.elapsed_ms(), Ordering::Release);
    }

    fn is_fresh(&self, max_age_ms: u64) -> bool {
        if !self.alive.load(Ordering::Acquire) {
            return false;
        }
        let last = self.last_seen_ms.load(Ordering::Acquire);
        self.elapsed_ms().saturating_sub(last) <= max_age_ms
    }
}

#[derive(Debug, Deserialize)]
struct MihomoLogFrame {
    #[serde(rename = "type", default)]
    level: String,
    #[serde(default)]
    payload: String,
}

struct LogRingEntry {
    #[cfg_attr(target_os = "android", allow(dead_code))]
    seq: u64,
    level: String,
    payload: String,
}

const LOG_RING_CAP: usize = 512;

struct LogRingState {
    next_seq: u64,
    entries: VecDeque<LogRingEntry>,
}

/// Bounded in-memory ring buffer fed by Mihomo's loopback `GET /logs?level=info` stream so
/// Orbsi gets real-time routing traces and outlet error telemetry with zero browsing history
/// written to disk (`log-level: warning` in `config.yaml`).
struct LogStreamShared {
    ring: std::sync::Mutex<LogRingState>,
    connected_once: AtomicBool,
}

impl LogStreamShared {
    fn new() -> Self {
        Self {
            ring: std::sync::Mutex::new(LogRingState {
                next_seq: 0,
                entries: VecDeque::with_capacity(LOG_RING_CAP),
            }),
            connected_once: AtomicBool::new(false),
        }
    }

    fn push(&self, level: String, payload: String) {
        let Ok(mut state) = self.ring.lock() else {
            return;
        };
        state.next_seq = state.next_seq.saturating_add(1);
        let seq = state.next_seq;
        if state.entries.len() >= LOG_RING_CAP {
            state.entries.pop_front();
        }
        state.entries.push_back(LogRingEntry {
            seq,
            level,
            payload,
        });
    }

    #[cfg(not(target_os = "android"))]
    fn sample_errors(&self, offset: u64, ai_group: Option<&str>) -> Option<(Errors, u64)> {
        if !self.connected_once.load(Ordering::Acquire) {
            return None;
        }
        let Ok(state) = self.ring.lock() else {
            return None;
        };
        let mut counts = Errors::default();
        for entry in &state.entries {
            if entry.seq > offset {
                counts.ingest_event(&entry.level, &entry.payload, ai_group);
            }
        }
        Some((counts, state.next_seq))
    }

    fn recent_traces(&self, limit: usize) -> Vec<ConnectionTrace> {
        let cap = limit.max(1);
        let Ok(state) = self.ring.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen: HashSet<(String, String, String)> = HashSet::new();
        for (idx, entry) in state.entries.iter().rev().enumerate() {
            if out.len() >= cap {
                break;
            }
            if !entry.level.eq_ignore_ascii_case("info") {
                continue;
            }
            let Some(trace) = parse_single_log_routing_line(&entry.payload, idx) else {
                continue;
            };
            let key = (
                trace.network.clone(),
                trace.target.clone(),
                trace.outbound.clone(),
            );
            if seen.insert(key) {
                out.push(trace);
            }
        }
        out
    }
}

struct EngineInner {
    session: Option<ActiveSession>,
    direct_child: Option<Child>,
    #[cfg(target_os = "android")]
    vpn: Option<crate::android::Lease>,
    #[cfg(windows)]
    direct_job: Option<WinJobHandle>,
    traffic_shared: Option<Arc<TrafficStreamShared>>,
    traffic_abort: Option<AbortHandle>,
    log_shared: Option<Arc<LogStreamShared>>,
    log_abort: Option<AbortHandle>,
    settle_abort: Option<AbortHandle>,
    #[cfg(target_os = "android")]
    child_exit_abort: Option<AbortHandle>,
}

// Dropping the batch (including cancellation while checking readiness) must reap its
// private child before the temporary directory and Windows job go out of scope.
struct ProbeChild(Child);
impl Drop for ProbeChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const MAX_DELAY_PROBES: usize = 16;

#[cfg(not(windows))]
type ProcessJob = ();
#[cfg(windows)]
type ProcessJob = WinJobHandle;
#[cfg(windows)]
struct WinJobHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for WinJobHandle {}

#[cfg(windows)]
impl Drop for WinJobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

impl ProxyEngine {
    pub fn new(paths: AppPaths) -> Self {
        cleanup_stale_runtime_temp_dirs(&paths.runtime_dir);
        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(8))
            .build()
            .expect("build loopback http client");
        Self {
            paths,
            http,
            lifecycle: Arc::new(Mutex::new(())),
            latest_operation: Arc::new(AtomicU64::new(0)),
            #[cfg(target_os = "android")]
            revoked_operation: Arc::new(AtomicU64::new(0)),
            #[cfg(target_os = "android")]
            android_state: Arc::new(tokio::sync::watch::channel(AndroidVpnSnapshot::default()).0),
            inner: Arc::new(Mutex::new(EngineInner {
                session: None,
                direct_child: None,
                #[cfg(target_os = "android")]
                vpn: None,
                #[cfg(windows)]
                direct_job: None,
                traffic_shared: None,
                traffic_abort: None,
                log_shared: None,
                log_abort: None,
                settle_abort: None,
                #[cfg(target_os = "android")]
                child_exit_abort: None,
            })),
        }
    }

    #[cfg(target_os = "android")]
    pub fn for_android_service(paths: AppPaths) -> Self {
        static SERVICE: std::sync::OnceLock<ProxyEngine> = std::sync::OnceLock::new();
        SERVICE.get_or_init(|| Self::new(paths)).clone()
    }

    #[cfg(target_os = "android")]
    pub fn subscribe_android_state(&self) -> tokio::sync::watch::Receiver<AndroidVpnSnapshot> {
        self.android_state.subscribe()
    }

    #[cfg(target_os = "android")]
    pub fn android_snapshot(&self) -> AndroidVpnSnapshot {
        self.android_state.borrow().clone()
    }

    #[cfg(target_os = "android")]
    fn publish_android_state(
        &self,
        state: u8,
        core_version: Option<String>,
        node_name: Option<String>,
    ) {
        let subtitle = node_name.clone().unwrap_or_default();
        self.android_state.send_replace(AndroidVpnSnapshot {
            state,
            core_version,
            node_name,
        });
        crate::android::sync_tile_state(state, &subtitle);
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub async fn active_session(&self) -> Option<ActiveSession> {
        self.inner.lock().await.session.clone()
    }

    /// Downloads a remote subscription URL using the default User-Agent and extracts any
    /// server-provided profile title (`profile-title` or `Content-Disposition` filename).
    pub async fn fetch_subscription_url(&self, raw_url: &str) -> Result<FetchedSubscription, String> {
        self.fetch_subscription_url_with_ua(raw_url, None).await
    }

    /// Downloads a remote subscription URL with an optional custom User-Agent override.
    pub async fn fetch_subscription_url_with_ua(
        &self,
        raw_url: &str,
        user_agent: Option<&str>,
    ) -> Result<FetchedSubscription, String> {
        let trimmed = raw_url.trim();
        let allow_loopback = cfg!(any(test, debug_assertions));
        let validated_url = crate::parser::validate_remote_http_url(trimmed, allow_loopback)?;
        let ua = normalize_user_agent(user_agent)?
            .unwrap_or_else(|| DEFAULT_SUBSCRIPTION_USER_AGENT.to_string());
        let client = reqwest::Client::builder()
            .user_agent(ua)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                let downgraded = attempt.previous().last().is_some_and(|prev| {
                    prev.scheme() == "https" && attempt.url().scheme() != "https"
                });
                if attempt.previous().len() >= 5
                    || downgraded
                    || crate::parser::validate_remote_http_url(
                        attempt.url().as_str(),
                        allow_loopback,
                    )
                    .is_err()
                {
                    attempt.error("订阅重定向目标不安全或次数过多")
                } else {
                    attempt.follow()
                }
            }))
            .build()
            .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))?;

        let resp = client
            .get(validated_url)
            .send()
            .await
            .map_err(|e| format!("拉取订阅失败: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("订阅服务器返回状态码 HTTP {}", resp.status()));
        }
        let suggested_name = extract_subscription_title(resp.headers());
        let info = subscription_info(resp.headers());
        const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;
        let mut resp = resp;
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("读取订阅响应内容失败: {}", e.without_url()))?
        {
            if buf.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
                return Err("订阅内容超过 16 MiB 安全上限".to_string());
            }
            buf.extend_from_slice(&chunk);
        }
        let text = String::from_utf8(buf)
            .map_err(|_| "订阅返回内容包含无效 UTF-8 编码".to_string())?;
        if text.trim().is_empty() {
            return Err("订阅链接返回内容为空".to_string());
        }
        Ok(FetchedSubscription {
            content: text,
            suggested_name,
            info,
        })
    }

    /// Starts Mihomo in pure TUN mode (zero system proxy).
    /// Prefers the installed LocalSystem `OrbsiTunHelper` service (no UAC after first install);
    /// falls back to direct elevated launch if already admin, or installs the helper once via UAC.
    pub async fn start_tun(
        &self,
        raw_profile_yaml: &str,
        settings: &AppSettings,
    ) -> Result<ActiveSession, String> {
        self.start_tun_with_uac(raw_profile_yaml, settings, true).await
    }

    /// Starts Mihomo in pure TUN mode with explicit control over whether one-time UAC helper
    /// installation is allowed (`allow_uac == false` is used for silent `--autostart` boot
    /// reconnection so Windows login is never interrupted by a UAC prompt).
    pub async fn start_tun_with_uac(
        &self,
        raw_profile_yaml: &str,
        settings: &AppSettings,
        allow_uac: bool,
    ) -> Result<ActiveSession, String> {
        let operation = self.reserve_tun_operation();
        self.start_reserved_tun(operation, raw_profile_yaml, settings, allow_uac).await
    }

    /// Reserve on the caller's thread so worker scheduling cannot reorder user clicks.
    pub fn reserve_tun_operation(&self) -> u64 {
        self.latest_operation.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }

    pub fn current_operation(&self) -> u64 {
        self.latest_operation.load(Ordering::Acquire)
    }

    fn operation_is_current(&self, operation: u64) -> bool {
        self.latest_operation.load(Ordering::Acquire) == operation
    }

    #[cfg(target_os = "android")]
    pub fn vpn_revoked_by_system(&self) -> bool {
        let revoked = self.revoked_operation.load(Ordering::Acquire);
        revoked != 0 && self.operation_is_current(revoked)
    }

    pub async fn start_reserved_tun(
        &self,
        operation: u64,
        raw_profile_yaml: &str,
        settings: &AppSettings,
        allow_uac: bool,
    ) -> Result<ActiveSession, String> {
        let _operation = self.lifecycle.lock().await;
        if !self.operation_is_current(operation) {
            return Err("连接请求已取消".into());
        }
        self.stop_locked().await;
        #[cfg(target_os = "android")]
        self.publish_android_state(ANDROID_STATE_CONNECTING, None, settings.selected_node.clone());
        let result = self
            .start_reserved_tun_locked(operation, raw_profile_yaml, settings, allow_uac)
            .await;
        #[cfg(target_os = "android")]
        if result.is_err() && self.operation_is_current(operation) {
            let idle_node = self.paths.load_settings().selected_node;
            self.publish_android_state(ANDROID_STATE_DISCONNECTED, None, idle_node);
        }
        result
    }

    fn resolve_ai_outlet(
        &self,
        raw_profile_yaml: &str,
        settings: &AppSettings,
    ) -> Option<AiOutletConfig> {
        let ai_id = settings.ai_profile_id.as_deref()?;
        if settings.active_profile_id.as_deref() == Some(ai_id) {
            return Some(AiOutletConfig {
                raw_yaml: raw_profile_yaml.to_string(),
                selected_node: settings.ai_selected_node.clone(),
                distinct_profile: false,
            });
        }
        let ai_raw = self.paths.load_profile_yaml(ai_id).ok()?;
        Some(AiOutletConfig {
            raw_yaml: ai_raw,
            selected_node: settings.ai_selected_node.clone(),
            distinct_profile: true,
        })
    }

    async fn start_reserved_tun_locked(
        &self,
        operation: u64,
        raw_profile_yaml: &str,
        settings: &AppSettings,
        allow_uac: bool,
    ) -> Result<ActiveSession, String> {

        let core = locate_backend(&self.paths, settings.use_mihomo)?;
        let port = pick_ephemeral_port()?;
        let controller_addr = format!("127.0.0.1:{port}");
        let controller_secret = generate_secret()?;

        let global_rules_yaml = if settings.use_global_rules {
            Some(self.paths.load_global_rules_yaml()?)
        } else {
            None
        };
        let ai_outlet = self.resolve_ai_outlet(raw_profile_yaml, settings);
        let policy = RuntimePolicyOverrides::from_settings(settings);
        let built = build_runtime_config_with_policy(
            raw_profile_yaml,
            &RuntimeConfigOptions {
                controller_addr: controller_addr.clone(),
                controller_secret: controller_secret.clone(),
                mode: settings.mode,
                override_dns: settings.override_dns,
                ipv6: settings.ipv6,
                tun_enable: true,
                selected_node: settings.selected_node.clone(),
                global_rules_yaml,
                ai_outlet,
            },
            &policy,
        )?;

        // Decide launch strategy: Helper Service (preferred) -> Direct if already Admin -> One-time prompt helper install
        #[cfg(not(any(windows, target_os = "macos")))]
        let helper_port = { let _ = allow_uac; None::<u16> };
        #[cfg(any(windows, target_os = "macos"))]
        let helper_port = {
            let compatibility = crate::core_binary::locate_and_verify_core(&self.paths)?;
            self.ensure_helper_if_needed(&compatibility.path, allow_uac).await?
        };

        // When using the LocalSystem helper service from Portable mode OR a custom ORBSI_DATA_DIR
        // outside `%LOCALAPPDATA%\Orbsi`, stage ONLY the ephemeral runtime dir inside
        // `%LOCALAPPDATA%\Orbsi\runtime` so the helper's strict allowlist stays airtight while
        // user profiles/settings stay portable.
        let needs_local_stage = helper_port.is_some()
            && dirs::data_local_dir().is_some_and(|local_base| {
                let allowed = local_base.join("Orbsi");
                !path_starts_with_ci(&self.paths.runtime_dir, &allowed)
            });
        let (launch_home_dir, launch_cfg_path, launch_log_path) = if needs_local_stage {
            if let Some(local_base) = dirs::data_local_dir() {
                let staged_rt = local_base.join("Orbsi").join("runtime");
                fs::create_dir_all(&staged_rt)
                    .map_err(|e| format!("创建运行暂存目录失败: {e}"))?;
                let staged_cfg = staged_rt.join("config.yaml");
                let staged_log = staged_rt.join("mihomo.log");
                (staged_rt, staged_cfg, staged_log)
            } else {
                (
                    self.paths.runtime_dir.clone(),
                    self.paths.runtime_config_path(),
                    self.paths.runtime_log_path(),
                )
            }
        } else {
            (
                self.paths.runtime_dir.clone(),
                self.paths.runtime_config_path(),
                self.paths.runtime_log_path(),
            )
        };

        // Remove any 0-byte / truncated GeoDB files left behind by previous interrupted runs.
        cleanup_empty_geodb_files(&launch_home_dir);
        built.prepare_home(&launch_home_dir)?;

        crate::config::atomic_write(&launch_cfg_path, built.yaml.as_bytes())
            .map_err(|e| format!("写入运行配置失败: {e}"))?;

        if !self.operation_is_current(operation) {
            return Err("连接请求已取消".into());
        }
        // Hold a handle to this session's file. Never follow a replaced path during
        // maintenance. Child writers use append mode so a trim cannot create a sparse hole.
        let log_guard = create_session_log(&launch_log_path)?;
        let using_helper = if let Some(hport) = helper_port {
            self.helper_start(hport, &launch_home_dir, &launch_cfg_path, !settings.use_mihomo)
                .await?;
            true
        } else {
            // Current process is elevated (or Android VpnService) -> direct child
            #[cfg(target_os = "android")]
            let vpn = crate::android::Lease::acquire(
                settings.ipv6,
                settings.android_app_proxy_mode,
                &settings.vpn_packages(),
            )?;
            let (child, job) = spawn_core_direct(&core.path, &launch_home_dir, &launch_cfg_path, &launch_log_path,
                #[cfg(target_os = "android")] Some(&vpn.fd))?;
            let mut guard = self.inner.lock().await;
            guard.direct_child = Some(child);
            #[cfg(windows)]
            { guard.direct_job = job; }
            #[cfg(not(windows))]
            let _ = job;
            #[cfg(target_os = "android")]
            {
                let id = vpn.id;
                let revoked = self.revoked_operation.clone();
                let android_state = self.android_state.clone();
                let paths = self.paths.clone();
                let cfg_path_rev = launch_cfg_path.clone();
                let log_path_rev = launch_log_path.clone();
                guard.vpn = Some(vpn);
                let inner = self.inner.clone();
                tokio::spawn(async move {
                    let _ = tokio::task::spawn_blocking(move || crate::android::Lease::await_revocation(id)).await;
                    let mut state = inner.lock().await;
                    if state.vpn.as_ref().map(|v| v.id) == Some(id) {
                        revoked.store(operation, Ordering::Release);
                        if let Some(abort) = state.child_exit_abort.take() {
                            abort.abort();
                        }
                        if let Some(abort) = state.traffic_abort.take() {
                            abort.abort();
                        }
                        if let Some(abort) = state.log_abort.take() {
                            abort.abort();
                        }
                        if let Some(abort) = state.settle_abort.take() {
                            abort.abort();
                        }
                        state.traffic_shared = None;
                        state.log_shared = None;
                        if let Some(mut child) = state.direct_child.take() {
                            let _ = child.kill();
                            let _ = child.wait();
                        }
                        state.vpn.take();
                        state.session.take();
                        drop(state);
                        scrub_runtime_session_files(&cfg_path_rev, &log_path_rev);
                        let idle_node = paths.load_settings().selected_node;
                        let subtitle = idle_node.clone().unwrap_or_default();
                        android_state.send_replace(AndroidVpnSnapshot {
                            state: ANDROID_STATE_DISCONNECTED,
                            core_version: None,
                            node_name: idle_node,
                        });
                        crate::android::sync_tile_state(ANDROID_STATE_DISCONNECTED, &subtitle);
                    }
                });
                // Independent background child-exit monitor: if Android OOM-kills or crashes
                // `mihomo` while the UI is backgrounded/screen-off, immediately drop `Lease`
                // (closing `tun0`) so the device NEVER enters a permanent offline blackhole!
                let exit_inner = self.inner.clone();
                let exit_state = self.android_state.clone();
                let exit_paths = self.paths.clone();
                let exit_revoked = self.revoked_operation.clone();
                let exit_cfg = launch_cfg_path.clone();
                let exit_log = launch_log_path.clone();
                let exit_handle = tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        let mut state = exit_inner.lock().await;
                        if state.vpn.as_ref().map(|v| v.id) != Some(id) {
                            break;
                        }
                        let exited = state
                            .direct_child
                            .as_mut()
                            .is_none_or(|c| c.try_wait().ok().flatten().is_some());
                        if exited {
                            exit_revoked.store(operation, Ordering::Release);
                            if let Some(abort) = state.traffic_abort.take() {
                                abort.abort();
                            }
                            if let Some(abort) = state.log_abort.take() {
                                abort.abort();
                            }
                            if let Some(abort) = state.settle_abort.take() {
                                abort.abort();
                            }
                            state.traffic_shared = None;
                            state.log_shared = None;
                            state.direct_child.take();
                            state.vpn.take();
                            state.session.take();
                            state.child_exit_abort = None;
                            drop(state);
                            scrub_runtime_session_files(&exit_cfg, &exit_log);
                            let idle_node = exit_paths.load_settings().selected_node;
                            let subtitle = idle_node.clone().unwrap_or_default();
                            exit_state.send_replace(AndroidVpnSnapshot {
                                state: ANDROID_STATE_DISCONNECTED,
                                core_version: None,
                                node_name: idle_node,
                            });
                            crate::android::sync_tile_state(ANDROID_STATE_DISCONNECTED, &subtitle);
                            break;
                        }
                    }
                })
                .abort_handle();
                if let Some(prev) = guard.child_exit_abort.replace(exit_handle) {
                    prev.abort();
                }
            }
            false
        };

        // Wait until Mihomo REST controller answers `/version` (20s ceiling covers cold remote
        // rule-provider downloads; warm starts still return in ~200-600ms via 160ms polling).
        let core_version = match self
            .wait_controller_ready(
                Some(operation),
                &controller_addr,
                &controller_secret,
                settings.use_mihomo,
                Duration::from_secs(20),
            )
            .await
        {
            Ok(ver) => ver,
            Err(err) => {
                if using_helper
                    && let Some(hport) = helper_port {
                        let _ = self.helper_stop(hport).await;
                    }
                self.stop_locked().await;
                let summary = format_mihomo_log_summary(&launch_log_path);
                scrub_runtime_session_files(&launch_cfg_path, &launch_log_path);
                return Err(if summary.is_empty() {
                    err
                } else {
                    format!("{err}\n内核日志: {summary}")
                });
            }
        };

        // Wait until Mihomo confirms TUN is active AND Windows brings the `Orbsi` Wintun adapter UP,
        // so the very first browser request / DNS lookup never races ahead of Wintun route binding.
        let ready = self
            .wait_tun_ready(
                operation,
                &controller_addr,
                &controller_secret,
                Duration::from_secs(3),
            )
            .await;
        if !ready {
            // The session has not been published yet, so stop_locked cannot find this helper.
            if let Some(port) = helper_port {
                let _ = self.helper_stop(port).await;
            }
            self.stop_locked().await;
            let summary = format_mihomo_log_summary(&launch_log_path);
            scrub_runtime_session_files(&launch_cfg_path, &launch_log_path);
            return Err(format!("系统隧道未就绪。{summary}"));
        }

        let effective_node = pick_effective_node(&built.nodes, settings.selected_node.as_deref());
        let session = ActiveSession {
            controller_addr: controller_addr.clone(),
            controller_secret: controller_secret.clone(),
            mode: settings.mode,
            primary_group: built.primary_group.clone(),
            ai_group: built.ai_group.clone(),
            ai_node_map: built.ai_node_map.clone(),
            active_primary_node: effective_node.clone(),
            active_ai_node: built.ai_initial_node.clone(),
            proxy_fingerprints: built.proxy_fingerprints.clone(),
            core_version,
            using_helper,
            helper_port,
            home_dir: launch_home_dir.clone(),
            config_path: launch_cfg_path.clone(),
            log_path: launch_log_path.clone(),
        };

        // Start persistent loopback `/traffic` and `/logs?level=info` streams for this session
        // (zero per-second TCP churn, auto-recovers after sleep/wake, zero disk browsing history).
        let traffic_shared = Arc::new(TrafficStreamShared::new());
        let traffic_task = spawn_persistent_traffic_reader(
            controller_addr.clone(),
            controller_secret.clone(),
            Arc::clone(&traffic_shared),
        );
        let log_shared = Arc::new(LogStreamShared::new());
        let log_task = spawn_persistent_log_reader(
            controller_addr.clone(),
            controller_secret.clone(),
            Arc::clone(&log_shared),
        );

        // Background post-connect settle guard (cancelled cleanly on disconnect):
        // 1) Re-flush Windows DNS cache after NLA finishes rebinding the new Wintun interface.
        // 2) Retry any cold-start `.mrs` rule-providers that raced with proxy tunnel startup.
        let settle_http = self.http.clone();
        let settle_addr = controller_addr.clone();
        let settle_secret = controller_secret.clone();
        let settle_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(900)).await;
            flush_windows_dns_cache();
            tokio::time::sleep(Duration::from_millis(1100)).await;
            refresh_empty_rule_providers(&settle_http, &settle_addr, &settle_secret).await;
            maintain_log(&log_guard).await;
        })
        .abort_handle();

        {
            let mut guard = self.inner.lock().await;
            if let Some(prev_abort) = guard.traffic_abort.take() {
                prev_abort.abort();
            }
            if let Some(prev_log) = guard.log_abort.take() {
                prev_log.abort();
            }
            if let Some(prev_settle) = guard.settle_abort.take() {
                prev_settle.abort();
            }
            guard.traffic_shared = Some(traffic_shared);
            guard.traffic_abort = Some(traffic_task);
            guard.log_shared = Some(log_shared);
            guard.log_abort = Some(log_task);
            guard.settle_abort = Some(settle_task);
            guard.session = Some(session.clone());
        }

        // Align BOTH `primary_group` and built-in `GLOBAL` onto the active node WITHOUT killing
        // brand-new in-flight connections or cold `.mrs` rule-provider downloads.
        if let Some(node) = effective_node.as_deref() {
            let _ = self.sync_initial_node(&session, node).await;
        }
        // Flush Windows resolver cache immediately after Wintun is UP so pre-TUN DNS entries don't linger
        flush_windows_dns_cache();

        if !self.operation_is_current(operation) {
            self.stop_locked().await;
            return Err("连接请求已取消".into());
        }
        #[cfg(target_os = "android")]
        self.publish_android_state(
            ANDROID_STATE_CONNECTED,
            Some(session.core_version.clone()),
            effective_node,
        );
        Ok(session)
    }

    /// Gracefully disables TUN via controller first (so Windows releases the Wintun adapter instantly),
    /// then stops the Mihomo core process cleanly.
    pub async fn stop_tun(&self) {
        let operation = self.reserve_tun_operation();
        self.stop_reserved_tun(operation).await;
    }

    pub async fn stop_reserved_tun(&self, operation: u64) {
        let _operation = self.lifecycle.lock().await;
        if self.operation_is_current(operation) {
            self.stop_locked().await;
        }
    }

    async fn stop_locked(&self) {
        let session = {
            let mut guard = self.inner.lock().await;
            #[cfg(target_os = "android")]
            if let Some(abort) = guard.child_exit_abort.take() {
                abort.abort();
            }
            if let Some(abort) = guard.traffic_abort.take() {
                abort.abort();
            }
            if let Some(abort) = guard.log_abort.take() {
                abort.abort();
            }
            if let Some(abort) = guard.settle_abort.take() {
                abort.abort();
            }
            guard.traffic_shared = None;
            guard.log_shared = None;
            guard.session.take()
        };

        #[allow(unused_mut)]
        let mut flushed_by_helper = false;
        if let Some(sess) = &session {
            // Ask Mihomo to cleanly tear down TUN adapter first
            let url = format!("http://{}/configs", sess.controller_addr);
            let patch_ok = self
                .http
                .patch(&url)
                .bearer_auth(&sess.controller_secret)
                .json(&serde_json::json!({ "tun": { "enable": false } }))
                .timeout(Duration::from_millis(1200))
                .send()
                .await
                .is_ok();
            if patch_ok {
                // Poll briefly until the TUN interface actually drops (typically 10-30ms on macOS)
                // instead of unconditionally blocking for 180ms.
                let wait_cap = if cfg!(windows) { 180 } else { 100 };
                let waited_until = tokio::time::Instant::now() + Duration::from_millis(wait_cap);
                while is_tun_adapter_up("Orbsi") && tokio::time::Instant::now() < waited_until {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }

            if sess.using_helper
                && let Some(hport) = sess.helper_port {
                    let stopped = self.helper_stop(hport).await.is_ok();
                    #[cfg(any(target_os = "macos", windows))]
                    if stopped {
                        // Helper `stop_core()` already flushes OS DNS resolver caches.
                        flushed_by_helper = true;
                    }
                    let _ = stopped;
                }
        }

        let mut guard = self.inner.lock().await;
        if let Some(mut child) = guard.direct_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        #[cfg(windows)]
        {
            guard.direct_job = None;
        }
        #[cfg(target_os = "android")]
        guard.vpn.take();
        drop(guard);

        if let Some(ref sess) = session {
            // Wipe ephemeral runtime credentials (`config.yaml`) and session log (`mihomo.log`)
            // once the core process has exited so no node secrets or log residue remain on disk.
            scrub_runtime_session_files(&sess.config_path, &sess.log_path);
            if !flushed_by_helper {
                // Flush resolver cache after TUN teardown so browsers immediately resume direct DNS
                flush_windows_dns_cache();
            }
        }
        #[cfg(target_os = "android")]
        {
            let idle_node = self.paths.load_settings().selected_node;
            self.publish_android_state(ANDROID_STATE_DISCONNECTED, None, idle_node);
        }
    }

    /// Stops any orphaned core process still held by `OrbsiTunHelper` on fresh app startup
    /// (defense-in-depth alongside helper's own `client_pid` watcher).
    pub async fn cleanup_orphan_helper_core(&self) {
        if self.active_session().await.is_some() {
            return;
        }
        // Never tear down a live helper session owned by the user's primary Orbsi instance
        // when booting an isolated `ORBSI_DATA_DIR` instance.
        #[cfg(not(target_os = "android"))]
        if !self.paths.is_portable
            && dirs::data_local_dir().is_some_and(|local_base| {
                !path_starts_with_ci(&self.paths.root, &local_base.join("Orbsi"))
            })
        {
            return;
        }
        #[cfg(target_os = "macos")]
        {
            if let Ok(ping) = self.helper_ping(0).await
                && ping.core_running {
                    let _ = self.helper_stop(0).await;
                }
        }
        #[cfg(not(target_os = "macos"))]
        if let HelperServiceState::Running { port } = query_helper_state()
            && let Ok(ping) = self.helper_ping(port).await
            && ping.core_running
        {
            let _ = self.helper_stop(port).await;
            flush_windows_dns_cache();
        }
    }

    /// Prepares silent `--autostart` boot reconnection sequentially:
    /// 1) Cleans up any orphaned helper core first (zero race with `start_tun`).
    /// 2) Waits cleanly for `OrbsiTunHelper` (auto-start service) or an elevated token AND a
    ///    physical network adapter to come UP after Windows login, never popping UAC.
    pub async fn wait_boot_reconnect_ready(&self) -> bool {
        self.cleanup_orphan_helper_core().await;

        let started = tokio::time::Instant::now();
        let helper_deadline = started + Duration::from_secs(15);
        let nic_wait_limit = Duration::from_secs(10);

        loop {
            let elevated = is_process_elevated();
            let helper_ready = if elevated {
                true
            } else {
                #[cfg(target_os = "macos")]
                {
                    if self.helper_ping(0).await.is_ok() {
                        true
                    } else if !Path::new(crate::helper_proto::MACOS_HELPER_PLIST_PATH).is_file() {
                        return false;
                    } else {
                        false
                    }
                }
                #[cfg(not(target_os = "macos"))]
                match query_helper_state() {
                    HelperServiceState::Running { port } => self.helper_ping(port).await.is_ok(),
                    HelperServiceState::InstalledStopped => false,
                    // Helper is not installed at all -> do not stall or trigger UAC at login
                    HelperServiceState::NotInstalled => return false,
                }
            };

            if helper_ready {
                let nic_up = has_operational_physical_nic();
                if nic_up || started.elapsed() >= nic_wait_limit {
                    // Brief settle beat for Windows DHCP/NLA routes right after logon
                    let settle_ms = if cfg!(windows) { 600 } else { 150 };
                    tokio::time::sleep(Duration::from_millis(settle_ms)).await;
                    return true;
                }
            }

            if tokio::time::Instant::now() >= helper_deadline {
                return helper_ready;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Apply a changed provider snapshot to this session only. Mihomo parses the
    /// payload before swapping it. An unchanged TUN configuration keeps the same
    /// descriptor, and force=false leaves the other inbound listeners alone.
    pub async fn reload_providers(
        &self, operation: u64, raw: &str, settings: &AppSettings,
    ) -> Result<(), String> {
        self.reload_session_config(operation, raw, settings, ReloadCleanup::PrimaryOutletIfChanged)
            .await
    }

    /// Zero-drop hot-reload (`PUT /configs?force=true`) for profile changes, rule edits,
    /// DNS/port toggles, AI profile changes, and Rule<->Global DNS alignment.
    /// Mihomo diffs `tunConf.Equal(LastTunConf)` and listener `RawAddress()`, keeping unchanged
    /// TUN descriptors and listeners intact while applying `mixed-port` and `allow-lan` updates.
    ///
    /// Snapshots stale connections BEFORE the reload (scoped by `cleanup` plus an automatic
    /// zombie-group safety net for groups removed from the new config) and retires them with a
    /// bounded await before returning so browsers and outlet probes never linger on old outlets.
    pub async fn reload_session_config(
        &self,
        operation: u64,
        raw: &str,
        settings: &AppSettings,
        cleanup: ReloadCleanup,
    ) -> Result<(), String> {
        let _guard = self.lifecycle.lock().await;
        let mut session = self.active_session().await.ok_or("连接已结束")?;
        if !self.operation_is_current(operation) {
            return Err("连接已更换".into());
        }
        let policy = RuntimePolicyOverrides::from_settings(settings);
        let built = build_runtime_config_with_policy(
            raw,
            &RuntimeConfigOptions {
                controller_addr: session.controller_addr.clone(),
                controller_secret: session.controller_secret.clone(),
                mode: settings.mode,
                ipv6: settings.ipv6,
                override_dns: settings.override_dns,
                tun_enable: true,
                selected_node: settings.selected_node.clone(),
                global_rules_yaml: settings
                    .use_global_rules
                    .then(|| self.paths.load_global_rules_yaml())
                    .transpose()?,
                ai_outlet: self.resolve_ai_outlet(raw, settings),
            },
            &policy,
        )?;
        if !session.home_dir.as_os_str().is_empty() {
            built.prepare_home(&session.home_dir)?;
        }
        let effective_node = pick_effective_node(&built.nodes, settings.selected_node.as_deref());
        let primary_unchanged = session.primary_group == built.primary_group
            && session.active_primary_node == effective_node
            && effective_node.as_deref().is_some_and(|node| {
                session.proxy_fingerprints.contains_key(node)
                    && session.proxy_fingerprints.get(node) == built.proxy_fingerprints.get(node)
            });
        let ai_unchanged = session.ai_group.is_some()
            && session.ai_group == built.ai_group
            && session.active_ai_node == built.ai_initial_node
            && built.ai_initial_node.as_deref().is_some_and(|node| {
                session.proxy_fingerprints.contains_key(node)
                    && session.proxy_fingerprints.get(node) == built.proxy_fingerprints.get(node)
            });
        let plan_mode = match &cleanup {
            ReloadCleanup::None => ReloadPlanMode::None,
            ReloadCleanup::PrimaryOutlet => ReloadPlanMode::PrimaryOutlet,
            ReloadCleanup::PrimaryOutletIfChanged => {
                if primary_unchanged {
                    ReloadPlanMode::None
                } else {
                    ReloadPlanMode::PrimaryOutlet
                }
            }
            ReloadCleanup::AiOutlet => ReloadPlanMode::AiOutlet {
                enabling_from_shared: session.ai_group.is_none() && built.ai_group.is_some(),
            },
            ReloadCleanup::AiOutletIfChanged => {
                if ai_unchanged {
                    ReloadPlanMode::None
                } else {
                    ReloadPlanMode::AiOutlet {
                        enabling_from_shared: session.ai_group.is_none()
                            && built.ai_group.is_some(),
                    }
                }
            }
            ReloadCleanup::OutletsIfChanged => match (primary_unchanged, ai_unchanged) {
                (true, true) => ReloadPlanMode::None,
                (false, false) => ReloadPlanMode::Proxied,
                (false, true) => ReloadPlanMode::PrimaryOutlet,
                (true, false) => ReloadPlanMode::AiOutlet {
                    enabling_from_shared: session.ai_group.is_none() && built.ai_group.is_some(),
                },
            },
            ReloadCleanup::Proxied => ReloadPlanMode::Proxied,
            ReloadCleanup::NonLan => ReloadPlanMode::NonLan,
            ReloadCleanup::NonLoopbackMixed => ReloadPlanMode::NonLoopbackMixed,
            ReloadCleanup::Mode(mode) => ReloadPlanMode::Mode(*mode),
            ReloadCleanup::UserRule(rule) => ReloadPlanMode::UserRule(rule),
        };
        let plan = ReloadCleanupPlan {
            mode: plan_mode,
            valid_groups: &built.proxy_group_names,
            preserve_ai_group: ai_unchanged
                .then_some(session.ai_group.as_deref())
                .flatten(),
            ai_domains: &built.ai_domains,
            user_rules: &settings.user_rules,
        };
        let prior = connection_snapshot(&self.http, &session, Cleanup::Reload(plan)).await;
        let url = format!("http://{}/configs?force=true", session.controller_addr);
        if !self.operation_is_current(operation) {
            return Err("连接已更换".into());
        }
        self.http
            .put(url)
            .bearer_auth(&session.controller_secret)
            .json(&serde_json::json!({"payload": built.yaml}))
            .timeout(Duration::from_secs(25))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| "内核热重载配置失败".to_string())?;
        if !self.operation_is_current(operation) {
            return Err("连接已更换".into());
        }
        if !session.config_path.as_os_str().is_empty() {
            let _ = crate::config::atomic_write(&session.config_path, built.yaml.as_bytes());
        }
        session.mode = settings.mode;
        session.primary_group = built.primary_group;
        session.ai_group = built.ai_group;
        session.ai_node_map = built.ai_node_map;
        session.active_primary_node = effective_node.clone();
        session.active_ai_node = built.ai_initial_node.clone();
        session.proxy_fingerprints = built.proxy_fingerprints;
        if let Some(node) = effective_node.as_deref() {
            self.sync_initial_node(&session, node).await?;
        }
        if let Some(ai_node) = built.ai_initial_node.as_deref() {
            self.sync_initial_ai_node(&session, ai_node).await?;
        }
        if let Some(active) = self.inner.lock().await.session.as_mut() {
            active.mode = session.mode;
            active.primary_group = session.primary_group.clone();
            active.ai_group = session.ai_group.clone();
            active.ai_node_map = session.ai_node_map.clone();
            active.active_primary_node = session.active_primary_node.clone();
            active.active_ai_node = session.active_ai_node.clone();
            active.proxy_fingerprints = session.proxy_fingerprints.clone();
        }
        #[cfg(target_os = "android")]
        self.publish_android_state(
            ANDROID_STATE_CONNECTED,
            Some(session.core_version.clone()),
            effective_node,
        );
        let _ = self.flush_core_dns(&session).await;
        flush_windows_dns_cache();
        if !prior.is_empty() {
            let _ = tokio::time::timeout(
                Duration::from_millis(1200),
                close_connections(
                    &self.http,
                    &session.controller_addr,
                    &session.controller_secret,
                    prior,
                ),
            )
            .await;
        }
        Ok(())
    }

    /// Closes ALL active connections via `DELETE /connections` without tearing down TUN.
    pub async fn close_all_connections(&self) -> Result<(), String> {
        let sess = self.active_session().await.ok_or("当前未连接")?;
        let url = format!("http://{}/connections", sess.controller_addr);
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(&sess.controller_secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .map_err(|e| format!("断开全部连接失败: {e}"))?;
        if resp.status().is_success() {
            let _ = self.flush_core_dns(&sess).await;
            Ok(())
        } else {
            Err(format!("内核拒绝断开全部连接 (HTTP {})", resp.status()))
        }
    }

    /// Closes a single active connection by ID via `DELETE /connections/{id}`.
    pub async fn close_connection(&self, id: &str) -> Result<(), String> {
        let sess = self.active_session().await.ok_or("当前未连接")?;
        let enc = urlencoding_path_segment(id);
        let url = format!("http://{}/connections/{enc}", sess.controller_addr);
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(&sess.controller_secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .map_err(|e| format!("关闭连接失败: {e}"))?;
        if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(format!("关闭连接失败 (HTTP {})", resp.status().as_u16()))
        }
    }

    /// Return every result, including an all-failed round. The caller owns
    /// per-outlet history and ranks only the freshly confirmed candidates.
    pub async fn probe_failover_nodes(
        &self,
        operation: u64,
        candidates: &[String],
    ) -> Option<Vec<(String, DelayResult)>> {
        if candidates.is_empty() {
            return None;
        }
        let sess = self.active_session().await?;
        if !self.operation_is_current(operation) {
            return None;
        }
        let subset: Vec<String> = candidates.iter().take(12).cloned().collect();
        let addr = sess.controller_addr.clone();
        let secret = sess.controller_secret.clone();
        let mut results: Vec<(String, DelayResult)> = stream::iter(subset.clone())
            .map(|name| {
                let http = self.http.clone();
                let addr = addr.clone();
                let secret = secret.clone();
                async move {
                    let delay = probe_delay(&http, &addr, &secret, &name, PRIMARY_TARGET, 2600, 3200).await;
                    (name, delay)
                }
            })
            .buffer_unordered(12)
            .collect()
            .await;
        if !self.operation_is_current(operation) {
            return None;
        }
        if !results.iter().any(|(_, res)| res.is_ok()) {
            // Primary target may be blocked/throttled; retry once against ALTERNATE_TARGET before giving up.
            results = stream::iter(subset)
                .map(|name| {
                    let http = self.http.clone();
                    let addr = addr.clone();
                    let secret = secret.clone();
                    async move {
                        let delay =
                            probe_delay(&http, &addr, &secret, &name, ALTERNATE_TARGET, 2600, 3200).await;
                        (name, delay)
                    }
                })
                .buffer_unordered(12)
                .collect()
                .await;
            if !self.operation_is_current(operation) {
                return None;
            }
        }
        Some(results)
    }

    /// Probes up to 12 candidate AI display node names (mapped to runtime names via `ai_node_map`)
    /// concurrently on the live controller for independent AI outlet failover without touching daily traffic.
    pub async fn probe_ai_failover_nodes(
        &self,
        operation: u64,
        display_candidates: &[String],
        us_only: bool,
    ) -> Option<Vec<(String, DelayResult)>> {
        if display_candidates.is_empty() {
            return None;
        }
        let sess = self.active_session().await?;
        if !self.operation_is_current(operation) || sess.ai_group.is_none() {
            return None;
        }
        let pairs: Vec<(String, String)> = display_candidates
            .iter()
            .filter_map(|disp| {
                sess.ai_node_map
                    .get(disp)
                    .map(|rt| (disp.clone(), rt.clone()))
            })
            .take(12)
            .collect();
        if pairs.is_empty() {
            return None;
        }
        let addr = sess.controller_addr.clone();
        let secret = sess.controller_secret.clone();
        if us_only {
            // A failed region check is not a latency failure for unrelated services.
            // Return only confirmed candidates. Each real dial is verified independently.
            let verified = stream::iter(pairs)
                .map(|(display, runtime)| {
                    let url = format!("http://{addr}/proxies/{}/orbsi-us", urlencoding_path_segment(&runtime));
                    let request = self.http.get(url).bearer_auth(&secret).timeout(Duration::from_secs(5));
                    async move {
                        let start = Instant::now();
                        let reply = request.send().await.ok()?;
                        (reply.status() == reqwest::StatusCode::NO_CONTENT)
                            .then(|| (display, Ok(start.elapsed().as_millis().max(1) as u32)))
                    }
                })
                .buffer_unordered(12)
                .filter_map(async |v| v)
                .collect()
                .await;
            return self.operation_is_current(operation).then_some(verified);
        }
        let mut results: Vec<(String, DelayResult)> = stream::iter(pairs.clone())
            .map(|(disp, rt)| {
                let http = self.http.clone();
                let addr = addr.clone();
                let secret = secret.clone();
                async move {
                    let delay =
                        probe_delay(&http, &addr, &secret, &rt, PRIMARY_TARGET, 2600, 3200).await;
                    (disp, delay)
                }
            })
            .buffer_unordered(12)
            .collect()
            .await;
        if !self.operation_is_current(operation) {
            return None;
        }
        if !results.iter().any(|(_, res)| res.is_ok()) {
            results = stream::iter(pairs)
                .map(|(disp, rt)| {
                    let http = self.http.clone();
                    let addr = addr.clone();
                    let secret = secret.clone();
                    async move {
                        let delay =
                            probe_delay(&http, &addr, &secret, &rt, ALTERNATE_TARGET, 2600, 3200)
                                .await;
                        (disp, delay)
                    }
                })
                .buffer_unordered(12)
                .collect()
                .await;
            if !self.operation_is_current(operation) {
                return None;
            }
        }
        Some(results)
    }

    /// Compare the same connection IDs across two samples. Outlet-specific
    /// failures must not be masked by a healthy stream on the other outlet.
    pub async fn has_advancing_proxy_flow(&self, operation: u64, scope: ProxyFlowScope) -> bool {
        let Some(sess) = self.active_session().await else {
            return false;
        };
        if !self.operation_is_current(operation) {
            return false;
        }
        let snapshot_bytes = || async {
            let url = format!("http://{}/connections", sess.controller_addr);
            let Ok(resp) = self
                .http
                .get(&url)
                .bearer_auth(&sess.controller_secret)
                .timeout(Duration::from_millis(900))
                .send()
                .await
            else {
                return None;
            };
            let Ok(body) = resp.json::<MihomoConnectionsResp>().await else {
                return None;
            };
            let mut totals: HashMap<String, u64> = HashMap::new();
            for c in body.connections.unwrap_or_default() {
                let Some(chains) = c.chains.as_deref() else {
                    continue;
                };
                if chains
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case("DIRECT") || n.eq_ignore_ascii_case("REJECT"))
                {
                    continue;
                }
                if !matches!(scope, ProxyFlowScope::Both) {
                    let on_ai = sess
                        .ai_group
                        .as_deref()
                        .is_some_and(|ai| chains.iter().any(|n| n == ai));
                    if matches!(scope, ProxyFlowScope::Ai) != on_ai {
                        continue;
                    }
                }
                if !c.id.is_empty() {
                    totals.insert(c.id, c.upload.saturating_add(c.download));
                }
            }
            Some(totals)
        };
        let Some(first) = snapshot_bytes().await else {
            return false;
        };
        if first.is_empty() {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(750)).await;
        if !self.operation_is_current(operation) {
            return false;
        }
        let Some(second) = snapshot_bytes().await else {
            return false;
        };
        self.operation_is_current(operation)
            && second
                .into_iter()
                .any(|(id, bytes)| first.get(&id).is_some_and(|&prev| bytes > prev))
    }

    /// Tests a single dedicated AI node against the live controller (mapping display name -> runtime name).
    pub async fn test_single_ai_node_delay(&self, operation: u64, display_name: &str) -> DelayResult {
        let sess = self.active_session().await.ok_or(DelayError::Failed)?;
        if !self.operation_is_current(operation) {
            return Err(DelayError::Failed);
        }
        let runtime_name = sess
            .ai_node_map
            .get(display_name)
            .map(String::as_str)
            .unwrap_or(display_name);
        self.test_single_node_delay(operation, runtime_name).await
    }

    /// On-demand exit IP & AI reachability verification via Cloudflare edge `/cdn-cgi/trace`:
    /// - `cloudflare.com/cdn-cgi/trace` travels through the daily `PROXY` outlet.
    /// - `claude.ai/cdn-cgi/trace` travels through the `AI` outlet (`Orbsi-AI` or `PROXY`).
    ///
    /// Never runs automatically; only invoked when explicitly requested by the user.
    pub async fn verify_outlets(&self, claude_us_only: bool) -> OutletVerification {
        let client = reqwest::Client::builder()
            .no_proxy()
            .user_agent("Orbsi-OutletCheck/1.0")
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(6))
            .build();
        let Ok(client) = client else {
            let err = "初始化检测客户端失败".to_string();
            return OutletVerification {
                daily: Err(err.clone()),
                ai: Err(err),
            };
        };
        let (daily, ai) = tokio::join!(
            fetch_cf_trace(&client, "https://www.cloudflare.com/cdn-cgi/trace"),
            async {
                if claude_us_only {
                    // Orbsi itself may be outside the VPN (especially on Android).
                    Err("出口保护已开启，跳过主动访问，连接时由内核核验".into())
                } else {
                    fetch_cf_trace(&client, "https://claude.ai/cdn-cgi/trace").await
                }
            },
        );
        OutletVerification { daily, ai }
    }

    /// Live-switches Mihomo mode (`rule` / `global` / `direct`) without dropping TUN.
    pub async fn set_mode(&self, mode: ProxyMode) -> Result<(), String> {
        let _guard = self.lifecycle.lock().await;
        let Some(sess) = self.active_session().await else {
            return Ok(());
        };
        // A mode PATCH only affects new connections. Snapshot before the PATCH
        // so that cleanup can never close a fresh connection on the new route.
        let prior = connection_snapshot(&self.http, &sess, Cleanup::Mode(mode)).await;
        let url = format!("http://{}/configs", sess.controller_addr);
        let resp = self
            .http
            .patch(&url)
            .bearer_auth(&sess.controller_secret)
            .json(&serde_json::json!({ "mode": mode.as_mihomo_str() }))
            .send()
            .await
            .map_err(|e| format!("切换代理模式失败: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("内核拒绝切换模式 (HTTP {})", resp.status()));
        }
        if let Some(active) = self.inner.lock().await.session.as_mut() {
            active.mode = mode;
        }
        // Flush core + OS DNS caches BEFORE closing prior connections so immediate browser
        // reconnects never resolve stale DNS entries from the previous mode.
        let _ = self.flush_core_dns(&sess).await;
        flush_windows_dns_cache();
        if !prior.is_empty() {
            let _ = tokio::time::timeout(
                Duration::from_millis(1200),
                close_connections(
                    &self.http,
                    &sess.controller_addr,
                    &sess.controller_secret,
                    prior,
                ),
            )
            .await;
        }
        Ok(())
    }

    /// Aligns `primary_group` and `GLOBAL` right after fresh TUN startup or hot-reload
    /// without closing in-flight connections (unlike mid-session `select_node`).
    async fn sync_initial_node(&self, sess: &ActiveSession, node_name: &str) -> Result<(), String> {
        let encoded_group = urlencoding_path_segment(&sess.primary_group);
        let url = format!("http://{}/proxies/{encoded_group}", sess.controller_addr);
        let primary_ok = self
            .http
            .put(&url)
            .bearer_auth(&sess.controller_secret)
            .json(&serde_json::json!({ "name": node_name }))
            .timeout(Duration::from_millis(1500))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        if !primary_ok {
            return Err("同步默认节点失败".to_string());
        }

        if sess.primary_group != "GLOBAL" {
            let global_url = format!("http://{}/proxies/GLOBAL", sess.controller_addr);
            let _ = self
                .http
                .put(&global_url)
                .bearer_auth(&sess.controller_secret)
                .json(&serde_json::json!({ "name": node_name }))
                .timeout(Duration::from_millis(1500))
                .send()
                .await;
        }
        Ok(())
    }

    async fn sync_initial_ai_node(
        &self,
        sess: &ActiveSession,
        runtime_node: &str,
    ) -> Result<(), String> {
        let Some(ref ai_group) = sess.ai_group else {
            return Ok(());
        };
        let encoded_group = urlencoding_path_segment(ai_group);
        let url = format!("http://{}/proxies/{encoded_group}", sess.controller_addr);
        let ok = self
            .http
            .put(&url)
            .bearer_auth(&sess.controller_secret)
            .json(&serde_json::json!({ "name": runtime_node }))
            .timeout(Duration::from_millis(1500))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        if !ok {
            return Err("同步 AI 专线节点失败".to_string());
        }
        Ok(())
    }

    /// Live-switches the dedicated AI outlet group (`Orbsi-AI`) without touching daily
    /// `primary_group`, `GLOBAL`, or in-flight daily connections.
    pub async fn select_ai_node(
        &self,
        operation: u64,
        previous: &str,
        node_name: &str,
    ) -> Result<(), String> {
        if previous == node_name {
            return Ok(());
        }
        let _guard = self.lifecycle.lock().await;
        let sess = self.active_session().await.ok_or("连接已结束")?;
        if !self.operation_is_current(operation) {
            return Err("连接已更换".into());
        }
        let ai_group = sess
            .ai_group
            .as_deref()
            .ok_or_else(|| "当前连接未启用独立 AI 专线组，请重新连接".to_string())?;
        let runtime_prev = sess
            .ai_node_map
            .get(previous)
            .map(String::as_str)
            .unwrap_or(previous);
        let runtime_next = sess
            .ai_node_map
            .get(node_name)
            .map(String::as_str)
            .ok_or_else(|| "目标 AI 节点未加载到当前连接，请重新连接".to_string())?;

        let prior = connection_snapshot(
            &self.http, &sess, Cleanup::Selector { node: runtime_prev, groups: &[ai_group] },
        ).await;
        if !self.operation_is_current(operation) {
            return Err("连接已更换".into());
        }
        let url = format!(
            "http://{}/proxies/{}",
            sess.controller_addr,
            urlencoding_path_segment(ai_group)
        );
        let put = |target: &str| {
            self.http
                .put(&url)
                .bearer_auth(&sess.controller_secret)
                .json(&serde_json::json!({ "name": target }))
                .timeout(Duration::from_millis(1200))
                .send()
        };
        match put(runtime_next).await {
            Ok(resp) if resp.status().is_success() => {}
            Ok(_) => return Err("内核拒绝切换 AI 节点，请重试".into()),
            Err(_) => {
                if !put(runtime_prev).await.is_ok_and(|r| r.status().is_success()) {
                    return Err("AI 节点状态未能同步，请重新连接".into());
                }
                return Err("切换 AI 节点失败，已恢复原 AI 节点".into());
            }
        }
        if let Some(active) = self.inner.lock().await.session.as_mut() {
            active.active_ai_node = Some(runtime_next.to_string());
        }
        // Flush core + OS DNS BEFORE retiring old AI sockets so browsers reconnecting in ~10ms
        // resolve DNS through the new AI node region instead of reusing stale GeoDNS cache.
        let _ = self.flush_core_dns(&sess).await;
        flush_windows_dns_cache();
        if !prior.is_empty() {
            let _ = tokio::time::timeout(
                Duration::from_millis(1200),
                close_connections(
                    &self.http,
                    &sess.controller_addr,
                    &sess.controller_secret,
                    prior,
                ),
            )
            .await;
        }
        // Sweep any straggler opened on `runtime_prev` during the brief PUT window (never touches `runtime_next`).
        let stragglers = connection_snapshot(
            &self.http,
            &sess,
            Cleanup::Selector {
                node: runtime_prev,
                groups: &[ai_group],
            },
        )
        .await;
        if !stragglers.is_empty() {
            let _ = tokio::time::timeout(
                Duration::from_millis(800),
                close_connections(
                    &self.http,
                    &sess.controller_addr,
                    &sess.controller_secret,
                    stragglers,
                ),
            )
            .await;
        }
        Ok(())
    }

    /// Apply both selectors to the same session. Capture old IDs before either PUT so a
    /// delayed cleanup can never terminate a connection just established on the new node.
    pub async fn select_node(
        &self, operation: u64, previous: &str, node_name: &str,
    ) -> Result<(), String> {
        if previous == node_name { return Ok(()); }
        let _guard = self.lifecycle.lock().await;
        let sess = self.active_session().await.ok_or("连接已结束")?;
        if !self.operation_is_current(operation) { return Err("连接已更换".into()); }
        let prior = connection_snapshot(
            &self.http, &sess,
            Cleanup::Selector { node: previous, groups: &[&sess.primary_group, "GLOBAL"] },
        ).await;
        if !self.operation_is_current(operation) { return Err("连接已更换".into()); }
        let put = |group: &str, name: &str| {
            let url = format!("http://{}/proxies/{}", sess.controller_addr, urlencoding_path_segment(group));
            self.http.put(url).bearer_auth(&sess.controller_secret)
                .json(&serde_json::json!({ "name": name }))
                .timeout(Duration::from_millis(1200)).send()
        };
        let primary = &sess.primary_group;
        match put(primary, node_name).await {
            Ok(response) if response.status().is_success() => {}
            Ok(_) => return Err("内核拒绝切换节点，请重试".into()),
            Err(_) => {
                // An HTTP timeout can still leave a committed selection in the controller.
                if !put(primary, previous).await.is_ok_and(|r| r.status().is_success()) {
                    return Err("节点状态未能同步，请重新连接".into());
                }
                return Err("切换节点失败，已恢复原节点".into());
            }
        }
        if primary != "GLOBAL" && !put("GLOBAL", node_name).await.is_ok_and(|r| r.status().is_success()) {
            let (a, b) = tokio::join!(put(primary, previous), put("GLOBAL", previous));
            if ![a, b].into_iter().all(|v| v.is_ok_and(|r| r.status().is_success())) {
                return Err("节点状态未能同步，请重新连接".into());
            }
            return Err("全局节点切换失败，已恢复原节点".into());
        }
        if let Some(active) = self.inner.lock().await.session.as_mut() {
            active.active_primary_node = Some(node_name.to_string());
        }
        #[cfg(target_os = "android")]
        self.publish_android_state(
            ANDROID_STATE_CONNECTED,
            Some(sess.core_version.clone()),
            Some(node_name.to_string()),
        );
        // Flush core + OS DNS BEFORE closing old sockets so immediate reconnects resolve via the new node.
        let _ = self.flush_core_dns(&sess).await;
        flush_windows_dns_cache();
        if !prior.is_empty() {
            let _ = tokio::time::timeout(
                Duration::from_millis(1200),
                close_connections(
                    &self.http,
                    &sess.controller_addr,
                    &sess.controller_secret,
                    prior,
                ),
            )
            .await;
        }
        // Sweep any straggler opened on `previous` during the brief PUT window (never touches `node_name`).
        let stragglers = connection_snapshot(
            &self.http,
            &sess,
            Cleanup::Selector {
                node: previous,
                groups: &[&sess.primary_group, "GLOBAL"],
            },
        )
        .await;
        if !stragglers.is_empty() {
            let _ = tokio::time::timeout(
                Duration::from_millis(800),
                close_connections(
                    &self.http,
                    &sess.controller_addr,
                    &sess.controller_secret,
                    stragglers,
                ),
            )
            .await;
        }
        let http = self.http.clone();
        tokio::spawn(async move {
            refresh_empty_rule_providers(&http, &sess.controller_addr, &sess.controller_secret)
                .await;
        });
        Ok(())
    }

    /// Tests latency for all nodes.
    /// If TUN is already running, uses the live controller; otherwise spins up a short-lived,
    /// non-TUN localhost Mihomo instance (no admin needed!) so users can test latency before connecting.
    pub async fn test_nodes_delay(
        &self,
        raw_profile_yaml: &str,
        settings: &AppSettings,
        nodes: &[NodeItem],
        use_live_session: bool,
        progress: impl FnMut(Vec<(usize, DelayResult)>) + Send,
    ) -> Result<(), String> {
        if nodes.is_empty() {
            return Ok(());
        }

        // Start with the user's selection even if it is the last item in a large list.
        let first = settings.selected_node.as_deref()
            .and_then(|selected| nodes.iter().position(|node| node.name == selected))
            .unwrap_or(0);
        if use_live_session && let Some(sess) = self.active_session().await {
            return {
                let _: () = self
                .measure_delays_against(&sess.controller_addr, &sess.controller_secret, nodes, first, progress)
                .await;
                Ok(())
            };
        }

        // Give overlapping generations separate files while the cancelled child exits.
        let core = locate_backend(&self.paths, settings.use_mihomo)?;
        let port = pick_ephemeral_port()?;
        let addr = format!("127.0.0.1:{port}");
        let secret = generate_secret()?;
        let home = tempfile::Builder::new().prefix("probe-").tempdir_in(&self.paths.runtime_dir)
            .map_err(|e| format!("创建测速目录失败: {e}"))?;
        let probe_dir = home.path();
        let cfg_path = probe_dir.join("config.yaml");
        let log_path = probe_dir.join("probe.log");

        let built = build_runtime_config(
            raw_profile_yaml,
            &RuntimeConfigOptions {
                controller_addr: addr.clone(),
                controller_secret: secret.clone(),
                mode: ProxyMode::Rule,
                override_dns: settings.override_dns,
                ipv6: settings.ipv6,
                tun_enable: false,
                selected_node: None,
                global_rules_yaml: None,
                ai_outlet: None,
            },
        )?;
        crate::config::atomic_write(&cfg_path, built.yaml.as_bytes())
            .map_err(|e| format!("写入测速配置失败: {e}"))?;

        let log_guard = create_session_log(&log_path)?;
        let (child, _job) = spawn_core_direct(&core.path, probe_dir, &cfg_path, &log_path, #[cfg(target_os = "android")] None)?;
        let _child = ProbeChild(child);
        self.wait_controller_ready(None, &addr, &secret, settings.use_mihomo, Duration::from_secs(6)).await
            .map_err(|_| "启动临时测速内核失败".to_owned())?;
        tokio::select! {
            _ = self.measure_delays_against(&addr, &secret, nodes, first, progress) => Ok(()),
            _ = maintain_log(&log_guard) => unreachable!(),
        }
    }

    /// Tests latency for nodes belonging to the dedicated AI subscription.
    /// Reuses the live Mihomo session via `ai_node_map` when loaded; otherwise runs an isolated
    /// non-TUN localhost probe on `ai_raw_yaml`.
    pub async fn test_ai_nodes_delay(
        &self,
        ai_raw_yaml: &str,
        settings: &AppSettings,
        nodes: &[NodeItem],
        use_live_session: bool,
        progress: impl FnMut(Vec<(usize, DelayResult)>) + Send,
    ) -> Result<(), String> {
        if nodes.is_empty() {
            return Ok(());
        }
        let first = settings
            .ai_selected_node
            .as_deref()
            .and_then(|sel| nodes.iter().position(|n| n.name == sel))
            .unwrap_or(0);
        if use_live_session
            && let Some(sess) = self.active_session().await
            && sess.ai_group.is_some()
            && nodes.iter().all(|n| sess.ai_node_map.contains_key(&n.name))
        {
            let mapped: Vec<NodeItem> = nodes
                .iter()
                .map(|n| {
                    let mut c = n.clone();
                    if let Some(rt) = sess.ai_node_map.get(&n.name) {
                        c.name = rt.clone();
                    }
                    c
                })
                .collect();
            self.measure_delays_against(
                &sess.controller_addr,
                &sess.controller_secret,
                &mapped,
                first,
                progress,
            )
            .await;
            return Ok(());
        }
        self.test_nodes_delay(ai_raw_yaml, settings, nodes, false, progress)
            .await
    }

    async fn measure_delays_against(
        &self, addr: &str, secret: &str, nodes: &[NodeItem],
        first: usize, mut progress: impl FnMut(Vec<(usize, DelayResult)>),
    ) {
        // A large offline subscription must not cost a second full pass. Reserve a
        // single wave or 5% of the batch, whichever is larger, for transient timeouts.
        let budget = std::sync::atomic::AtomicUsize::new(nodes.len().div_ceil(20).max(MAX_DELAY_PROBES));
        // If the first endpoint is down for the whole batch, avoid declaring the
        // remaining nodes dead after the retry budget has been consumed.
        let primary_ok = AtomicBool::new(false);
        let alternate_ok = AtomicBool::new(false);
        let order = (0..nodes.len()).map(|i| match i {
            0 => first,
            i if i <= first => i - 1,
            _ => i,
        });
        let mut pending = stream::iter(order).map(|index| {
            let node = &nodes[index];
            let (budget, primary_ok, alternate_ok) = (&budget, &primary_ok, &alternate_ok);
            async move {
                let probe = |target| probe_delay(&self.http, addr, secret, &node.name, target, 4500, 5300);
                let alternate_first = alternate_ok.load(Ordering::Relaxed) && !primary_ok.load(Ordering::Relaxed);
                let (target, fallback, first_ok, second_ok) = if alternate_first {
                    (ALTERNATE_TARGET, PRIMARY_TARGET, alternate_ok, primary_ok)
                } else {
                    (PRIMARY_TARGET, ALTERNATE_TARGET, primary_ok, alternate_ok)
                };
                let mut delay = probe(target).await;
                if delay.is_ok() {
                    first_ok.store(true, Ordering::Relaxed);
                } else if delay == Err(DelayError::TimedOut) &&
                    budget.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)).is_ok() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    delay = probe(fallback).await;
                    if delay.is_ok() {
                        second_ok.store(true, Ordering::Relaxed);
                    }
                }
                (index, delay)
            }
        }).buffer_unordered(MAX_DELAY_PROBES);
        let mut chunk = Vec::new();
        let mut next = tokio::time::Instant::now();
        loop {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(next), if !chunk.is_empty() => {
                    progress(std::mem::take(&mut chunk));
                    next = tokio::time::Instant::now() + Duration::from_millis(400);
                }
                result = pending.next() => match result {
                    Some(item) => chunk.push(item),
                    None => break,
                }
            }
        }
        if !chunk.is_empty() { progress(chunk); }
    }

    /// Confirms single-node probe failures (both timeouts and transient 503/target errors) once
    /// against `ALTERNATE_TARGET`, and never retargets the retry to a replacement session.
    pub async fn test_single_node_delay(&self, operation: u64, node_name: &str) -> DelayResult {
        let sess = self.active_session().await.ok_or(DelayError::Failed)?;
        if !self.operation_is_current(operation) { return Err(DelayError::Failed); }
        let probe = |target| probe_delay(&self.http, &sess.controller_addr, &sess.controller_secret, node_name, target, 5000, 5800);
        let delay = probe(PRIMARY_TARGET).await;
        if delay.is_ok() { return delay; }
        tokio::time::sleep(Duration::from_millis(500)).await;
        if !self.operation_is_current(operation) { return delay; }
        probe(ALTERNATE_TARGET).await
    }

    /// Reads the latest live traffic sample (`up`, `down` bytes/s) from the session's single
    /// persistent `/traffic` stream (zero per-second TCP handshakes or `TIME_WAIT` sockets).
    pub async fn read_one_traffic_sample(&self) -> Option<TrafficSample> {
        let shared = { self.inner.lock().await.traffic_shared.clone() }?;
        if !shared.is_fresh(4500) {
            return None;
        }
        Some(TrafficSample {
            claude_blocked: shared.claude_blocked.load(Ordering::Relaxed),
            up_bytes_per_sec: shared.up_bps.load(Ordering::Relaxed),
            down_bytes_per_sec: shared.down_bps.load(Ordering::Relaxed),
        })
    }

    /// Checks whether the active Mihomo controller is still alive.
    pub async fn is_core_alive(&self) -> bool {
        let Some(sess) = self.active_session().await else {
            return false;
        };
        let url = format!("http://{}/version", sess.controller_addr);
        self.http
            .get(&url)
            .bearer_auth(&sess.controller_secret)
            .timeout(Duration::from_millis(1200))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }

    async fn tun_enabled(&self, addr: &str, secret: &str) -> Option<bool> {
        self.http.get(format!("http://{addr}/configs"))
            .bearer_auth(secret)
            .timeout(Duration::from_millis(900))
            .send().await.ok()?.error_for_status().ok()?
            .json::<MihomoConfigStatusResp>().await.ok()?.tun?.enable
    }

    /// Read only local signals. No internet request is made by polling or by exporting a ZIP.
    #[cfg(not(target_os = "android"))]
    pub async fn network_health(&self, offset: u64) -> Option<(Health, u64)> {
        let (sess, log_shared) = {
            let guard = self.inner.lock().await;
            (guard.session.clone()?, guard.log_shared.clone())
        };
        let tun_enabled = self.tun_enabled(&sess.controller_addr, &sess.controller_secret).await;
        let traffic_fresh = self.read_one_traffic_sample().await.is_some();
        let (log, next) = if let Some((counts, next_seq)) = log_shared
            .as_ref()
            .and_then(|s| s.sample_errors(offset, sess.ai_group.as_deref()))
        {
            (Some(counts), next_seq)
        } else {
            sample_log(&sess.log_path, offset)
                .map_or((None, offset), |(log, next)| (Some(log), next))
        };
        Some((Health {
            physical_up: has_operational_physical_nic(),
            adapter_up: is_tun_adapter_up("Orbsi"),
            tun_enabled, traffic_fresh, log,
        }, next))
    }

    #[cfg(not(target_os = "android"))]
    pub async fn diagnostic_snapshot(&self, settings: &AppSettings) -> Snapshot {
        let state = self.network_health(0).await.map(|(state, _)| state);
        Snapshot::new(settings, state)
    }

    // Keep fake-IP mappings alive. Existing sockets and cached fake addresses still need them.
    async fn flush_core_dns(&self, sess: &ActiveSession) -> bool {
        self.http.post(format!("http://{}/cache/dns/flush", sess.controller_addr))
            .bearer_auth(&sess.controller_secret)
            .timeout(Duration::from_secs(1))
            .send().await.is_ok_and(|r| r.status().is_success())
    }

    #[cfg(not(target_os = "android"))]
    pub async fn flush_session_dns(&self, operation: u64) -> bool {
        let Some(sess) = self.active_session().await else { return false };
        if !self.operation_is_current(operation) { return false; }
        flush_windows_dns_cache();
        self.flush_core_dns(&sess).await
    }

    /// Advance the shared pool generation without deleting live controller flows.
    pub async fn reset_transport_pools(&self, operation: u64) -> bool {
        let Some(sess) = self.active_session().await else { return false };
        if !self.operation_is_current(operation) { return false; }
        self.http.post(format!("http://{}/cache/transport/reset", sess.controller_addr))
            .bearer_auth(&sess.controller_secret)
            .timeout(Duration::from_secs(1))
            .send().await.is_ok_and(|r| r.status() == reqwest::StatusCode::NO_CONTENT)
    }

    /// Interface notifications can come from unrelated adapters. Mihomo owns socket
    /// lifetimes. Never infer a dead connection from a route event or idle byte counters.
    pub async fn on_network_changed(&self, operation: u64) -> (bool, bool) {
        let Some(sess) = self.active_session().await else { return (false, false) };
        if !self.operation_is_current(operation) { return (false, false); }
        let reset = self.reset_transport_pools(operation).await;
        if !self.operation_is_current(operation) { return (false, false); }
        let flushed = self.flush_core_dns(&sess).await;
        if !self.operation_is_current(operation) { return (false, false); }
        flush_windows_dns_cache();
        let http = self.http.clone();
        tokio::spawn(async move {
            refresh_empty_rule_providers(&http, &sess.controller_addr, &sess.controller_secret)
                .await;
        });
        (reset, flushed)
    }

    /// Only act on the session that was active when the sleep gap was observed.
    pub async fn recover_after_wake(&self, operation: u64) -> bool {
        let started = tokio::time::Instant::now();
        while !has_operational_physical_nic() && started.elapsed() < Duration::from_secs(6) {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;

        let Some(sess) = self.active_session().await else {
            return false;
        };
        if !self.operation_is_current(operation)
            || self.tun_enabled(&sess.controller_addr, &sess.controller_secret).await != Some(true)
            || !is_tun_adapter_up("Orbsi") {
            return false;
        }
        // Do not invalidate live streams, even after a long sleep.
        let _ = self.reset_transport_pools(operation).await;
        if !self.operation_is_current(operation) { return false; }
        flush_windows_dns_cache();
        self.flush_core_dns(&sess).await;
        true
    }

    async fn wait_controller_ready(
        &self,
        operation: Option<u64>,
        addr: &str,
        secret: &str,
        use_mihomo: bool,
        timeout: Duration,
    ) -> Result<String, String> {
        let deadline = tokio::time::Instant::now() + timeout;
        let url = format!("http://{addr}/version");
        let mut poll_ms = 25u64;
        loop {
            if let Some(op) = operation
                && !self.operation_is_current(op) {
                    return Err("连接请求已取消".to_string());
                }
            if let Ok(resp) = self
                .http
                .get(&url)
                .bearer_auth(secret)
                .timeout(Duration::from_millis(600))
                .send()
                .await
                && resp.status().is_success() {
                    let reply = resp.json::<MihomoVersionResp>().await
                        .map_err(|_| "内核身份响应无效")?;
                    let expected = if use_mihomo { None } else { Some("orbsi-rust") };
                    if reply.engine.as_deref() != expected {
                        return Err("实际运行内核与所选内核不一致，已终止连接".into());
                    }
                    return reply.version.ok_or_else(|| "未收到内核版本".to_string());
                }
            if tokio::time::Instant::now() >= deadline {
                return Err("代理内核启动超时，未能打开控制接口".to_string());
            }
            tokio::time::sleep(Duration::from_millis(poll_ms)).await;
            poll_ms = (poll_ms * 2).min(100);
        }
    }

    async fn wait_tun_ready(
        &self,
        operation: u64,
        addr: &str,
        secret: &str,
        timeout: Duration,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut poll_ms = 30u64;
        loop {
            if !self.operation_is_current(operation) {
                return false;
            }
            if self.tun_enabled(addr, secret).await == Some(true) && is_tun_adapter_up("Orbsi") {
                #[cfg(windows)]
                {
                    // Brief settle beat for Windows NLA to finish activating interface DNS & routes
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(poll_ms)).await;
            poll_ms = (poll_ms * 2).min(80);
        }
    }

    #[cfg(target_os = "macos")]
    async fn ensure_helper_if_needed(
        &self,
        core_exe: &Path,
        allow_uac: bool,
    ) -> Result<Option<u16>, String> {
        let expected_sha = crate::core_binary::MACOS_MIHOMO_SHA256;
        if let Ok(ping) = self.helper_ping(0).await {
            if !helper_ping_needs_upgrade(&ping, expected_sha) {
                return Ok(Some(0));
            }
            if !allow_uac {
                if helper_core_sha_matches(&ping, expected_sha) {
                    return Ok(Some(0));
                }
                return Err("TUN 权限服务内核版本已过期，请打开 Orbsi 完成更新".to_string());
            }
        }
        if is_process_elevated() {
            return Ok(None);
        }
        if !allow_uac {
            return Err("TUN 权限服务未就绪，请打开 Orbsi 手动连接".to_string());
        }
        let helper_exe = locate_helper_exe().ok_or_else(|| {
            "开启 TUN 虚拟网卡需要管理员权限，未找到应用内嵌的 orbsi-helper 服务程序".to_string()
        })?;
        let core_owned = core_exe.to_path_buf();
        tokio::task::spawn_blocking(move || {
            crate::macos::install_helper_via_prompt(&helper_exe, &core_owned)
        })
        .await
        .map_err(|e| format!("等待权限服务安装失败: {e}"))??;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        loop {
            if let Ok(ping) = self.helper_ping(0).await
                && !helper_ping_needs_upgrade(&ping, expected_sha)
            {
                return Ok(Some(0));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("Orbsi TUN 服务安装完成但未能就绪，请重试".to_string());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    #[cfg(windows)]
    async fn ensure_helper_if_needed(
        &self,
        core_exe: &Path,
        allow_uac: bool,
    ) -> Result<Option<u16>, String> {
        let expected_sha = crate::core_binary::WINDOWS_MIHOMO_SHA256;
        // 1. If OrbsiTunHelper service is already running, healthy, and up-to-date -> reuse (0 UAC!)
        if let HelperServiceState::Running { port } = query_helper_state()
            && let Ok(ping) = self.helper_ping(port).await
        {
            if !helper_ping_needs_upgrade(&ping, expected_sha) {
                return Ok(Some(port));
            }
            if !allow_uac {
                if helper_core_sha_matches(&ping, expected_sha) {
                    return Ok(Some(port));
                }
                return Err("TUN 权限服务内核版本已过期，请打开 Orbsi 完成更新".to_string());
            }
        }

        // 2. If user already ran orbsi.exe as Administrator -> direct TUN launch works without UAC
        if is_process_elevated() {
            return Ok(None);
        }

        if !allow_uac {
            return Err("TUN 权限服务未就绪，请打开 Orbsi 手动连接".to_string());
        }

        // 3. Standard non-admin user: trigger one-time UAC install / upgrade of OrbsiTunHelper
        let helper_exe = locate_helper_exe().ok_or_else(|| {
            "开启 TUN 虚拟网卡需要管理员权限，未找到同目录的 orbsi-helper.exe 服务程序".to_string()
        })?;

        let core_owned = core_exe.to_path_buf();
        tokio::task::spawn_blocking(move || crate::win_net::install_helper_via_uac(&helper_exe, &core_owned))
            .await
            .map_err(|e| format!("等待权限服务安装失败: {e}"))??;

        // Wait up to 6 seconds for the newly installed service Named Pipe to become ready
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        loop {
            if let HelperServiceState::Running { port } = query_helper_state()
                && let Ok(ping) = self.helper_ping(port).await
                && !helper_ping_needs_upgrade(&ping, expected_sha)
            {
                return Ok(Some(port));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("Orbsi TUN 服务安装完成但未能就绪，请重试".to_string());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    #[cfg(target_os = "macos")]
    async fn helper_ping(&self, _port: u16) -> Result<HelperPingResponse, String> {
        tokio::task::spawn_blocking(crate::macos::helper_ping)
            .await
            .map_err(|e| format!("检测 TUN 服务线程异常: {e}"))?
    }

    #[cfg(windows)]
    async fn helper_ping(&self, _port: u16) -> Result<HelperPingResponse, String> {
        tokio::task::spawn_blocking(crate::win_net::helper_ping)
            .await
            .map_err(|e| format!("检测 TUN 服务线程异常: {e}"))?
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    async fn helper_ping(&self, _port: u16) -> Result<HelperPingResponse, String> {
        Err("当前平台不使用 TUN 权限服务".to_string())
    }

    #[cfg(target_os = "macos")]
    async fn helper_start(
        &self,
        _port: u16,
        home_dir: &Path,
        config_path: &Path,
        rust_engine: bool,
    ) -> Result<u32, String> {
        let home = home_dir.to_path_buf();
        let cfg = config_path.to_path_buf();
        tokio::task::spawn_blocking(move || crate::macos::helper_start(&home, &cfg, rust_engine))
            .await
            .map_err(|e| format!("请求 TUN 服务启动线程异常: {e}"))?
    }

    #[cfg(windows)]
    async fn helper_start(
        &self,
        _port: u16,
        home_dir: &Path,
        config_path: &Path,
        rust_engine: bool,
    ) -> Result<u32, String> {
        let home = home_dir.to_path_buf();
        let cfg = config_path.to_path_buf();
        tokio::task::spawn_blocking(move || crate::win_net::helper_start(&home, &cfg, rust_engine))
            .await
            .map_err(|e| format!("请求 TUN 服务启动线程异常: {e}"))?
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    async fn helper_start(
        &self,
        _port: u16,
        _home_dir: &Path,
        _config_path: &Path,
        _rust_engine: bool,
    ) -> Result<u32, String> {
        Err("当前平台不使用 TUN 权限服务".to_string())
    }

    /// Flushes Mihomo's DNS cache, Fake-IP pool, and the OS DNS resolver cache on demand.
    pub async fn flush_dns_and_fakeip(&self) -> Result<(), String> {
        let session = self
            .active_session()
            .await
            .ok_or_else(|| "当前未连接，无需刷新内核 DNS 缓存".to_string())?;
        let dns_url = format!("http://{}/cache/dns/flush", session.controller_addr);
        let fakeip_url = format!("http://{}/cache/fakeip/flush", session.controller_addr);
        let _ = self
            .http
            .post(dns_url)
            .bearer_auth(&session.controller_secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await;
        let _ = self
            .http
            .post(fakeip_url)
            .bearer_auth(&session.controller_secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await;
        flush_windows_dns_cache();
        Ok(())
    }

    /// Fetches live active connections from the running Mihomo controller AND merges recent
    /// short-lived / reset / rejected routing traces from the session log (`mihomo.log`), so
    /// transient failures (e.g. a server ACL resetting `objects.githubusercontent.com:443` in
    /// 170ms) and instant `REJECT` hits remain visible in Diagnostics instead of vanishing.
    pub async fn fetch_connections_snapshot(&self, limit: usize) -> Result<Vec<ConnectionTrace>, String> {
        let session = self
            .active_session()
            .await
            .ok_or_else(|| "当前未连接，暂无活动连接记录".to_string())?;
        let url = format!("http://{}/connections", session.controller_addr);
        let resp = self
            .http
            .get(url)
            .bearer_auth(&session.controller_secret)
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .map_err(|e| format!("读取连接列表失败: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("读取连接列表失败: HTTP {}", resp.status().as_u16()));
        }
        let body = resp
            .json::<MihomoConnectionsResp>()
            .await
            .map_err(|e| format!("解析连接列表失败: {e}"))?;
        let active = parse_connection_traces(body.connections.unwrap_or_default(), limit);
        if active.len() >= limit.max(1) {
            return Ok(active);
        }
        let log_shared = { self.inner.lock().await.log_shared.clone() };
        let recent = log_shared
            .as_ref()
            .map(|s| s.recent_traces(limit))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| read_recent_log_traces(&session.log_path, limit));
        Ok(merge_active_and_recent_traces(active, recent, limit))
    }

    /// Produces a strictly sanitized troubleshooting summary safe to paste into GitHub issues.
    /// Never includes subscription URLs, node addresses, credentials, UUIDs or raw headers.
    pub fn build_diagnostic_summary(
        &self,
        settings: &AppSettings,
        active_node: Option<&NodeItem>,
        core_version: Option<&str>,
        connections: &[ConnectionTrace],
    ) -> String {
        format_diagnostic_summary_inner(settings, active_node, core_version, connections)
    }

    #[cfg(target_os = "macos")]
    async fn helper_stop(&self, _port: u16) -> Result<(), String> {
        tokio::task::spawn_blocking(crate::macos::helper_stop)
            .await
            .map_err(|e| format!("停止 TUN 服务线程异常: {e}"))?
    }

    #[cfg(windows)]
    async fn helper_stop(&self, _port: u16) -> Result<(), String> {
        tokio::task::spawn_blocking(crate::win_net::helper_stop)
            .await
            .map_err(|e| format!("停止 TUN 服务线程异常: {e}"))?
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    async fn helper_stop(&self, _port: u16) -> Result<(), String> {
        Ok(())
    }
}

fn scrub_runtime_session_files(config_path: &Path, log_path: &Path) {
    if !config_path.as_os_str().is_empty() {
        let _ = fs::remove_file(config_path);
    }
    if !log_path.as_os_str().is_empty() {
        let _ = OpenOptions::new().write(true).truncate(true).open(log_path);
        let _ = fs::remove_file(log_path);
    }
}

fn stream_backoff_delay(consecutive_failures: u32) -> Duration {
    match consecutive_failures {
        0 | 1 => Duration::from_millis(500),
        2 => Duration::from_secs(1),
        3 => Duration::from_secs(2),
        _ => Duration::from_secs(5),
    }
}

fn path_starts_with_ci(path: &Path, base: &Path) -> bool {
    let p_parts: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let b_parts: Vec<String> = base
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    p_parts.len() >= b_parts.len() && p_parts[..b_parts.len()] == b_parts[..]
}

/// Keeps a single persistent HTTP stream open to Mihomo's `/traffic` endpoint for the whole
/// TUN session, updating atomic speed counters once per second without per-second TCP socket churn.
/// Never exits permanently on transient hiccups or sleep/wake — backs off smoothly up to 5s and
/// self-heals the moment the controller answers again until aborted by session teardown.
fn spawn_persistent_traffic_reader(
    addr: String,
    secret: String,
    shared: Arc<TrafficStreamShared>,
) -> AbortHandle {
    let handle = tokio::spawn(async move {
        let mut consecutive_failures = 0u32;
        loop {
            let connected = tokio::time::timeout(
                Duration::from_millis(1500),
                tokio::net::TcpStream::connect(&addr),
            )
            .await;

            let Ok(Ok(mut stream)) = connected else {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures >= 3 {
                    shared.alive.store(false, Ordering::Release);
                }
                tokio::time::sleep(stream_backoff_delay(consecutive_failures)).await;
                continue;
            };

            let req = format!(
                "GET /traffic HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {secret}\r\nConnection: keep-alive\r\n\r\n"
            );
            if stream.write_all(req.as_bytes()).await.is_err() {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures >= 3 {
                    shared.alive.store(false, Ordering::Release);
                }
                tokio::time::sleep(stream_backoff_delay(consecutive_failures)).await;
                continue;
            }

            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let mut status_ok = false;
            let mut headers_ok = false;
            for idx in 0..32 {
                line.clear();
                match tokio::time::timeout(Duration::from_millis(2000), reader.read_line(&mut line))
                    .await
                {
                    Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                    Ok(Ok(_)) => {
                        if idx == 0 {
                            status_ok = line.starts_with("HTTP/")
                                && line.split_whitespace().nth(1) == Some("200");
                            if !status_ok {
                                break;
                            }
                        }
                        if line == "\r\n" || line == "\n" {
                            headers_ok = status_ok;
                            break;
                        }
                    }
                }
            }
            if !headers_ok {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures >= 3 {
                    shared.alive.store(false, Ordering::Release);
                }
                tokio::time::sleep(stream_backoff_delay(consecutive_failures)).await;
                continue;
            }

            let mut got_frame = false;
            loop {
                line.clear();
                match tokio::time::timeout(Duration::from_millis(3500), reader.read_line(&mut line))
                    .await
                {
                    Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                    Ok(Ok(_)) => {
                        let t = line.trim();
                        if t.starts_with('{')
                            && let Ok(parsed) = serde_json::from_str::<MihomoTrafficResp>(t)
                        {
                            if !got_frame {
                                got_frame = true;
                                consecutive_failures = 0;
                                shared.alive.store(true, Ordering::Release);
                            }
                            shared.claude_blocked.store(parsed.claude_blocked, Ordering::Relaxed);
                            shared.up_bps.store(parsed.up, Ordering::Relaxed);
                            shared.down_bps.store(parsed.down, Ordering::Relaxed);
                            shared.mark_seen();
                        }
                    }
                }
            }
            if !got_frame {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures >= 3 {
                    shared.alive.store(false, Ordering::Release);
                }
                tokio::time::sleep(stream_backoff_delay(consecutive_failures)).await;
            } else {
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
        }
    });
    handle.abort_handle()
}

/// Streams `GET /logs?level=info` from loopback Mihomo into an in-memory ring buffer so diagnostics
/// and recent routing traces stay rich while on-disk `mihomo.log` remains at `warning` (zero
/// visited domains written to disk). Reconnects with capped backoff until session teardown.
fn spawn_persistent_log_reader(
    addr: String,
    secret: String,
    shared: Arc<LogStreamShared>,
) -> AbortHandle {
    let handle = tokio::spawn(async move {
        let mut consecutive_failures = 0u32;
        loop {
            let connected = tokio::time::timeout(
                Duration::from_millis(1500),
                tokio::net::TcpStream::connect(&addr),
            )
            .await;
            let Ok(Ok(mut stream)) = connected else {
                consecutive_failures = consecutive_failures.saturating_add(1);
                tokio::time::sleep(stream_backoff_delay(consecutive_failures)).await;
                continue;
            };
            let req = format!(
                "GET /logs?level=info HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {secret}\r\nConnection: keep-alive\r\n\r\n"
            );
            if stream.write_all(req.as_bytes()).await.is_err() {
                consecutive_failures = consecutive_failures.saturating_add(1);
                tokio::time::sleep(stream_backoff_delay(consecutive_failures)).await;
                continue;
            }
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let mut status_ok = false;
            let mut headers_ok = false;
            for idx in 0..32 {
                line.clear();
                match tokio::time::timeout(Duration::from_millis(2000), reader.read_line(&mut line))
                    .await
                {
                    Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                    Ok(Ok(_)) => {
                        if idx == 0 {
                            status_ok = line.starts_with("HTTP/")
                                && line.split_whitespace().nth(1) == Some("200");
                            if !status_ok {
                                break;
                            }
                        }
                        if line == "\r\n" || line == "\n" {
                            headers_ok = status_ok;
                            break;
                        }
                    }
                }
            }
            if !headers_ok {
                consecutive_failures = consecutive_failures.saturating_add(1);
                tokio::time::sleep(stream_backoff_delay(consecutive_failures)).await;
                continue;
            }
            consecutive_failures = 0;
            shared.connected_once.store(true, Ordering::Release);
            loop {
                line.clear();
                // Idle networks can go many seconds without new connections; keep the stream open.
                match tokio::time::timeout(Duration::from_secs(90), reader.read_line(&mut line))
                    .await
                {
                    Ok(Ok(0)) | Ok(Err(_)) => break,
                    Err(_) => continue,
                    Ok(Ok(_)) => {
                        let t = line.trim();
                        if t.starts_with('{')
                            && let Ok(frame) = serde_json::from_str::<MihomoLogFrame>(t)
                            && !frame.payload.is_empty()
                        {
                            shared.push(frame.level, frame.payload);
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    handle.abort_handle()
}

pub fn parse_connections_json(raw: &str, limit: usize) -> Result<Vec<ConnectionTrace>, String> {
    let body: MihomoConnectionsResp =
        serde_json::from_str(raw).map_err(|e| format!("解析连接列表失败: {e}"))?;
    Ok(parse_connection_traces(body.connections.unwrap_or_default(), limit))
}

fn parse_connection_traces(mut items: Vec<MihomoConnItem>, limit: usize) -> Vec<ConnectionTrace> {
    let cap = limit.max(1);
    // Mihomo serializes `/connections` from an unordered map; sort newest first deterministically
    // by RFC3339 `start` timestamp (falling back to input reverse order when `start` is absent).
    let has_start = items.iter().any(|item| !item.start.is_empty());
    if has_start {
        items.sort_by(|a, b| b.start.cmp(&a.start).then_with(|| a.id.cmp(&b.id)));
    } else {
        items.reverse();
    }
    items
        .into_iter()
        .take(cap)
        .map(|item| {
            let host = conn_effective_host(&item.metadata);
            let ip = item.metadata.destination_ip.trim();
            let port = item.metadata.destination_port.trim();
            let base = if !host.is_empty() {
                host
            } else if !ip.is_empty() {
                ip
            } else {
                "未知目标"
            };
            let target = if !port.is_empty() && !base.ends_with(&format!(":{port}")) {
                format!("{base}:{port}")
            } else {
                base.to_string()
            };
            let network = if item.metadata.network.trim().is_empty() {
                "TCP".to_string()
            } else {
                item.metadata.network.trim().to_ascii_uppercase()
            };
            let rule = match (item.rule.trim(), item.rule_payload.trim()) {
                ("", _) => "—".to_string(),
                (r, "") => r.to_string(),
                (r, p) => format!("{r} · {p}"),
            };
            let chains = item.chains.unwrap_or_default();
            let outbound = chains
                .first()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("—")
                .to_string();
            let is_direct = chains.iter().any(|c| c.eq_ignore_ascii_case("DIRECT"));
            let is_reject = chains
                .iter()
                .any(|c| c.eq_ignore_ascii_case("REJECT") || c.eq_ignore_ascii_case("REJECT-DROP"));
            let is_ai = !is_direct
                && !is_reject
                && chains
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case("Orbsi-AI") || c.starts_with("Orbsi-AI "));
            let process = clean_process_label(&item.metadata.process, &item.metadata.process_path);
            let clean_host = crate::config::extract_target_host(&target);
            ConnectionTrace {
                id: item.id,
                target,
                host: clean_host,
                sniff_host: item.metadata.sniff_host.trim().to_string(),
                dst_ip: ip.to_string(),
                process,
                network,
                rule,
                outbound,
                chains,
                is_ai,
                is_direct,
                is_reject,
                is_active: true,
                upload: item.upload,
                download: item.download,
            }
        })
        .collect()
}

fn read_recent_log_traces(path: &Path, limit: usize) -> Vec<ConnectionTrace> {
    use std::io::{Read, Seek, SeekFrom};
    const TAIL_BYTES: u64 = 65536;
    let Ok(mut log) = fs::File::open(path) else {
        return Vec::new();
    };
    let start = log.metadata().map_or(0, |m| m.len().saturating_sub(TAIL_BYTES));
    if log.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if log.take(TAIL_BYTES).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let raw = if start == 0 {
        &*text
    } else {
        text.split_once('\n').map_or("", |(_, rest)| rest)
    };
    parse_recent_log_traces(raw, limit)
}

fn parse_recent_log_traces(raw: &str, limit: usize) -> Vec<ConnectionTrace> {
    let cap = limit.max(1);
    let mut out = Vec::new();
    let mut seen: std::collections::HashSet<(String, String, String)> =
        std::collections::HashSet::new();

    for (idx, line) in raw.lines().rev().enumerate() {
        if out.len() >= cap {
            break;
        }
        let Some(trace) = parse_single_log_routing_line(line, idx) else {
            continue;
        };
        let key = (
            trace.network.clone(),
            trace.target.clone(),
            trace.outbound.clone(),
        );
        if seen.insert(key) {
            out.push(trace);
        }
    }
    out
}

fn parse_single_log_routing_line(line: &str, idx: usize) -> Option<ConnectionTrace> {
    let msg = if let Some(pos) = line.find("msg=\"") {
        let rest = &line[pos + 5..];
        rest.strip_suffix('"').unwrap_or(rest).trim()
    } else {
        line.trim()
    };

    let (network, rest) = if let Some(r) = msg.strip_prefix("[TCP] ") {
        ("TCP", r)
    } else {
        let r = msg.strip_prefix("[UDP] ")?;
        ("UDP", r)
    };

    let (src, dst_and_decision) = rest.split_once(" --> ")?;
    if src.trim().eq_ignore_ascii_case("mihomo") {
        return None;
    }

    let (target_raw, rule, chain_raw) = if let Some((t, after_match)) = dst_and_decision.split_once(" match ") {
        let (rule_raw, chain) = after_match.split_once(" using ")?;
        (t.trim(), format_log_rule_display(rule_raw.trim()), chain.trim())
    } else {
        let (t, chain) = dst_and_decision.split_once(" using ")?;
        let trimmed_chain = chain.trim().trim_end_matches('"');
        let inferred_rule = if trimmed_chain.eq_ignore_ascii_case("DIRECT") {
            "DIRECT"
        } else {
            "GLOBAL"
        };
        (t.trim(), inferred_rule.to_string(), chain.trim())
    };

    if target_raw.is_empty() || chain_raw.is_empty() {
        return None;
    }

    let chain_clean = chain_raw.trim_end_matches('"').trim();
    let upper = chain_clean.to_ascii_uppercase();
    let is_direct = upper == "DIRECT" || upper.ends_with("[DIRECT]");
    let is_reject = upper == "REJECT"
        || upper == "REJECT-DROP"
        || upper.ends_with("[REJECT]")
        || upper.ends_with("[REJECT-DROP]");

    let (outbound, chains, is_ai) = if let Some((group, inner)) = chain_clean.split_once('[')
        && let Some(leaf) = inner.strip_suffix(']')
        && !leaf.trim().is_empty()
    {
        let grp = group.trim().to_string();
        let leaf_s = leaf.trim().to_string();
        let ai = !is_direct
            && !is_reject
            && (grp.eq_ignore_ascii_case("Orbsi-AI") || grp.starts_with("Orbsi-AI "));
        (leaf_s.clone(), vec![leaf_s, grp], ai)
    } else {
        let s = chain_clean.to_string();
        let ai = !is_direct
            && !is_reject
            && (s.eq_ignore_ascii_case("Orbsi-AI") || s.starts_with("Orbsi-AI "));
        (s.clone(), vec![s], ai)
    };

    let clean_host = crate::config::extract_target_host(target_raw);
    Some(ConnectionTrace {
        id: format!("recent-{idx}-{network}-{target_raw}"),
        target: target_raw.to_string(),
        host: clean_host,
        sniff_host: String::new(),
        dst_ip: String::new(),
        process: String::new(),
        network: network.to_string(),
        rule,
        outbound,
        chains,
        is_ai,
        is_direct,
        is_reject,
        is_active: false,
        upload: 0,
        download: 0,
    })
}

fn format_log_rule_display(raw: &str) -> String {
    if let Some((kind, inner)) = raw.split_once('(')
        && let Some(payload) = inner.strip_suffix(')')
    {
        let k = kind.trim();
        let p = payload.trim();
        if !p.is_empty() {
            return format!("{k} · {p}");
        }
        return k.to_string();
    }
    raw.to_string()
}

fn merge_active_and_recent_traces(
    mut active: Vec<ConnectionTrace>,
    recent: Vec<ConnectionTrace>,
    limit: usize,
) -> Vec<ConnectionTrace> {
    let cap = limit.max(1);
    if active.len() >= cap || recent.is_empty() {
        active.truncate(cap);
        return active;
    }
    let active_keys: std::collections::HashSet<(String, String)> = active
        .iter()
        .map(|c| (c.network.clone(), c.target.clone()))
        .collect();
    for item in recent {
        if active.len() >= cap {
            break;
        }
        if !active_keys.contains(&(item.network.clone(), item.target.clone())) {
            active.push(item);
        }
    }
    active
}

fn format_diagnostic_summary_inner(
    settings: &AppSettings,
    active_node: Option<&NodeItem>,
    core_version: Option<&str>,
    connections: &[ConnectionTrace],
) -> String {
    let mut lines = vec![
        format!(
            "Orbsi v{} ({} / {})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
        format!("Engine: {}", settings.engine_name()),
        format!("Core: {}", core_version
            .and_then(|v| v.trim_start_matches("Mihomo ").trim_start_matches("Orbsi Rust ").strip_prefix('v'))
            .filter(|v| v.len() < 24 && v.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
            .unwrap_or("—")),
        format!(
            "Mode: {} | BuiltinRules: {} | OverrideDNS: {} | IPv6: {}",
            settings.mode.as_mihomo_str(),
            if settings.use_global_rules { "on" } else { "off" },
            if settings.override_dns { "on" } else { "off" },
            if settings.ipv6 { "on" } else { "off" },
        ),
        format!(
            "CustomDefaultUA: {}",
            if settings.subscription_user_agent.is_some() {
                "set"
            } else {
                "default"
            }
        ),
    ];
    if cfg!(target_os = "android") || settings.android_app_proxy_mode != crate::config::AppProxyMode::All {
        lines.push(format!(
            "AppProxy: {:?} ({} apps)",
            settings.android_app_proxy_mode,
            settings.android_app_proxy_packages.len()
        ));
    }
    if let Some(node) = active_node {
        lines.push(format!(
            "ActiveNode: delay={}",
            match (node.delay_ms, node.delay_error) {
                (Some(ms), _) => format!("{ms}ms"),
                (None, Some(err)) => err.label_zh().to_string(),
                (None, None) => "untested".to_string(),
            }
        ));
    }
    let direct = connections.iter().filter(|c| c.is_direct).count();
    let reject = connections.iter().filter(|c| c.is_reject).count();
    let proxy = connections.len().saturating_sub(direct + reject);
    lines.push(format!(
        "Connections: total={} proxy={} direct={} reject={}",
        connections.len(),
        proxy,
        direct,
        reject
    ));
    lines.join("\n")
}

enum ReloadPlanMode<'a> {
    None,
    PrimaryOutlet,
    AiOutlet { enabling_from_shared: bool },
    Proxied,
    NonLan,
    NonLoopbackMixed,
    Mode(ProxyMode),
    UserRule(&'a UserRule),
}

struct ReloadCleanupPlan<'a> {
    mode: ReloadPlanMode<'a>,
    valid_groups: &'a HashSet<String>,
    preserve_ai_group: Option<&'a str>,
    ai_domains: &'a [String],
    user_rules: &'a [UserRule],
}

enum Cleanup<'a> {
    Selector { node: &'a str, groups: &'a [&'a str] },
    Mode(ProxyMode),
    Reload(ReloadCleanupPlan<'a>),
}

fn pick_effective_node(nodes: &[NodeItem], selected: Option<&str>) -> Option<String> {
    let has_real = nodes.iter().any(|n| !n.is_info_placeholder());
    selected
        .filter(|sel| {
            nodes
                .iter()
                .any(|n| n.name == *sel && (!has_real || !n.is_info_placeholder()))
        })
        .map(str::to_string)
        .or_else(|| pick_default_node(nodes))
}

fn conn_effective_host(meta: &MihomoConnMetadata) -> &str {
    let host = meta.host.trim();
    if !host.is_empty() {
        host
    } else {
        meta.sniff_host.trim()
    }
}

fn host_matches_domain_or_suffix(conn_host: &str, rule_host: &str) -> bool {
    let ch = conn_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let rh = rule_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if ch.is_empty() || rh.is_empty() {
        return false;
    }
    ch == rh || ch.ends_with(&format!(".{rh}"))
}

fn mihomo_domain_entry_matches(conn_host: &str, entry: &str) -> bool {
    let trimmed = entry.trim();
    if let Some(suffix) = trimmed.strip_prefix("+.").or_else(|| trimmed.strip_prefix('.')) {
        host_matches_domain_or_suffix(conn_host, suffix)
    } else {
        let ch = conn_host.trim().trim_end_matches('.');
        let eh = trimmed.trim_end_matches('.');
        !ch.is_empty() && !eh.is_empty() && ch.eq_ignore_ascii_case(eh)
    }
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let trimmed = cidr.trim();
    let (addr_str, prefix_opt) = match trimmed.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (trimmed, None),
    };
    let Ok(net) = addr_str.parse::<IpAddr>() else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(ip4), IpAddr::V4(net4)) => {
            let prefix: u32 = match prefix_opt {
                Some(p) => match p.parse::<u32>() {
                    Ok(v) if v <= 32 => v,
                    _ => return false,
                },
                None => 32,
            };
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(ip4) & mask) == (u32::from(net4) & mask)
        }
        (IpAddr::V6(ip6), IpAddr::V6(net6)) => {
            let prefix: u32 = match prefix_opt {
                Some(p) => match p.parse::<u32>() {
                    Ok(v) if v <= 128 => v,
                    _ => return false,
                },
                None => 128,
            };
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            (u128::from(ip6) & mask) == (u128::from(net6) & mask)
        }
        _ => false,
    }
}

fn connection_matches_user_rule(conn: &MihomoConnItem, rule: &UserRule) -> bool {
    let host = conn_effective_host(&conn.metadata);
    match rule.kind {
        UserRuleKind::DomainSuffix => {
            host_matches_domain_or_suffix(host, &rule.value)
                || conn.metadata.destination_ip.eq_ignore_ascii_case(&rule.value)
        }
        UserRuleKind::Domain => {
            let ch = host.trim_end_matches('.');
            let rh = rule.value.trim().trim_end_matches('.');
            !ch.is_empty() && !rh.is_empty() && ch.eq_ignore_ascii_case(rh)
        }
        UserRuleKind::ProcessName => {
            let label = clean_process_label(&conn.metadata.process, &conn.metadata.process_path);
            let target = rule.value.trim();
            if label.is_empty() || target.is_empty() {
                false
            } else if cfg!(windows) {
                label.eq_ignore_ascii_case(target)
            } else {
                label == target
            }
        }
        UserRuleKind::IpCidr => {
            conn.metadata
                .destination_ip
                .trim()
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip_in_cidr(ip, &rule.value))
        }
    }
}

fn is_builtin_ai_process(proc_name: &str) -> bool {
    crate::global_rules::BUILTIN_DESKTOP_AI_PROCS.contains(&proc_name.trim())
}

fn is_ai_routed_connection(
    conn: &MihomoConnItem,
    ai_domains: &[String],
    user_rules: &[UserRule],
) -> bool {
    let payload = conn.rule_payload.trim();
    if payload.eq_ignore_ascii_case("openai")
        || payload.eq_ignore_ascii_case("anthropic")
        || payload.to_ascii_lowercase().starts_with("orbsi_ai_")
        || payload.to_ascii_lowercase().contains("webpubsub.azure.com")
    {
        return true;
    }
    let proc_label = clean_process_label(&conn.metadata.process, &conn.metadata.process_path);
    if is_builtin_ai_process(&proc_label) {
        return true;
    }
    let host = conn_effective_host(&conn.metadata);
    if !host.is_empty()
        && ai_domains
            .iter()
            .any(|entry| mihomo_domain_entry_matches(host, entry))
    {
        return true;
    }
    user_rules
        .iter()
        .filter(|r| r.enabled && r.action == UserRuleAction::Ai)
        .any(|r| connection_matches_user_rule(conn, r))
}

fn is_builtin_outlet(outlet: &str) -> bool {
    outlet.eq_ignore_ascii_case("DIRECT")
        || outlet.eq_ignore_ascii_case("REJECT")
        || outlet.eq_ignore_ascii_case("REJECT-DROP")
        || outlet.eq_ignore_ascii_case("GLOBAL")
}

fn clean_process_label(process: &str, process_path: &str) -> String {
    let p = process.trim();
    if !p.is_empty() {
        return p.to_string();
    }
    let path = process_path.trim();
    if path.is_empty() {
        return String::new();
    }
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_string()
}

fn is_ai_restricted_country(code: &str) -> bool {
    matches!(
        code.trim().to_ascii_uppercase().as_str(),
        "CN" | "HK" | "MO" | "RU" | "BY" | "KP" | "IR" | "SY" | "CU"
    )
}

pub fn parse_cloudflare_trace(body: &str, latency_ms: u32) -> Result<OutletTrace, String> {
    let mut ip = String::new();
    let mut country = String::new();
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "ip" => ip = v.trim().to_string(),
                "loc" => country = v.trim().to_ascii_uppercase(),
                _ => {}
            }
        }
    }
    if ip.is_empty() || country.is_empty() {
        return Err("未能解析出口信息".to_string());
    }
    let ai_restricted = is_ai_restricted_country(&country);
    Ok(OutletTrace {
        ip,
        country,
        latency_ms,
        ai_restricted,
    })
}

async fn fetch_cf_trace(client: &reqwest::Client, url: &str) -> Result<OutletTrace, String> {
    let started = tokio::time::Instant::now();
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|_| "连接超时或不可达".to_string())?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|_| "读取响应失败".to_string())?;
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    let ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    parse_cloudflare_trace(&text, ms)
}

fn is_private_or_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            // Fake-IP pool (198.18.0.0/15) represents remote domains, NEVER LAN!
            if a == 198 && (b == 18 || b == 19) {
                return false;
            }
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || a == 0
                || (a == 100 && (64..=127).contains(&b))
                || a >= 240
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn is_lan_or_private_connection(conn: &MihomoConnItem) -> bool {
    let host = conn_effective_host(&conn.metadata);
    if !host.is_empty()
        && crate::global_rules::LAN_PRIVATE_DOMAINS
            .iter()
            .any(|suffix| host_matches_domain_or_suffix(host, suffix))
    {
        return true;
    }
    conn.metadata
        .destination_ip
        .trim()
        .parse::<IpAddr>()
        .is_ok_and(is_private_or_lan_ip)
}

fn is_non_loopback_mixed_client(conn: &MihomoConnItem) -> bool {
    let conn_type = conn.metadata.conn_type.trim();
    if conn_type.eq_ignore_ascii_case("tun") {
        return false;
    }
    conn.metadata
        .source_ip
        .trim()
        .parse::<IpAddr>()
        .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
}

fn stale_ids(conns: Vec<MihomoConnItem>, sess: &ActiveSession, scope: Cleanup<'_>) -> Vec<String> {
    conns.into_iter().filter_map(|conn| {
        let chain = conn.chains.as_deref()?;
        let outlet = chain.last()?.as_str();
        let direct = chain.iter().any(|n| n.eq_ignore_ascii_case("DIRECT"));
        let is_lan = is_lan_or_private_connection(&conn);
        let on_ai_group = sess
            .ai_group
            .as_deref()
            .is_some_and(|ai| chain.iter().any(|n| n == ai));
        let mode_cleanup = |target: ProxyMode| match target {
            ProxyMode::Direct => !direct,
            // Entering Safe Global Mode: retire non-LAN DIRECT (CN) and dedicated AI flows so all
            // non-LAN traffic unifies on `primary_group` (zero AI/Cloudflare split-brain), while
            // keeping LAN and already-primary flows untouched.
            ProxyMode::Global => (!is_lan && direct) || on_ai_group,
            // Entering Rule Mode: retire non-LAN DIRECT (from Direct mode), GLOBAL, and (when
            // leaving Safe Global Mode) non-LAN flows on `primary_group` so CN returns to DIRECT
            // and AI moves cleanly to `Orbsi-AI` without split-brain.
            ProxyMode::Rule => {
                (!is_lan && direct)
                    || outlet == "GLOBAL"
                    || (sess.mode == ProxyMode::Global && !is_lan)
            }
        };
        let close = match &scope {
            Cleanup::Mode(target) => mode_cleanup(*target),
            // Two selectors can share a node. Require both the old node and
            // the affected selector, including when nested in a custom group.
            Cleanup::Selector { node, groups } => {
                !direct
                    && chain.iter().any(|n| n == node)
                    && chain.iter().any(|n| groups.contains(&n.as_str()))
            }
            Cleanup::Reload(plan) => {
                let zombie_group = !direct
                    && !is_builtin_outlet(outlet)
                    && !plan.valid_groups.contains(outlet);
                if zombie_group {
                    true
                } else {
                    match plan.mode {
                        ReloadPlanMode::None => false,
                        ReloadPlanMode::PrimaryOutlet => {
                            let on_preserved_ai = plan
                                .preserve_ai_group
                                .is_some_and(|ai| chain.iter().any(|n| n == ai));
                            !direct && !on_preserved_ai
                        }
                        ReloadPlanMode::AiOutlet {
                            enabling_from_shared,
                        } => {
                            on_ai_group
                                || (enabling_from_shared
                                    && !direct
                                    && is_ai_routed_connection(
                                        &conn,
                                        plan.ai_domains,
                                        plan.user_rules,
                                    ))
                        }
                        ReloadPlanMode::Proxied => !direct,
                        ReloadPlanMode::NonLan => !is_lan,
                        ReloadPlanMode::NonLoopbackMixed => is_non_loopback_mixed_client(&conn),
                        ReloadPlanMode::Mode(target) => mode_cleanup(target),
                        ReloadPlanMode::UserRule(rule) => connection_matches_user_rule(&conn, rule),
                    }
                }
            }
        };
        (close && !conn.id.is_empty()).then_some(conn.id)
    }).collect()
}

async fn connection_snapshot(http: &reqwest::Client, sess: &ActiveSession, scope: Cleanup<'_>) -> Vec<String> {
    let url = format!("http://{}/connections", sess.controller_addr);
    let Ok(resp) = http.get(url).bearer_auth(&sess.controller_secret)
        .timeout(Duration::from_millis(1500)).send().await else { return Vec::new() };
    let Ok(body) = resp.json::<MihomoConnectionsResp>().await else { return Vec::new() };
    stale_ids(body.connections.unwrap_or_default(), sess, scope)
}

async fn close_connections(http: &reqwest::Client, addr: &str, secret: &str, prior: Vec<String>) {
    if prior.is_empty() {
        return;
    }
    stream::iter(prior)
        .for_each_concurrent(24, |id| async move {
            let enc_id = urlencoding_path_segment(&id);
            let del_url = format!("http://{addr}/connections/{enc_id}");
            let _ = http
                .delete(&del_url)
                .bearer_auth(secret)
                .timeout(Duration::from_millis(800))
                .send()
                .await;
        })
        .await;
}

async fn refresh_empty_rule_providers(http: &reqwest::Client, addr: &str, secret: &str) {
    let url = format!("http://{addr}/providers/rules");
    let Ok(resp) = http
        .get(&url)
        .bearer_auth(secret)
        .timeout(Duration::from_millis(1200))
        .send()
        .await
    else {
        return;
    };
    let Ok(body) = resp.json::<MihomoRuleProvidersResp>().await else {
        return;
    };
    let Some(providers) = body.providers else {
        return;
    };
    let empty: Vec<String> = providers
        .into_iter()
        .filter(|(_, info)| info.rule_count.unwrap_or(0) == 0)
        .map(|(name, _)| name)
        .collect();
    if empty.is_empty() {
        return;
    }
    stream::iter(empty)
        .for_each_concurrent(12, |name| async move {
            let enc = urlencoding_path_segment(&name);
            let upd = format!("http://{addr}/providers/rules/{enc}");
            let _ = http
                .put(&upd)
                .bearer_auth(secret)
                .timeout(Duration::from_secs(12))
                .send()
                .await;
        })
        .await;
}

const LOG_WATERMARK: u64 = 2 * 1024 * 1024;

fn create_session_log(path: &Path) -> Result<fs::File, String> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path).map_err(|e| format!("创建内核日志失败: {e}"))
}

fn trim_log(file: &fs::File) -> std::io::Result<()> {
    if file.metadata()?.len() >= LOG_WATERMARK { file.set_len(0)?; }
    Ok(())
}

async fn maintain_log(file: &fs::File) {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let _ = trim_log(file);
    }
}

fn spawn_core_direct(
    core_exe: &Path,
    home_dir: &Path,
    config_path: &Path,
    log_path: &Path,
    #[cfg(target_os = "android")] tunnel: Option<&std::os::fd::OwnedFd>,
) -> Result<(Child, Option<ProcessJob>), String> {
    let log_file = OpenOptions::new()
        .append(true)
        .open(log_path)
        .map_err(|e| format!("创建内核日志文件失败: {e}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("复制内核日志句柄失败: {e}"))?;

    let mut cmd = Command::new(core_exe);
    cmd.arg("-d")
        .arg(home_dir)
        .arg("-f")
        .arg(config_path)
        // Cap Go GC heap while leaving headroom for 16 `.mrs` rule-sets & concurrent streams.
        .env("GOMEMLIMIT", if cfg!(target_os = "android") { "128MiB" } else { "160MiB" })
        .env("GOGC", "40")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    #[cfg(target_os = "android")]
    {
        use std::os::{fd::AsRawFd, unix::process::CommandExt};
        if core_exe.file_name().is_some_and(|n| n == crate::core_binary::ENGINE_FILE) {
            cmd.env("LD_LIBRARY_PATH", core_exe.parent().ok_or("缺少应用库目录")?);
            cmd.env("TMPDIR", home_dir);
        }
        let tun = tunnel.map(|fd| fd.as_raw_fd());
        let parent = std::process::id();
        unsafe { cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 || libc::getppid() as u32 != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            if tun.is_some_and(|fd| libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0) {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }); }
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("启动代理内核进程失败: {e}"))?;

    #[cfg(windows)]
    let job = attach_kill_on_close_job(&child);
    #[cfg(not(windows))]
    let job = None;

    Ok((child, job))
}

#[cfg(windows)]
fn attach_kill_on_close_job(child: &Child) -> Option<WinJobHandle> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        AssignProcessToJobObject(job, child.as_raw_handle() as _);
        Some(WinJobHandle(job))
    }
}

/// Check new proxy credentials/protocols before committing a provider snapshot.
/// Only node and group definitions reach the parser. No TUN, listeners, remote
/// rules, or subscription-supplied paths are activated by this validation.
pub fn validate_provider_nodes(paths: &AppPaths, raw: &str) -> Result<(), String> {
    let core = locate_backend(paths, paths.load_settings().use_mihomo)?;
    let dir = tempfile::Builder::new().prefix("nodes-").tempdir_in(&paths.runtime_dir)
        .map_err(|_| "创建节点校验目录失败")?;
    let yaml = crate::parser::build_validation_config(raw)?;
    let config = dir.path().join("config.yaml");
    fs::write(&config, yaml).map_err(|_| "无法写入校验配置")?;
    let mut cmd = Command::new(&core.path);
    #[cfg(target_os = "android")]
    if core.path.file_name().is_some_and(|name| name == crate::core_binary::ENGINE_FILE) {
        cmd.env("LD_LIBRARY_PATH", core.path.parent().ok_or("缺少应用库目录")?);
        cmd.env("TMPDIR", dir.path());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let status = cmd.arg("-t").arg("-d").arg(dir.path()).arg("-f").arg(config)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status().map_err(|_| "无法启动节点校验")?;
    if !status.success() { return Err("节点或策略组配置无效，未覆盖原配置".into()); }
    Ok(())
}

fn pick_ephemeral_port() -> Result<u16, String> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("分配本地控制端口失败: {e}"))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("读取本地控制端口失败: {e}"))
}

fn fill_os_random(dst: &mut [u8]) -> bool {
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = fs::File::open("/dev/urandom")
            && f.read_exact(dst).is_ok() {
                return true;
            }
        false
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut std::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                dst.as_mut_ptr(),
                dst.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            ) == 0
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dst;
        false
    }
}

fn generate_secret() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    if fill_os_random(&mut bytes) {
        return Ok(format!("orbsi-{}", crate::core_binary::digest_to_hex(&bytes)));
    }
    Err("系统安全随机数生成器不可用，无法安全启动内核".to_string())
}

/// Removes orphaned temporary `probe-*` / `nodes-*` directories left behind in `runtime_dir`
/// if a previous process crashed mid-probe or mid-validation.
fn cleanup_stale_runtime_temp_dirs(runtime_dir: &Path) {
    let Ok(entries) = fs::read_dir(runtime_dir) else {
        return;
    };
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(600))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !(name_str.starts_with("probe-") || name_str.starts_with("nodes-")) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        if meta.modified().map(|m| m <= cutoff).unwrap_or(true) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

fn cleanup_empty_geodb_files(home_dir: &Path) {
    for name in ["country.mmdb", "Country.mmdb", "geoip.dat", "geosite.dat", "ASN.mmdb"] {
        let p = home_dir.join(name);
        if let Ok(meta) = fs::metadata(&p)
            && meta.is_file() && meta.len() == 0 {
                let _ = fs::remove_file(&p);
            }
    }
}

/// Condenses raw Mihomo stdout/stderr log lines into a short, legible error summary:
/// strips verbose nanosecond `time="..."` prefixes, prioritizes `fatal`/`error`/`warning` lines,
/// and caps total length so UI error banners never overflow the window.
fn format_mihomo_log_summary(path: &Path) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut log) = fs::File::open(path) else { return String::new() };
    let start = log.metadata().map_or(0, |m| m.len().saturating_sub(16384));
    if log.seek(SeekFrom::Start(start)).is_err() { return String::new(); }
    let mut tail = Vec::new();
    if log.take(16384).read_to_end(&mut tail).is_err() { return String::new(); }
    let text = String::from_utf8_lossy(&tail);
    // A partial first line could omit a credential's key.
    let raw = if start == 0 { &*text } else { text.split_once('\n').map_or("", |(_, rest)| rest) };
    summarize_mihomo_log_text(raw)
}

/// Closed static allowlist classifier for Mihomo startup/runtime logs.
/// NEVER returns raw substrings from `mihomo.log` so IPs, `x509:` hostnames, node names,
/// subscription URLs, and credentials can never leak into UI error banners.
fn summarize_mihomo_log_text(raw: &str) -> String {
    let mut port_conflict = false;
    let mut tun_perm_err = false;
    let mut geo_or_ruleset = false;
    let mut dns_err = false;
    let mut config_err = false;
    let mut had_any_line = false;

    for raw_line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        had_any_line = true;
        let lower = raw_line.to_ascii_lowercase();
        if lower.contains("address already in use")
            || lower.contains("only one usage of each socket address")
            || lower.contains("failed to bind")
            || (lower.contains("listen tcp") && lower.contains("error"))
        {
            port_conflict = true;
        }
        if lower.contains("wintun")
            || lower.contains("utun")
            || lower.contains("create tun")
            || lower.contains("start tun")
            || lower.contains("tun interface")
            || lower.contains("operation not permitted")
            || lower.contains("permission denied")
            || lower.contains("access is denied")
        {
            tun_perm_err = true;
        }
        if lower.contains("mmdb")
            || lower.contains("geodata")
            || lower.contains("geoip")
            || lower.contains("geosite")
            || (lower.contains("rule-set") && lower.contains("not found"))
            || (lower.contains("ruleset") && lower.contains("error"))
        {
            geo_or_ruleset = true;
        }
        if lower.contains("dns server")
            || lower.contains("invalid dns")
            || lower.contains("dns listen")
        {
            dns_err = true;
        }
        if lower.contains("parse config")
            || lower.contains("unmarshal")
            || lower.contains("yaml:")
            || lower.contains("invalid config")
            || lower.contains("unknown rule")
            || lower.contains("invalid rule")
            || (lower.contains("proxy") && lower.contains("invalid"))
        {
            config_err = true;
        }
    }

    if !had_any_line {
        return String::new();
    }
    let mut reasons: Vec<&'static str> = Vec::new();
    if port_conflict {
        reasons.push("本地监听端口被占用，请更换端口或关闭冲突软件");
    }
    if tun_perm_err {
        reasons.push("创建 TUN 虚拟网卡失败（权限不足或驱动异常），请检查权限服务");
    }
    if config_err {
        reasons.push("配置文件格式异常，请检查订阅内容或自定义规则");
    }
    if geo_or_ruleset {
        reasons.push("规则集或地理数据库文件异常，请重试或重置内置规则");
    }
    if dns_err {
        reasons.push("内核 DNS 配置异常，建议开启「内置安全 DNS」后重试");
    }
    if reasons.is_empty() {
        "内核运行异常（敏感信息已隐藏，可重试或检查配置）".to_string()
    } else {
        reasons.join("；")
    }
}

fn subscription_info(headers: &reqwest::header::HeaderMap) -> SubscriptionInfo {
    // Profile-Update-Interval uses hours, unlike the seconds in a YAML provider.
    let interval_hours = headers.get("profile-update-interval")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&h| h <= 365 * 24);
    let mut info = SubscriptionInfo { interval_hours, ..Default::default() };
    for value in headers.get_all("subscription-userinfo") {
        let Ok(raw) = value.to_str() else { continue };
        for field in raw.split([';', ',']) {
            let Some((key, number)) = field.split_once('=') else { continue };
            let Ok(n) = number.trim().parse::<u64>() else { continue };
            match key.trim().to_ascii_lowercase().as_str() {
                "upload" => info.upload = Some(n),
                "download" => info.download = Some(n),
                "total" if n > 0 => info.total = Some(n),
                "expire" if (1..=253_402_300_799).contains(&n) => info.expire = Some(n),
                _ => {}
            }
        }
    }
    info
}

fn extract_subscription_title(headers: &reqwest::header::HeaderMap) -> Option<String> {
    if let Some(raw) = headers.get("profile-title").and_then(|v| v.to_str().ok()) {
        let t = raw.trim();
        let decoded = if let Some(b64) = t.strip_prefix("base64:") {
            decode_base64_utf8(b64).unwrap_or_else(|| t.to_string())
        } else {
            decode_percent_utf8(t)
        };
        let clean = clean_profile_title(&decoded);
        if !clean.is_empty() {
            return Some(clean);
        }
    }

    if let Some(cd) = headers
        .get(reqwest::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
    {
        for part in cd.split(';').map(str::trim) {
            if let Some(rest) = part
                .strip_prefix("filename*=")
                .or_else(|| part.strip_prefix("FILENAME*="))
            {
                let val = rest
                    .split("''")
                    .nth(1)
                    .unwrap_or(rest)
                    .trim_matches('"');
                let clean = clean_profile_title(&decode_percent_utf8(val));
                if !clean.is_empty() {
                    return Some(clean);
                }
            }
        }
        for part in cd.split(';').map(str::trim) {
            if let Some(rest) = part
                .strip_prefix("filename=")
                .or_else(|| part.strip_prefix("FILENAME="))
            {
                let val = rest.trim_matches('"');
                let clean = clean_profile_title(&decode_percent_utf8(val));
                if !clean.is_empty() {
                    return Some(clean);
                }
            }
        }
    }
    None
}

fn clean_profile_title(s: &str) -> String {
    let trimmed = s.trim();
    let stripped = trimmed
        .strip_suffix(".yaml")
        .or_else(|| trimmed.strip_suffix(".yml"))
        .or_else(|| trimmed.strip_suffix(".YAML"))
        .or_else(|| trimmed.strip_suffix(".YML"))
        .unwrap_or(trimmed);
    stripped.trim().to_string()
}

// Use an independent service on timeout. Both requests go through the named node.
pub const PRIMARY_TARGET: &str = "https://www.gstatic.com/generate_204";
pub const ALTERNATE_TARGET: &str = "https://cp.cloudflare.com/generate_204";

// Controller bodies may contain destinations and credentials. Retain only an
// allowlisted category and leave generic HTTP failures unattributed.
fn probe_failure(message: &str) -> DelayError {
    let text = message.to_ascii_lowercase();
    if text.contains("x509:") || text.contains("certificate") {
        DelayError::Certificate
    } else if text.contains("tls handshake") || text.contains("tls:") {
        DelayError::Tls
    } else if text.contains("no such host") || text.contains("dns lookup") || text.contains("resolve failed") {
        DelayError::Dns
    } else if text.contains("reset by peer") || text.contains("broken pipe") {
        DelayError::Reset
    } else {
        DelayError::Failed
    }
}

async fn probe_delay(
    http: &reqwest::Client,
    addr: &str,
    secret: &str,
    node: &str,
    target: &str,
    core_timeout_ms: u64,
    request_timeout_ms: u64,
) -> DelayResult {
    let node = urlencoding_path_segment(node);
    let url = format!(
        "http://{addr}/proxies/{node}/delay?url={target}&timeout={core_timeout_ms}"
    );
    let classify = |err: reqwest::Error| {
        if err.is_timeout() || err.status() == Some(reqwest::StatusCode::GATEWAY_TIMEOUT) {
            DelayError::TimedOut
        } else {
            DelayError::Failed
        }
    };
    let mut response = http
        .get(url)
        .bearer_auth(secret)
        .timeout(Duration::from_millis(request_timeout_ms))
        .send()
        .await
        .map_err(|e| if e.is_connect() && !e.is_timeout() { DelayError::Controller } else { classify(e) })?;
    if response.status() == reqwest::StatusCode::GATEWAY_TIMEOUT {
        return Err(DelayError::TimedOut);
    }
    if !response.status().is_success() {
        let mut bytes = Vec::new();
        while let Ok(Some(chunk)) = response.chunk().await {
            if bytes.len() + chunk.len() > 4096 { return Err(DelayError::Failed); }
            bytes.extend_from_slice(&chunk);
        }
        #[derive(serde::Deserialize)]
        struct Failure { message: String }
        return Err(serde_json::from_slice::<Failure>(&bytes)
            .map_or(DelayError::Failed, |body| probe_failure(&body.message)));
    }
    response
        .json::<MihomoDelayResp>()
        .await
        .map_err(classify)?
        .delay
        .filter(|&ms| ms > 0)
        .ok_or(DelayError::Failed)
}

fn urlencoding_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            other => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{other:02X}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue, CONTENT_DISPOSITION};

    #[tokio::test]
    async fn cleanup_only_touches_confirmed_unambiguous_old_connections() {
        let (engine, _dir, _listener) = mock_engine().await;
        let sess = engine.active_session().await.unwrap();
        let names = |names: &[&str]| Some(names.iter().map(|s| s.to_string()).collect());
        let list = || vec![
            MihomoConnItem { id: "one".into(), chains: names(&["old", "PROXY"]), ..Default::default() },
            MihomoConnItem { id: "two".into(), chains: names(&["new", "GLOBAL"]), ..Default::default() },
            MihomoConnItem { id: "three".into(), chains: names(&["DIRECT", "old"]), ..Default::default() },
            MihomoConnItem { id: "four".into(), chains: None, ..Default::default() },
            MihomoConnItem { id: "five".into(), chains: Some(vec![]), ..Default::default() },
        ];
        assert_eq!(stale_ids(list(), &sess, Cleanup::Selector {
            node: "old", groups: &["PROXY", "GLOBAL"],
        }), vec!["one"]);
    }

    #[tokio::test]
    async fn mode_switch_retires_superseded_outlets_without_split_brain_and_preserves_lan() {
        let (engine, _dir, _listener) = mock_engine().await;
        let mut sess = engine.active_session().await.unwrap();
        let endpoint = crate::global_rules::CHALLENGE_HOST;
        let mk = |id: &str, host: &str, ip: &str, outlet: &str| MihomoConnItem {
            id: id.into(),
            chains: Some(vec![outlet.into()]),
            metadata: MihomoConnMetadata {
                host: host.into(),
                destination_ip: ip.into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let list = || {
            vec![
                mk("lan-nas", "nas.lan", "192.168.1.50", "DIRECT"),
                mk("ts-box", "dev.tailnet.ts.net", "100.64.0.10", "DIRECT"),
                mk("cn-direct", "www.baidu.com", "110.242.68.66", "DIRECT"),
                mk("widget-ai", endpoint, "198.18.0.5", "Orbsi-AI-2"),
                mk("ai-claude", "claude.ai", "198.18.0.6", "Orbsi-AI-2"),
                mk("daily-gh", "github.com", "198.18.0.7", "PROXY"),
                mk("global-dl", "download.example.org", "198.18.0.8", "GLOBAL"),
            ]
        };
        sess.ai_group = Some("Orbsi-AI-2".into());

        // Rule -> Global: retire non-LAN DIRECT (cn-direct) & AI group (widget-ai, ai-claude) so
        // everything unifies onto PROXY without AI/Cloudflare split-brain; keep LAN & daily-gh!
        sess.mode = ProxyMode::Rule;
        assert_eq!(
            stale_ids(list(), &sess, Cleanup::Mode(ProxyMode::Global)),
            vec!["cn-direct", "widget-ai", "ai-claude"]
        );

        // Global -> Rule: retire non-LAN DIRECT, GLOBAL, and Safe-Global PROXY flows so CN returns
        // to DIRECT and AI moves to Orbsi-AI-2 without split-brain; keep LAN intact!
        sess.mode = ProxyMode::Global;
        assert_eq!(
            stale_ids(list(), &sess, Cleanup::Mode(ProxyMode::Rule)),
            vec!["cn-direct", "widget-ai", "ai-claude", "daily-gh", "global-dl"]
        );

        // Direct -> Rule: retire non-LAN DIRECT + GLOBAL, keep LAN intact!
        sess.mode = ProxyMode::Direct;
        assert_eq!(
            stale_ids(list(), &sess, Cleanup::Mode(ProxyMode::Rule)),
            vec!["cn-direct", "global-dl"]
        );

        // Any -> Direct: retire all proxied flows, keep DIRECT (LAN + CN) intact!
        assert_eq!(
            stale_ids(list(), &sess, Cleanup::Mode(ProxyMode::Direct)),
            vec!["widget-ai", "ai-claude", "daily-gh", "global-dl"]
        );
    }

    #[test]
    fn session_log_trims_without_sparse_growth_and_hides_sensitive_details() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.log");
        let guard = create_session_log(&path).unwrap();
        let mut writer = OpenOptions::new().append(true).open(&path).unwrap();
        guard.set_len(LOG_WATERMARK).unwrap();
        trim_log(&guard).unwrap();
        writer.write_all(b"level=error msg=GET https://example.invalid/private/fixture-key\n").unwrap();
        assert!(guard.metadata().unwrap().len() < 100);
        let summary = format_mihomo_log_summary(&path);
        assert!(summary.contains("敏感信息"));
        assert!(!summary.contains("fixture-key"));
        assert!(!summarize_mihomo_log_text("level=error msg=password: sample").contains("sample"));
    }

    async fn mock_engine() -> (ProxyEngine, tempfile::TempDir, tokio::net::TcpListener) {
        let dir = tempfile::tempdir().unwrap();
        let engine = ProxyEngine::new(AppPaths::from_root(dir.path().into()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        engine.inner.lock().await.session = Some(ActiveSession {
            controller_addr: listener.local_addr().unwrap().to_string(),
            controller_secret: "test".into(), mode: ProxyMode::Rule, primary_group: "PROXY".into(),
            ai_group: None, ai_node_map: HashMap::new(),
            active_primary_node: None, active_ai_node: None,
            proxy_fingerprints: HashMap::new(),
            core_version: "test".into(), using_helper: false, helper_port: None,
            home_dir: dir.path().to_path_buf(),
            config_path: dir.path().join("config.yaml"),
            log_path: dir.path().join("mihomo.log"),
        });
        (engine, dir, listener)
    }

    async fn answer(listener: &tokio::net::TcpListener, status: u16, body: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await.unwrap().unwrap();
        let mut io = BufReader::new(socket);
        let mut request = String::new();
        let mut len = 0;
        loop {
            let mut line = String::new();
            assert!(io.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" { break; }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse().unwrap();
            }
            request.push_str(&line);
        }
        let mut data = vec![0; len];
        io.read_exact(&mut data).await.unwrap();
        request.push_str(std::str::from_utf8(&data).unwrap());
        let reply = format!("HTTP/1.1 {status} test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        io.get_mut().write_all(reply.as_bytes()).await.unwrap();
        request
    }

    #[tokio::test]
    async fn unexpected_engine_identity_never_counts_as_a_fallback() {
        let (engine, _dir, listener) = mock_engine().await;
        let addr = listener.local_addr().unwrap().to_string();
        for (legacy, body, accepted) in [
            (false, r#"{"version":"v1.19.34"}"#, false),
            (false, r#"{"engine":"orbsi-rust","version":"v0.5.0"}"#, true),
            (true, r#"{"engine":"orbsi-rust","version":"v0.5.0"}"#, false),
            (true, r#"{"version":"v1.19.34"}"#, true),
        ] {
            let (_, reply) = tokio::join!(
                answer(&listener, 200, body),
                engine.wait_controller_ready(None, &addr, "test", legacy, Duration::from_secs(1))
            );
            assert_eq!(reply.is_ok(), accepted);
        }
    }

    #[tokio::test]
    async fn claude_protection_ai_failover_requires_explicit_verification() {
        let (engine, _dir, listener) = mock_engine().await;
        {
            let mut inner = engine.inner.lock().await;
            let session = inner.session.as_mut().unwrap();
            session.ai_group = Some("AI".into());
            session.ai_node_map.insert("A".into(), "runtime-A".into());
        }
        let names = vec!["A".to_string()];
        for status in [403, 404, 200, 204] {
            let (req, result) = tokio::join!(
                answer(&listener, status, ""),
                engine.probe_ai_failover_nodes(0, &names, true)
            );
            assert!(req.starts_with("GET /proxies/runtime-A/orbsi-us "));
            assert!(req.to_ascii_lowercase().contains("authorization: bearer test"));
            assert_eq!(result.unwrap().len(), usize::from(status == 204));
        }
    }

    #[tokio::test]
    async fn stability_path_change_preserves_connections_and_rejects_stale_generation() {
        let (engine, _dir, listener) = mock_engine().await;
        let mock = async {
            let req = answer(&listener, 204, "").await;
            assert!(req.starts_with("POST /cache/transport/reset "));
            assert!(req.to_ascii_lowercase().contains("authorization: bearer test"));
            assert!(answer(&listener, 204, "").await.starts_with("POST /cache/dns/flush "));
            assert!(answer(&listener, 200, "{}").await.starts_with("GET /providers/rules "));
        };
        let (_, ok) = tokio::join!(mock, engine.on_network_changed(0));
        assert_eq!(ok, (true, true));
        engine.reserve_tun_operation();
        assert_eq!(engine.on_network_changed(0).await, (false, false));
    }

    #[tokio::test]
    async fn stability_failed_fallback_keeps_only_sanitized_evidence() {
        let (engine, _dir, listener) = mock_engine().await;
        let mock = async {
            assert!(answer(&listener, 504, "{}").await.contains(PRIMARY_TARGET));
            assert!(answer(&listener, 503, r#"{"message":"x509: invalid certificate for private.invalid"}"#)
                .await.contains(ALTERNATE_TARGET));
        };
        let names = ["sample".into()];
        let (_, results) = tokio::join!(mock, engine.probe_failover_nodes(0, &names));
        assert_eq!(results.unwrap(), vec![("sample".into(), Err(DelayError::Certificate))]);
        assert_eq!(probe_failure("tls: handshake failure"), DelayError::Tls);
        assert_eq!(probe_failure("no such host"), DelayError::Dns);
        assert_eq!(probe_failure("connection reset by peer"), DelayError::Reset);
        assert_eq!(probe_failure("unavailable"), DelayError::Failed);
    }

    #[tokio::test]
    async fn switching_snapshots_first_and_rolls_back_rejected_global() {
        let (engine, _dir, listener) = mock_engine().await;
        engine.select_node(0, "a", "a").await.unwrap();
        let mock = async {
            assert!(answer(&listener, 200, r#"{"connections":[]}"#).await.starts_with("GET /connections "));
            let first = answer(&listener, 204, "").await;
            assert!(first.starts_with("PUT /proxies/PROXY ") && first.ends_with(r#"{"name":"b"}"#));
            assert!(answer(&listener, 400, "").await.starts_with("PUT /proxies/GLOBAL "));
            for _ in 0..2 {
                assert!(answer(&listener, 204, "").await.ends_with(r#"{"name":"a"}"#));
            }
        };
        let (_, result) = tokio::join!(mock, engine.select_node(0, "a", "b"));
        assert!(result.unwrap_err().contains("已恢复"));
        engine.reserve_tun_operation();
        assert!(engine.select_node(0, "a", "c").await.is_err());
    }

    #[tokio::test]
    async fn select_ai_node_switches_only_ai_group_with_remapped_runtime_name() {
        let (engine, _dir, listener) = mock_engine().await;
        {
            let mut guard = engine.inner.lock().await;
            let sess = guard.session.as_mut().unwrap();
            sess.ai_group = Some("Orbsi-AI".into());
            sess.ai_node_map.insert("Shared".into(), "Shared [AI]".into());
            sess.ai_node_map.insert("Claude US".into(), "Claude US".into());
        }
        let mock = async {
            assert!(answer(&listener, 200, r#"{"connections":[]}"#).await.starts_with("GET /connections "));
            let req = answer(&listener, 204, "").await;
            assert!(req.starts_with("PUT /proxies/Orbsi-AI "));
            assert!(req.ends_with(r#"{"name":"Shared [AI]"}"#));
            assert!(answer(&listener, 204, "").await.starts_with("POST /cache/dns/flush "));
            assert!(answer(&listener, 200, r#"{"connections":[]}"#).await.starts_with("GET /connections "));
        };
        let (_, res) = tokio::join!(mock, engine.select_ai_node(0, "Claude US", "Shared"));
        res.unwrap();
    }

    #[tokio::test]
    async fn switching_a_shared_node_flushes_dns_before_closing_and_never_touches_other_selector() {
        let (engine, _dir, listener) = mock_engine().await;
        {
            let mut state = engine.inner.lock().await;
            let sess = state.session.as_mut().unwrap();
            sess.ai_group = Some("Orbsi-AI-2".into());
            sess.ai_node_map.insert("next".into(), "next".into());
        }
        let connections = r#"{"connections":[
            {"id":"daily","chains":["shared","PROXY"]},
            {"id":"ai","chains":["shared","Orbsi-AI-2"]},
            {"id":"global","chains":["shared","GLOBAL"]},
            {"id":"other","chains":["shared","Custom"]},
            {"id":"new","chains":["next","Orbsi-AI-2"]}
        ]}"#;
        let straggler = r#"{"connections":[{"id":"ai-late","chains":["shared","Orbsi-AI-2"]},{"id":"new","chains":["next","Orbsi-AI-2"]}]}"#;
        let mock = async {
            assert!(answer(&listener, 200, connections).await.starts_with("GET /connections "));
            assert!(answer(&listener, 204, "").await.starts_with("PUT /proxies/Orbsi-AI-2 "));
            // DNS flush MUST happen strictly BEFORE closing old sockets so browser reconnects hit new GeoDNS!
            assert!(answer(&listener, 204, "").await.starts_with("POST /cache/dns/flush "));
            assert!(answer(&listener, 204, "").await.starts_with("DELETE /connections/ai "));
            // Post-PUT straggler sweep closes late socket on old node without touching `new`.
            assert!(answer(&listener, 200, straggler).await.starts_with("GET /connections "));
            assert!(answer(&listener, 204, "").await.starts_with("DELETE /connections/ai-late "));
        };
        let (_, result) = tokio::join!(mock, engine.select_ai_node(0, "shared", "next"));
        result.unwrap();

        let mock = async {
            assert!(answer(&listener, 200, connections).await.starts_with("GET /connections "));
            assert!(answer(&listener, 204, "").await.starts_with("PUT /proxies/PROXY "));
            assert!(answer(&listener, 204, "").await.starts_with("PUT /proxies/GLOBAL "));
            assert!(answer(&listener, 204, "").await.starts_with("POST /cache/dns/flush "));
            assert!(answer(&listener, 204, "").await.starts_with("DELETE /connections/daily "));
            assert!(answer(&listener, 204, "").await.starts_with("DELETE /connections/global "));
            assert!(answer(&listener, 200, r#"{"connections":[]}"#).await.starts_with("GET /connections "));
            assert!(answer(&listener, 200, "{}").await.starts_with("GET /providers/rules "));
        };
        let (_, result) = tokio::join!(mock, engine.select_node(0, "shared", "next"));
        result.unwrap();
    }

    #[tokio::test]
    async fn single_probe_confirms_both_timeout_and_failed_while_batch_only_retries_timeout() {
        let (engine, _dir, listener) = mock_engine().await;
        let session = engine.active_session().await.unwrap();
        for batch in [false, true] {
            for status in [504, 503] {
                let retries_alternate = !batch || status == 504;
                let mock = async {
                    assert!(answer(&listener, status, "{}").await.contains(PRIMARY_TARGET));
                    if retries_alternate {
                        assert!(answer(&listener, 200, r#"{"delay":17}"#).await.contains(ALTERNATE_TARGET));
                    }
                };
                let probe = async {
                    if !batch { return engine.test_single_node_delay(0, "a").await; }
                    let node = NodeItem { name: "a".into(), protocol: "test".into(), region_code: "QA".into(),
                        delay_ms: None, delay_error: None, is_info: false };
                    let mut events = Vec::new();
                    engine.measure_delays_against(&session.controller_addr, "test", &[node], 0, |chunk| events.extend(chunk)).await;
                    assert_eq!(events.len(), 1);
                    events[0].1
                };
                let (_, got) = tokio::join!(mock, probe);
                assert_eq!(got, if retries_alternate { Ok(17) } else { Err(DelayError::Failed) });
            }
        }
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn live_traffic_does_not_mask_failed_outbound_and_dns_recovery() {
        let (engine, _dir, listener) = mock_engine().await;
        engine.inner.lock().await.traffic_shared = Some(Arc::new(TrafficStreamShared::new()));
        let session = engine.active_session().await.unwrap();
        fs::write(&session.log_path, "level=warning msg=\"[TCP] dial PROXY i/o timeout\"\n").unwrap();
        let mock = async {
            assert!(answer(&listener, 200, r#"{"tun":{"enable":true}}"#).await.starts_with("GET /configs "));
            assert!(answer(&listener, 504, "{}").await.contains(PRIMARY_TARGET));
            assert!(answer(&listener, 504, "{}").await.contains(ALTERNATE_TARGET));
            assert!(answer(&listener, 204, "").await.starts_with("POST /cache/dns/flush "));
            assert!(answer(&listener, 200, r#"{"delay":24}"#).await.contains(PRIMARY_TARGET));
        };
        let check = async {
            let (health, _) = engine.network_health(0).await.unwrap();
            assert!(health.traffic_fresh);
            assert_eq!(health.tun_enabled, Some(true));
            assert_eq!(health.log.unwrap().proxy_timeouts, 1);
            assert_eq!(engine.test_single_node_delay(0, "a").await, Err(DelayError::TimedOut));
            assert!(engine.flush_core_dns(&session).await);
            assert_eq!(engine.test_single_node_delay(0, "a").await, Ok(24));
            engine.reserve_tun_operation();
            assert!(!engine.flush_session_dns(0).await, "do not touch a newer connection");
        };
        tokio::join!(mock, check);
    }

    #[tokio::test]
    async fn remaining_batch_uses_working_target_after_retry_budget_is_spent() {
        let (engine, _dir, listener) = mock_engine().await;
        let sess = engine.active_session().await.unwrap();
        let nodes = vec![NodeItem { name: "test".into(), protocol: "test".into(),
            region_code: "QA".into(), delay_ms: None, delay_error: None, is_info: false }; MAX_DELAY_PROBES + 3];
        let mock = async {
            for _ in 0..MAX_DELAY_PROBES {
                assert!(answer(&listener, 504, "{}").await.contains(PRIMARY_TARGET));
            }
            for _ in 0..nodes.len() {
                assert!(answer(&listener, 200, r#"{"delay":11}"#).await.contains(ALTERNATE_TARGET));
            }
        };
        let mut out = Vec::new();
        let probe = engine.measure_delays_against(&sess.controller_addr, "test", &nodes, 0, |chunk| out.extend(chunk));
        tokio::join!(mock, probe);
        assert_eq!(out.len(), nodes.len());
        assert!(out.iter().all(|(_, delay)| *delay == Ok(11)));
    }

    #[tokio::test]
    async fn large_batch_bounds_waiting_tasks_and_measures_each_node() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        async fn respond(socket: TcpStream) {
            let mut io = BufReader::new(socket);
            let mut line = String::new();
            io.read_line(&mut line).await.unwrap();
            let index: usize = line.strip_prefix("GET /proxies/n").unwrap()
                .split('/').next().unwrap().parse().unwrap();
            // Drain the complete request before closing the connection.
            loop {
                line.clear();
                let size = io.read_line(&mut line).await.unwrap();
                if size == 0 || line == "\r\n" { break }
            }
            let body = format!(r#"{{"delay":{}}}"#, index + 1);
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            io.get_mut().write_all(reply.as_bytes()).await.unwrap();
        }
        const N: usize = 2500;
        let root = tempfile::tempdir().unwrap();
        let engine = ProxyEngine::new(AppPaths::from_root(root.path().into()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let metrics = tokio::runtime::Handle::current().metrics();
        let before = metrics.num_alive_tasks();
        let nodes: Vec<_> = (0..N).map(|i| NodeItem {
            name: format!("n{i}"), protocol: "test".into(), region_code: "QA".into(),
            delay_ms: None, delay_error: None, is_info: false,
        }).collect();
        let run = tokio::spawn(async move {
            let mut out = Vec::new();
            engine.measure_delays_against(&addr, "test", &nodes, N - 1, |chunk| out.extend(chunk)).await;
            out
        });
        let mut held = Vec::new();
        for _ in 0..16 {
            held.push(tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap().0);
        }
        assert!(tokio::time::timeout(Duration::from_millis(80), listener.accept()).await.is_err());
        let waiting = metrics.num_alive_tasks().saturating_sub(before);
        eprintln!("2500 nodes / 16 held requests: {waiting} additional live runtime tasks");
        assert!(waiting < 128, "unexpected tasks queued for unstarted probes");
        for socket in held { respond(socket).await; }
        for _ in 16..N {
            let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
            respond(socket).await;
        }
        let mut results = run.await.unwrap();
        assert_eq!(results.len(), N);
        results.sort_unstable_by_key(|&(index, _)| index);
        for (i, (name, value)) in results.into_iter().enumerate() {
            assert_eq!(name, i);
            assert_eq!(value, Ok(i as u32 + 1));
        }
    }

    #[tokio::test]
    async fn delay_probe_preserves_controller_and_client_timeouts() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        for (status, body, expected) in [
            ("200 OK", r#"{"delay":42}"#, Ok(42)),
            ("200 OK", r#"{"delay":0}"#, Err(DelayError::Failed)),
            ("503 Service Unavailable", "{}", Err(DelayError::Failed)),
            ("504 Gateway Timeout", "{}", Err(DelayError::TimedOut)),
        ] {
            let reply = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                assert!(socket.read(&mut [0; 2048]).await.unwrap() > 0);
                let response = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                socket.write_all(response.as_bytes()).await.unwrap();
            };
            let (_, actual) = tokio::join!(reply, probe_delay(&client, &addr, "test", "node", PRIMARY_TARGET, 3000, 3800));
            assert_eq!(actual, expected);
        }
        // The listener remains open without replying, so the HTTP client's own deadline expires.
        assert_eq!(probe_delay(&client, &addr, "test", "node", PRIMARY_TARGET, 3000, 100).await, Err(DelayError::TimedOut));
    }

    #[tokio::test]
    async fn superseded_tunnel_requests_leave_the_newer_session_alone() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().to_owned()).unwrap();
        let engine = ProxyEngine::new(paths);
        let obsolete = engine.reserve_tun_operation();
        let current = engine.reserve_tun_operation();
        engine.inner.lock().await.session = Some(ActiveSession {
            controller_addr: "127.0.0.1:9".into(),
            controller_secret: "test".into(),
            mode: ProxyMode::Rule,
            primary_group: "test".into(),
            ai_group: None,
            ai_node_map: HashMap::new(),
            active_primary_node: None,
            active_ai_node: None,
            proxy_fingerprints: HashMap::new(),
            core_version: "test".into(),
            using_helper: false,
            helper_port: None,
            home_dir: dir.path().to_path_buf(),
            config_path: dir.path().join("config.yaml"),
            log_path: dir.path().join("mihomo.log"),
        });

        engine.stop_reserved_tun(obsolete).await;
        assert!(engine.active_session().await.is_some());
        let result = engine.start_reserved_tun(obsolete, "", &AppSettings::default(), false).await;
        assert!(result.is_err());
        assert!(engine.operation_is_current(current));
        assert!(engine.active_session().await.is_some());
    }

    #[test]
    fn incomplete_subscription_headers_never_imply_zero_usage_or_expiry() {
        let mut h = HeaderMap::new();
        assert_eq!(subscription_info(&h), SubscriptionInfo::default());
        h.insert("profile-update-interval", HeaderValue::from_static("0"));
        h.insert("subscription-userinfo", HeaderValue::from_static(
            "upload=-1; download=invalid; total=0; expire=0; token=1234"));
        assert_eq!(subscription_info(&h), SubscriptionInfo {
            interval_hours: Some(0), ..Default::default()
        });
        h.insert("profile-update-interval", HeaderValue::from_static("9999999"));
        h.insert("subscription-userinfo", HeaderValue::from_static(
            "download=42; expire=1700000000000; upload=18446744073709551616"));
        assert_eq!(subscription_info(&h), SubscriptionInfo {
            download: Some(42), ..Default::default()
        });
    }

    #[test]
    fn extracts_profile_title_base64_and_content_disposition() {
        use base64::Engine as _;
        let encoded = format!(
            "base64:{}",
            base64::engine::general_purpose::STANDARD.encode("极速订阅")
        );
        let mut h = HeaderMap::new();
        h.insert("profile-title", HeaderValue::from_str(&encoded).unwrap());
        assert_eq!(extract_subscription_title(&h).as_deref(), Some("极速订阅"));

        let mut h2 = HeaderMap::new();
        h2.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename*=UTF-8''Orbsi%20Pro.yaml"),
        );
        assert_eq!(extract_subscription_title(&h2).as_deref(), Some("Orbsi Pro"));
    }

    #[test]
    #[cfg(windows)]
    fn path_starts_with_ci_handles_windows_casing_and_boundary() {
        assert!(path_starts_with_ci(
            Path::new(r"C:\Users\Demo\AppData\Local\Orbsi\runtime"),
            Path::new(r"c:\users\demo\appdata\local\orbsi")
        ));
        assert!(!path_starts_with_ci(
            Path::new(r"C:\Users\Demo\AppData\Local\OrbsiBackup\runtime"),
            Path::new(r"C:\Users\Demo\AppData\Local\Orbsi")
        ));
        assert!(!path_starts_with_ci(
            Path::new(r"D:\Portable\Orbsi\data\runtime"),
            Path::new(r"C:\Users\Demo\AppData\Local\Orbsi")
        ));
    }

    #[test]
    fn summarizes_mihomo_log_using_closed_allowlist_without_raw_echo() {
        let sample = concat!(
            "time=\"2026-12-05T11:25:46.092829300+08:00\" level=info msg=\"Start initial configuration in progress\"\n",
            "time=\"2026-12-05T11:25:46.101463600+08:00\" level=info msg=\"Geodata Loader mode: memconservative\"\n",
            "time=\"2026-12-05T11:25:46.103986600+08:00\" level=warning msg=\"MMDB invalid, remove and download\"\n"
        );
        let summary = summarize_mihomo_log_text(sample);
        assert!(
            summary.contains("规则集或地理数据库"),
            "expected closed allowlist classification for MMDB error, got: {summary}"
        );
        assert!(!summary.contains("MMDB"), "raw English log line must not echo verbatim: {summary}");

        let cert_leak = "level=error msg=\"x509: certificate is valid for secret-corp.example, not node-01.vip\"";
        let cert_sum = summarize_mihomo_log_text(cert_leak);
        assert!(!cert_sum.contains("secret-corp.example"));
        assert!(!cert_sum.contains("node-01.vip"));

        let tcp_leak = "level=error msg=\"read tcp 192.168.1.9:51234->203.0.113.8:443: connectex: connection reset\"";
        let tcp_sum = summarize_mihomo_log_text(tcp_leak);
        assert!(!tcp_sum.contains("192.168.1.9"));
        assert!(!tcp_sum.contains("203.0.113.8"));

        let bind_err = "level=fatal msg=\"listen tcp 127.0.0.1:7897: bind: address already in use\"";
        assert!(summarize_mihomo_log_text(bind_err).contains("端口被占用"));
    }

    #[test]
    fn connection_traces_and_diagnostic_summary_classify_routes_without_leaking_secrets() {
        let json = r#"{
            "connections": [
                {
                    "id": "c1",
                    "metadata": { "network": "tcp", "host": "www.baidu.com", "destinationPort": "443" },
                    "chains": ["DIRECT"],
                    "rule": "RuleSet",
                    "rulePayload": "cn",
                    "upload": 120,
                    "download": 450
                },
                {
                    "id": "c2",
                    "metadata": { "network": "udp", "destinationIP": "8.8.8.8", "destinationPort": "443" },
                    "chains": ["REJECT"],
                    "rule": "RuleSet",
                    "rulePayload": "ads"
                },
                {
                    "id": "c3",
                    "metadata": { "network": "tcp", "host": "api.github.com", "destinationPort": "443" },
                    "chains": ["HK-Secret-Node-01", "PROXY"],
                    "rule": "RuleSet",
                    "rulePayload": "proxy"
                }
            ]
        }"#;
        let parsed: MihomoConnectionsResp = serde_json::from_str(json).unwrap();
        let traces = parse_connection_traces(parsed.connections.unwrap(), 10);
        assert_eq!(traces.len(), 3);
        // Newest first
        assert_eq!(traces[0].target, "api.github.com:443");
        assert_eq!(traces[0].outbound, "HK-Secret-Node-01");
        assert!(!traces[0].is_direct && !traces[0].is_reject);
        assert_eq!(traces[1].target, "8.8.8.8:443");
        assert!(traces[1].is_reject);
        assert_eq!(traces[2].target, "www.baidu.com:443");
        assert!(traces[2].is_direct);

        let settings = AppSettings {
            subscription_user_agent: Some("my-secret-ua".into()),
            ..Default::default()
        };
        let node = NodeItem {
            name: "HK-Secret-Node-01".into(),
            protocol: "VLESS".into(),
            region_code: "HK".into(),
            delay_ms: Some(128),
            delay_error: None,
            is_info: false,
        };
        let report = format_diagnostic_summary_inner(
            &settings,
            Some(&node),
            Some("Mihomo v1.19.34"),
            &traces,
        );
        assert!(report.contains("Connections: total=3 proxy=1 direct=1 reject=1"));
        assert!(!report.contains("api.github.com"));
        assert!(!report.contains("8.8.8.8"));
        assert!(report.contains("Core: 1.19.34"));
        assert!(!report.contains("HK-Secret-Node-01"));
        assert!(!report.contains("my-secret-ua"));

        // Verify transient closed/reset & rejected connections from mihomo.log merge cleanly
        // without duplicating live sockets or exposing internal `mihomo -->` fetches.
        let sample_log = concat!(
            "time=\"2026-12-13T15:40:05+08:00\" level=info msg=\"[UDP] mihomo --> 223.5.5.5:53 using DIRECT\"\n",
            "time=\"2026-12-13T15:40:06+08:00\" level=info msg=\"[TCP] 127.0.0.1:53609 --> objects.githubusercontent.com:443 match RuleSet(gfw) using PROXY[HK-Secret-Node-01]\"\n",
            "time=\"2026-12-13T15:40:07+08:00\" level=info msg=\"[UDP] 198.18.0.1:53610 --> claude.ai:443 match DomainSuffix(claude.ai) using REJECT\"\n",
            "time=\"2026-12-13T15:40:08+08:00\" level=info msg=\"[TCP] 198.18.0.1:53611 --> api.github.com:443 match RuleSet(proxy) using PROXY[HK-Secret-Node-01]\"\n",
        );
        let recent = parse_recent_log_traces(sample_log, 10);
        assert_eq!(recent.len(), 3, "internal mihomo --> DNS line must be excluded");
        assert_eq!(recent[0].target, "api.github.com:443");
        assert_eq!(recent[1].target, "claude.ai:443");
        assert!(recent[1].is_reject && !recent[1].is_active);
        assert_eq!(recent[2].target, "objects.githubusercontent.com:443");
        assert_eq!(recent[2].rule, "RuleSet · gfw");
        assert_eq!(recent[2].outbound, "HK-Secret-Node-01");
        assert!(!recent[2].is_active);

        let merged = merge_active_and_recent_traces(traces, recent, 10);
        assert_eq!(merged.len(), 5, "api.github.com:443 already in active must not duplicate");
        assert!(merged.iter().any(|c| c.target == "objects.githubusercontent.com:443" && !c.is_active));
        assert!(!summarize_mihomo_log_text(sample_log).contains("HK-Secret-Node-01"));
    }

    #[test]
    fn cloudflare_trace_parser_and_process_metadata() {
        let us_trace = "fl=12f34\nh=claude.ai\nip=203.0.113.42\nloc=US\ntls=TLSv1.3\n";
        let parsed = parse_cloudflare_trace(us_trace, 42).unwrap();
        assert_eq!(parsed.ip, "203.0.113.42");
        assert_eq!(parsed.country, "US");
        assert_eq!(parsed.latency_ms, 42);
        assert!(!parsed.ai_restricted);

        let hk_trace = "ip=198.51.100.9\nloc=hk\n";
        let restricted = parse_cloudflare_trace(hk_trace, 18).unwrap();
        assert_eq!(restricted.country, "HK");
        assert!(restricted.ai_restricted);

        let json = r#"{
            "connections": [
                {
                    "id": "p1",
                    "metadata": {
                        "network": "tcp",
                        "host": "api.anthropic.com",
                        "destinationPort": "443",
                        "process": "Claude",
                        "processPath": "/Applications/Claude.app/Contents/MacOS/Claude"
                    },
                    "chains": ["US-01", "Orbsi-AI"],
                    "rule": "RuleSet",
                    "rulePayload": "orbsi_ai_domains"
                }
            ]
        }"#;
        let traces = parse_connections_json(json, 10).unwrap();
        assert_eq!(traces.len(), 1);
        assert_eq!(traces[0].host, "api.anthropic.com");
        assert_eq!(traces[0].process, "Claude");
    }

    #[test]
    fn secret_is_high_entropy_and_log_summary_hides_dial_warnings() {
        let s1 = generate_secret().expect("OS CSPRNG should succeed");
        let s2 = generate_secret().expect("OS CSPRNG should succeed");
        assert!(s1.starts_with("orbsi-"));
        assert_eq!(s1.len(), "orbsi-".len() + 64);
        assert_ne!(s1, s2);

        let leaky_log = concat!(
            "time=\"2026-12-16T00:00:00Z\" level=warning msg=\"[TCP] dial PROXY (match RuleSet/gfw) 198.18.0.1:5000 --> secret-bank.example:443 error: dial tcp 1.2.3.4:443: i/o timeout\"\n",
            "time=\"2026-12-16T00:00:01Z\" level=error msg=\"Parse config error: proxy 'My-VIP-Node' invalid\"\n",
            "time=\"2026-12-16T00:00:02Z\" level=warning msg=\"lookup private-airport.example: no such host\"\n",
        );
        let summary = summarize_mihomo_log_text(leaky_log);
        assert!(!summary.contains("secret-bank.example"), "visited host leaked: {summary}");
        assert!(!summary.contains("1.2.3.4"), "server IP leaked: {summary}");
        assert!(!summary.contains("My-VIP-Node"), "node name leaked: {summary}");
        assert!(!summary.contains("private-airport.example"), "lookup host leaked: {summary}");

        let direct_line = "time=\"2026-12-16T00:00:03Z\" level=info msg=\"[TCP] 198.18.0.1:51234 --> baidu.com:443 using DIRECT\"";
        let trace = parse_single_log_routing_line(direct_line, 0).unwrap();
        assert_eq!(trace.rule, "DIRECT");
        assert!(trace.is_direct);
    }

    #[tokio::test]
    async fn reload_cleanup_evicts_zombie_groups_and_preserves_unchanged_ai_and_direct() {
        let (engine, _dir, _listener) = mock_engine().await;
        let mut sess = engine.active_session().await.unwrap();
        sess.primary_group = "PROXY".into();
        sess.ai_group = Some("Orbsi-AI".into());

        let mk = |id: &str, host: &str, chains: &[&str], payload: &str| MihomoConnItem {
            id: id.into(),
            chains: Some(chains.iter().map(|s| s.to_string()).collect()),
            metadata: MihomoConnMetadata { host: host.into(), ..Default::default() },
            rule: "RuleSet".into(),
            rule_payload: payload.into(),
            ..Default::default()
        };
        let list = || vec![
            mk("pin-old", "www.pinterest.com", &["DMIT-US", "PROXY"], "gfw"),
            mk("ai-stay", "api.anthropic.com", &["AI2T", "Orbsi-AI"], "orbsi_ai_domains"),
            mk("direct-stay", "wetype.weixin.qq.com", &["DIRECT"], "cn_domain"),
            mk("global-old", "example.org", &["DMIT-US", "GLOBAL"], ""),
        ];

        // Switching main subscription PROXY -> CoffeeCloud while Orbsi-AI is unchanged
        let valid: HashSet<String> = ["CoffeeCloud", "Orbsi-AI", "GLOBAL"]
            .into_iter().map(String::from).collect();
        let plan = ReloadCleanupPlan {
            mode: ReloadPlanMode::PrimaryOutlet,
            valid_groups: &valid,
            preserve_ai_group: Some("Orbsi-AI"),
            ai_domains: &[],
            user_rules: &[],
        };
        assert_eq!(stale_ids(list(), &sess, Cleanup::Reload(plan)), vec!["pin-old", "global-old"]);

        // Zombie-group safety net: even ReloadPlanMode::None evicts vanished group "PROXY"
        let none_plan = ReloadCleanupPlan {
            mode: ReloadPlanMode::None,
            valid_groups: &valid,
            preserve_ai_group: Some("Orbsi-AI"),
            ai_domains: &[],
            user_rules: &[],
        };
        assert_eq!(stale_ids(list(), &sess, Cleanup::Reload(none_plan)), vec!["pin-old"]);
    }

    #[tokio::test]
    async fn reload_cleanup_enabling_ai_outlet_retires_only_ai_flows_on_daily_group() {
        let (engine, _dir, _listener) = mock_engine().await;
        let mut sess = engine.active_session().await.unwrap();
        sess.primary_group = "CoffeeCloud".into();
        sess.ai_group = None;

        let valid: HashSet<String> = ["CoffeeCloud", "Orbsi-AI", "GLOBAL"]
            .into_iter().map(String::from).collect();
        let ai_domains = vec!["+.claude.ai".into(), "challenges.cloudflare.com".into()];
        let user_rules = vec![
            UserRule::new(UserRuleKind::DomainSuffix, "my-llm.example", UserRuleAction::Ai).unwrap(),
        ];

        let conns = vec![
            MihomoConnItem {
                id: "chatgpt".into(),
                chains: Some(vec!["TW".into(), "CoffeeCloud".into()]),
                metadata: MihomoConnMetadata { host: "chatgpt.com".into(), ..Default::default() },
                rule: "RuleSet".into(),
                rule_payload: "orbsi_ai_domains".into(),
                ..Default::default()
            },
            MihomoConnItem {
                id: "claude-sniff".into(),
                chains: Some(vec!["TW".into(), "CoffeeCloud".into()]),
                metadata: MihomoConnMetadata { sniff_host: "api.claude.ai".into(), ..Default::default() },
                rule: "RuleSet".into(),
                rule_payload: "gfw".into(),
                ..Default::default()
            },
            MihomoConnItem {
                id: "claude-proc".into(),
                chains: Some(vec!["TW".into(), "CoffeeCloud".into()]),
                metadata: MihomoConnMetadata {
                    host: "cdn.example".into(),
                    process_path: "/Applications/Claude.app/Contents/MacOS/Claude".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            MihomoConnItem {
                id: "custom-ai".into(),
                chains: Some(vec!["TW".into(), "CoffeeCloud".into()]),
                metadata: MihomoConnMetadata { host: "api.my-llm.example".into(), ..Default::default() },
                ..Default::default()
            },
            MihomoConnItem {
                id: "pinterest-keep".into(),
                chains: Some(vec!["TW".into(), "CoffeeCloud".into()]),
                metadata: MihomoConnMetadata { host: "www.pinterest.com".into(), ..Default::default() },
                rule: "RuleSet".into(),
                rule_payload: "gfw".into(),
                ..Default::default()
            },
            MihomoConnItem {
                id: "direct-keep".into(),
                chains: Some(vec!["DIRECT".into()]),
                metadata: MihomoConnMetadata { host: "chatgpt.com".into(), ..Default::default() },
                ..Default::default()
            },
        ];

        let plan = ReloadCleanupPlan {
            mode: ReloadPlanMode::AiOutlet { enabling_from_shared: true },
            valid_groups: &valid,
            preserve_ai_group: None,
            ai_domains: &ai_domains,
            user_rules: &user_rules,
        };
        assert_eq!(
            stale_ids(conns, &sess, Cleanup::Reload(plan)),
            vec!["chatgpt", "claude-sniff", "claude-proc", "custom-ai"]
        );
    }

    #[tokio::test]
    async fn reload_cleanup_user_rule_matches_all_four_kinds_and_sniff_host() {
        let (engine, _dir, _listener) = mock_engine().await;
        let sess = engine.active_session().await.unwrap();
        let valid: HashSet<String> = ["PROXY", "GLOBAL"].into_iter().map(String::from).collect();

        let conns = || vec![
            MihomoConnItem {
                id: "sniff-pin".into(),
                chains: Some(vec!["TW".into(), "PROXY".into()]),
                metadata: MihomoConnMetadata {
                    sniff_host: "i.pinimg.com".into(),
                    destination_ip: "151.101.128.84".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            MihomoConnItem {
                id: "exact-pin".into(),
                chains: Some(vec!["TW".into(), "PROXY".into()]),
                metadata: MihomoConnMetadata {
                    host: "pinimg.com".into(),
                    destination_ip: "10.20.30.40".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            MihomoConnItem {
                id: "wechat-proc".into(),
                chains: Some(vec!["DIRECT".into()]),
                metadata: MihomoConnMetadata {
                    host: "weixin.qq.com".into(),
                    process_path: "/Applications/WeChat.app/Contents/MacOS/WeChat".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            MihomoConnItem {
                id: "v6-conn".into(),
                chains: Some(vec!["TW".into(), "PROXY".into()]),
                metadata: MihomoConnMetadata {
                    destination_ip: "2607:6bc0:0:1::42".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        ];

        let run = |rule: &UserRule| {
            let plan = ReloadCleanupPlan {
                mode: ReloadPlanMode::UserRule(rule),
                valid_groups: &valid,
                preserve_ai_group: None,
                ai_domains: &[],
                user_rules: &[],
            };
            stale_ids(conns(), &sess, Cleanup::Reload(plan))
        };

        let suffix = UserRule::new(UserRuleKind::DomainSuffix, "pinimg.com", UserRuleAction::Direct).unwrap();
        assert_eq!(run(&suffix), vec!["sniff-pin", "exact-pin"]);

        let exact = UserRule::new(UserRuleKind::Domain, "pinimg.com", UserRuleAction::Direct).unwrap();
        assert_eq!(run(&exact), vec!["exact-pin"]);

        let proc_rule = UserRule::new(UserRuleKind::ProcessName, "WeChat", UserRuleAction::Direct).unwrap();
        assert_eq!(run(&proc_rule), vec!["wechat-proc"]);

        let cidr4 = UserRule::new(UserRuleKind::IpCidr, "10.0.0.0/8", UserRuleAction::Direct).unwrap();
        assert_eq!(run(&cidr4), vec!["exact-pin"]);

        let cidr6 = UserRule::new(UserRuleKind::IpCidr, "2607:6bc0::/48", UserRuleAction::Ai).unwrap();
        assert_eq!(run(&cidr6), vec!["v6-conn"]);
    }

    #[tokio::test]
    async fn reload_session_config_smart_refresh_and_close_all_connections() {
        let (engine, _dir, listener) = mock_engine().await;
        let sub_v1 = r#"
proxies:
  - { name: "剩余流量：218 GB", type: ss, server: 8.8.8.8, port: 8, cipher: aes-128-gcm, password: x }
  - { name: "TW-01", type: ss, server: 198.51.100.10, port: 443, cipher: aes-128-gcm, password: pw }
proxy-groups:
  - { name: "CoffeeCloud", type: select, proxies: ["剩余流量：218 GB", "TW-01"] }
rules:
  - MATCH,CoffeeCloud
"#;
        let sub_v2_banner_only = sub_v1.replace("218 GB", "215 GB");
        let sub_v3_rotated_ip = sub_v2_banner_only.replace("198.51.100.10", "198.51.100.20");
        let settings = AppSettings {
            use_global_rules: false,
            selected_node: Some("TW-01".into()),
            ..Default::default()
        };

        let built_v1 = build_runtime_config_with_policy(
            sub_v1,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "test".into(),
                mode: ProxyMode::Rule,
                ipv6: false,
                override_dns: false,
                tun_enable: true,
                selected_node: Some("TW-01".into()),
                global_rules_yaml: None,
                ai_outlet: None,
            },
            &RuntimePolicyOverrides::from_settings(&settings),
        ).unwrap();
        {
            let mut guard = engine.inner.lock().await;
            let sess = guard.session.as_mut().unwrap();
            sess.primary_group = built_v1.primary_group;
            sess.active_primary_node = Some("TW-01".into());
            sess.proxy_fingerprints = built_v1.proxy_fingerprints;
        }

        let live_conns = r#"{"connections":[
            {"id":"pin-tw","chains":["TW-01","CoffeeCloud"],"metadata":{"host":"www.pinterest.com"}},
            {"id":"wx-direct","chains":["DIRECT"],"metadata":{"host":"weixin.qq.com"}}
        ]}"#;

        // 1) Banner-only refresh: TW-01 definition unchanged -> ZERO connections closed!
        let mock = async {
            assert!(answer(&listener, 200, live_conns).await.starts_with("GET /connections "));
            assert!(answer(&listener, 204, "").await.starts_with("PUT /configs?force=true "));
            assert!(answer(&listener, 204, "").await.starts_with("PUT /proxies/CoffeeCloud "));
            assert!(answer(&listener, 204, "").await.starts_with("PUT /proxies/GLOBAL "));
            assert!(answer(&listener, 204, "").await.starts_with("POST /cache/dns/flush "));
        };
        let (_, res) = tokio::join!(
            mock,
            engine.reload_session_config(0, &sub_v2_banner_only, &settings, ReloadCleanup::PrimaryOutletIfChanged)
        );
        res.unwrap();

        // 2) Server IP rotated on TW-01 -> closes stale pin-tw, keeps wx-direct alive!
        let mock = async {
            assert!(answer(&listener, 200, live_conns).await.starts_with("GET /connections "));
            assert!(answer(&listener, 204, "").await.starts_with("PUT /configs?force=true "));
            assert!(answer(&listener, 204, "").await.starts_with("PUT /proxies/CoffeeCloud "));
            assert!(answer(&listener, 204, "").await.starts_with("PUT /proxies/GLOBAL "));
            assert!(answer(&listener, 204, "").await.starts_with("POST /cache/dns/flush "));
            assert!(answer(&listener, 204, "").await.starts_with("DELETE /connections/pin-tw "));
        };
        let (_, res) = tokio::join!(
            mock,
            engine.reload_session_config(0, &sub_v3_rotated_ip, &settings, ReloadCleanup::PrimaryOutletIfChanged)
        );
        res.unwrap();

        // 3) Close all active connections via DELETE /connections + DNS flush
        let mock = async {
            assert!(answer(&listener, 204, "").await.starts_with("DELETE /connections "));
            assert!(answer(&listener, 204, "").await.starts_with("POST /cache/dns/flush "));
        };
        let (_, res) = tokio::join!(mock, engine.close_all_connections());
        res.unwrap();
    }

    #[tokio::test]
    async fn in_memory_log_ring_splits_ai_vs_daily_errors_and_serves_recent_traces() {
        let shared = LogStreamShared::new();
        shared.connected_once.store(true, Ordering::Release);
        shared.push(
            "info".into(),
            "[TCP] 198.18.0.1:50001 --> claude.ai:443 match RuleSet(orbsi_ai_domains) using Orbsi-AI[US-AI]".into(),
        );
        shared.push(
            "warning".into(),
            "[TCP] dial Orbsi-AI (match RuleSet/orbsi_ai_domains) 198.18.0.1:50002 --> api.anthropic.com:443 error: i/o timeout".into(),
        );
        shared.push(
            "warning".into(),
            "[TCP] dial Daily (match Match) 198.18.0.1:50003 --> example.org:443 error: connection refused".into(),
        );
        #[cfg(not(target_os = "android"))]
        {
            let (errs, next_seq) = shared.sample_errors(0, Some("Orbsi-AI")).unwrap();
            assert_eq!(next_seq, 3);
            assert_eq!(errs.ai_proxy_routes, 1);
            assert_eq!(errs.ai_proxy_failures, 1);
            assert_eq!(errs.proxy_routes, 0);
            assert_eq!(errs.proxy_failures, 1);
            let (errs2, _) = shared.sample_errors(next_seq, Some("Orbsi-AI")).unwrap();
            assert_eq!(errs2, Errors::default());
        }
        let traces = shared.recent_traces(10);
        assert_eq!(traces.len(), 1);
        assert_eq!(traces[0].host, "claude.ai");
        assert_eq!(traces[0].outbound, "US-AI");
    }

    #[tokio::test]
    async fn active_stream_guard_detects_advancing_sse_bytes_per_outlet() {
        let (engine, _dir, listener) = mock_engine().await;
        {
            let mut g = engine.inner.lock().await;
            g.session.as_mut().unwrap().ai_group = Some("Orbsi-AI".into());
        }
        let first = r#"{"connections":[
            {"id":"ai-sse","chains":["US-AI","Orbsi-AI"],"upload":1024,"download":4096},
            {"id":"daily-idle","chains":["JP-01","PROXY"],"upload":200,"download":200}
        ]}"#;
        let second = r#"{"connections":[
            {"id":"ai-sse","chains":["US-AI","Orbsi-AI"],"upload":1024,"download":8192},
            {"id":"daily-idle","chains":["JP-01","PROXY"],"upload":200,"download":200}
        ]}"#;
        let mock = async {
            for _ in 0..3 {
                for body in [first, second] {
                    assert!(answer(&listener, 200, body).await.starts_with("GET /connections "));
                }
            }
        };
        let check = async {
            assert!(engine.has_advancing_proxy_flow(0, ProxyFlowScope::Ai).await);
            assert!(!engine.has_advancing_proxy_flow(0, ProxyFlowScope::Daily).await);
            assert!(engine.has_advancing_proxy_flow(0, ProxyFlowScope::Both).await);
        };
        tokio::join!(mock, check);
    }

    #[test]
    fn non_lan_and_non_loopback_mixed_cleanups_target_exact_connections() {
        let sess = ActiveSession {
            controller_addr: "127.0.0.1:0".into(),
            controller_secret: "t".into(),
            mode: ProxyMode::Rule,
            primary_group: "PROXY".into(),
            ai_group: None,
            ai_node_map: HashMap::new(),
            active_primary_node: None,
            active_ai_node: None,
            proxy_fingerprints: HashMap::new(),
            core_version: "t".into(),
            using_helper: false,
            helper_port: None,
            home_dir: std::path::PathBuf::new(),
            config_path: std::path::PathBuf::new(),
            log_path: std::path::PathBuf::new(),
        };
        let valid: HashSet<String> = ["PROXY".into()].into_iter().collect();
        let conns = vec![
            MihomoConnItem {
                id: "lan-direct".into(),
                chains: Some(vec!["DIRECT".into()]),
                metadata: MihomoConnMetadata {
                    conn_type: "Tun".into(),
                    source_ip: "198.18.0.1".into(),
                    host: "printer.lan".into(),
                    destination_ip: "192.168.1.9".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            MihomoConnItem {
                id: "cn-direct".into(),
                chains: Some(vec!["DIRECT".into()]),
                metadata: MihomoConnMetadata {
                    conn_type: "Tun".into(),
                    source_ip: "198.18.0.1".into(),
                    host: "www.baidu.com".into(),
                    destination_ip: "110.242.68.66".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            MihomoConnItem {
                id: "lan-mixed-client".into(),
                chains: Some(vec!["JP-01".into(), "PROXY".into()]),
                metadata: MihomoConnMetadata {
                    conn_type: "HTTP".into(),
                    source_ip: "192.168.1.42".into(),
                    host: "example.org".into(),
                    destination_ip: "93.184.216.34".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            MihomoConnItem {
                id: "local-mixed-client".into(),
                chains: Some(vec!["JP-01".into(), "PROXY".into()]),
                metadata: MihomoConnMetadata {
                    conn_type: "HTTP".into(),
                    source_ip: "127.0.0.1".into(),
                    host: "example.org".into(),
                    destination_ip: "93.184.216.34".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        ];
        let non_lan = stale_ids(
            conns.clone(),
            &sess,
            Cleanup::Reload(ReloadCleanupPlan {
                mode: ReloadPlanMode::NonLan,
                valid_groups: &valid,
                preserve_ai_group: None,
                ai_domains: &[],
                user_rules: &[],
            }),
        );
        assert_eq!(non_lan, vec!["cn-direct", "lan-mixed-client", "local-mixed-client"]);
        let non_loopback = stale_ids(
            conns,
            &sess,
            Cleanup::Reload(ReloadCleanupPlan {
                mode: ReloadPlanMode::NonLoopbackMixed,
                valid_groups: &valid,
                preserve_ai_group: None,
                ai_domains: &[],
                user_rules: &[],
            }),
        );
        assert_eq!(non_loopback, vec!["lan-mixed-client"]);
    }

    #[test]
    fn connection_traces_populate_chains_ai_flag_sni_and_dst_ip() {
        let raw = vec![MihomoConnItem {
            id: "c-ai".into(),
            upload: 1024,
            download: 4096,
            chains: Some(vec!["US-AI-01".into(), "Orbsi-AI".into()]),
            rule: "RULE-SET".into(),
            rule_payload: "orbsi_ai_domains".into(),
            metadata: MihomoConnMetadata {
                network: "tcp".into(),
                host: "api.anthropic.com".into(),
                sniff_host: "api.anthropic.com".into(),
                destination_ip: "160.79.104.10".into(),
                destination_port: "443".into(),
                process: "Claude".into(),
                ..Default::default()
            },
            ..Default::default()
        }];
        let traces = parse_connection_traces(raw, 20);
        assert_eq!(traces.len(), 1);
        let t = &traces[0];
        assert!(t.is_ai);
        assert!(!t.is_direct && !t.is_reject);
        assert_eq!(t.chains, vec!["US-AI-01", "Orbsi-AI"]);
        assert_eq!(t.sniff_host, "api.anthropic.com");
        assert_eq!(t.dst_ip, "160.79.104.10");

        let log_line = r#"time="2026-04-01T12:00:00Z" level=info msg="[TCP] 198.18.0.1:50000 --> gemini.google.com:443 match RuleSet(orbsi_ai_domains) using Orbsi-AI[US-AI-01]""#;
        let parsed = parse_single_log_routing_line(log_line, 0).expect("log line parsed");
        assert!(parsed.is_ai);
        assert_eq!(parsed.outbound, "US-AI-01");
        assert_eq!(parsed.chains, vec!["US-AI-01", "Orbsi-AI"]);
    }
}
