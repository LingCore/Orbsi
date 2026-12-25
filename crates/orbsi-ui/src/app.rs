#[cfg(not(target_os = "android"))]
pub(crate) mod network;
#[cfg(not(target_os = "android"))]
use orbsi_core::diagnostics::{Event, Reason};
use crate::profile_work::{self, ImportInput, LoadedProfile, PreparedImport, Refresh, RefreshKind};
use orbsi_core::config::{
    AppPaths, AppSettings, DelayError, DelayResult, NodeItem, ProfileMeta, ProfileSource,
    ProxyMode, ThemeMode, UserRule, UserRuleAction, UserRuleKind, effective_user_agent,
    extract_target_host, normalize_profile_name, normalize_subscription_url, normalize_user_agent,
    now_epoch_secs, parse_deep_link_subscription_url,
};
#[cfg(target_os = "android")]
use orbsi_core::android::InstalledApp;
#[cfg(target_os = "android")]
use orbsi_core::config::{AppProxyMode, normalize_package_list};
#[cfg(any(windows, target_os = "macos"))]
use orbsi_core::core_binary::locate_and_verify_core;
#[cfg(any(windows, target_os = "macos"))]
use orbsi_core::core_binary::locate_helper_exe;
use orbsi_core::mihomo::{
    ConnectionTrace, FetchedSubscription, OutletVerification, ProxyEngine, ReloadCleanup,
    TrafficSample,
};
use orbsi_core::parser::looks_like_inline_subscription_text;
use orbsi_core::updater::{
    CheckOutcome, InstallKind, ReleaseAsset, ReleaseInfo, UpdateState, check_for_update,
    detect_install_kind, download_and_verify_asset, launch_prepared_update, package_target_path,
    startup_post_update_check,
};
use orbsi_core::win_net::{
    HelperServiceState, detect_system_proxy_warning, query_helper_state,
};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(windows)]
use crate::file_dialog::pick_local_yaml_file;
use crate::format::infer_name_from_url;
#[cfg(windows)]
use crate::window_win;
use nsh_core::prelude::{background, spawn};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::mpsc::UnboundedSender;
pub const MAIN_WINDOW_TITLE: &str = "Orbsi";
pub const MINI_WINDOW_TITLE: &str = "Orbsi · 网速";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SITE_URL: &str = "https://github.com/LingCore/Orbsi";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivePane {
    Nodes,
    Import,
    Settings,
    About,
    Diagnostics,
    #[cfg(target_os = "android")]
    AppProxy,
}

impl ActivePane {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Nodes => "节点",
            Self::Import => "订阅",
            Self::Settings => "设置",
            Self::About => "关于",
            Self::Diagnostics => "连接",
            #[cfg(target_os = "android")]
            Self::AppProxy => "分应用",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerKind {
    Info,
    Success,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerAction {
    #[cfg(any(windows, target_os = "macos"))]
    InstallHelper,
    ResetGlobalRules,
    SelectFastestNode,
}

impl BannerAction {
    pub fn label_zh(self) -> &'static str {
        match self {
            #[cfg(any(windows, target_os = "macos"))]
            Self::InstallHelper => "安装 / 修复服务",
            Self::ResetGlobalRules => "恢复默认规则",
            Self::SelectFastestNode => "智能选优",
        }
    }

    pub fn into_message(self) -> Message {
        match self {
            #[cfg(any(windows, target_os = "macos"))]
            Self::InstallHelper => Message::InstallHelper,
            Self::ResetGlobalRules => Message::ResetGlobalRulesFile,
            Self::SelectFastestNode => Message::SelectFastestNode,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiagFilter {
    #[default]
    All,
    Ai,
    Proxy,
    Direct,
    Reject,
}

impl DiagFilter {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Ai => "AI 专线",
            Self::Proxy => "代理",
            Self::Direct => "直连",
            Self::Reject => "拦截",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ConnState {
    Disconnected,
    Connecting,
    Connected { core_version: String },
    Error(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UpdateStage {
    Idle,
    Downloading { received: u64, total: u64 },
    Installing,
}

#[cfg(target_os = "android")]
type PickedYaml = Option<(String, Result<String, String>)>;

pub use orbsi_core::quality::NodeDelay;
use orbsi_core::quality::is_ai_restricted_region_code;

fn ranked_probe(
    nodes: &[NodeItem], delays: &[NodeDelay], probed: &[(String, DelayResult)], ai: bool,
) -> Option<(String, u32)> {
    probed.iter().filter_map(|(name, result)| {
        let ms = result.ok()?;
        let i = nodes.iter().position(|n| n.name == *name && !n.is_info_placeholder())?;
        let restricted = ai && is_ai_restricted_region_code(&nodes[i].region_code);
        Some(((restricted, delays.get(i)?.score()?, ms, i), name.clone()))
    }).min_by_key(|v| v.0).map(|((_, _, ms, _), name)| (name, ms))
}

#[cfg(not(target_os = "android"))]
#[derive(Clone, Default, PartialEq)]
pub struct PhysicalPath {
    address: Option<String>,
    #[cfg(target_os = "macos")]
    interface: Option<String>,
}

#[cfg(not(target_os = "android"))]
impl std::fmt::Debug for PhysicalPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PhysicalPath")
    }
}

#[cfg(not(target_os = "android"))]
impl PhysicalPath {
    fn read() -> Self {
        Self {
            address: orbsi_core::win_net::primary_lan_ipv4(),
            #[cfg(target_os = "macos")]
            interface: orbsi_core::macos::primary_physical_interface(),
        }
    }

    fn update(&mut self, next: Self) -> Option<bool> {
        #[cfg(target_os = "macos")]
        let changed = next.interface.is_some() && next.interface != self.interface;
        #[cfg(not(target_os = "macos"))]
        let changed = false;
        let moved = next.address.is_some() && next.address != self.address;
        self.address = next.address;
        #[cfg(target_os = "macos")]
        if changed { self.interface = next.interface; }
        (changed || moved).then_some(changed)
    }
}

#[derive(Debug, Clone)]
pub enum Message {
    Navigate(ActivePane),
    CoreLabelReady(bool, String),
    EnvStatusReady(HelperServiceState, Option<String>),
    FlushMiniStyleSave(u64),
    OpenPane(ActivePane),
    ViewMenuRequested,
    Back,
    ToggleMini,
    ToggleMiniStyle,
    ShowMain,
    ToggleVisible,
    CloseWindow,
    ForceQuit,
    GracefulExitDone,
    Refit,
    #[cfg(target_os = "macos")]
    MacDisplay(nsh_core::desktop::DisplayId),
    MiniSpeedPollTick,
    OpenTutorial,
    TutorialNext,
    TutorialPrev,
    TutorialSkip,
    ToggleConnect,
    #[cfg(target_os = "android")]
    ExistingVpn(Option<String>),
    #[cfg(target_os = "android")]
    AndroidServiceState(orbsi_core::mihomo::AndroidVpnSnapshot),
    BootProfile(String, bool, Result<LoadedProfile, String>),
    BootAutoReconnectReady(bool),
    ConnectDone {
        gen_id: u64,
        result: Result<String, String>,
    },
    ActiveNodeProbeDone {
        gen_id: u64,
        probe_id: u64,
        node_name: String,
        delay: DelayResult,
    },
    ActiveAiProbeDone {
        token: u64,
        gen_id: u64,
        node_name: String,
        delay: DelayResult,
    },
    PingSingleNode(String),
    SingleNodePingDone {
        gen_id: u64,
        node_name: String,
        delay: DelayResult,
    },
    SelectFastestNode,
    FailoverDone {
        gen_id: u64,
        failover_gen: u64,
        #[cfg(not(target_os = "android"))]
        fallback_reason: Option<Reason>,
        reason_label: &'static str,
        probed: Vec<(String, DelayResult)>,
    },
    AiFailoverDone {
        shared_fallback: bool,
        gen_id: u64,
        failover_gen: u64,
        reason_label: &'static str,
        probed: Vec<(String, DelayResult)>,
    },
    ConfigReloaded {
        gen_id: u64,
        reload_gen: u64,
        ok_banner: Option<String>,
        fallback_raw: Arc<String>,
        result: Result<(), String>,
    },
    VerifyOutlets,
    OutletsVerified(u64, OutletVerification),
    DisconnectDone,
    SelectMode(ProxyMode),
    ModeApplied { generation: u64, mode: ProxyMode, result: Result<(), String> },
    CycleMode,
    SelectNode(String),
    SelectNodeFromRow(String),
    StepNode(i32),
    ModeSyncErr(String),
    NodeApplied(u64, String, Result<(), String>),
    StartDelayTest,
    CancelDelayTest(u64),
    DelayProgress(u64, Vec<(usize, DelayResult)>),
    DelaysDone(u64, Result<(), String>),
    NodeSearchChanged(String),
    ClearNodeSearch,
    SetRegionFilter(Option<String>),
    ToggleHideDeadNodes,
    ToggleSortByDelay,
    ToggleFavoriteNode(String),
    ToggleFavoritesOnly,
    EscapePressed,
    DismissBanner,
    ImportFromClipboard,
    ClipboardReadDone(String),
    OpenDeepLink(String),
    ConfirmDeepLinkImport,
    CancelDeepLinkImport,
    WindowMinimized(bool),
    BackgroundTaskFailed(String),
    FileDragHover(bool),
    FileDropped(Vec<String>),
    RequestDeleteProfile(String),
    CancelDeleteProfile,
    AiNodeSearchChanged(String),
    ClearAiNodeSearch,
    ToggleAiSortByDelay,
    ToggleAiHideDead,
    SelectBestAiNode,
    FlushDnsCache,
    DnsFlushed(Result<(), String>),
    ToggleRuleTester,
    RuleTestQueryChanged(String),
    RunRuleTest,
    ToggleUserRuleEnabled(usize),
    ToggleDiagPause,
    SelectDiagRow(Option<String>),
    CloseDiagConnection(String),
    DiagConnectionClosed(Result<(), String>),
    CloseAllDiagConnections,
    AllDiagConnectionsClosed(Result<(), String>),
    CopyDiagHost(String),
    QuickRouteRule {
        kind: UserRuleKind,
        value: String,
        action: UserRuleAction,
    },
    RemoveUserRule(usize),
    OpenUserRules,
    ToggleUserRulesDrawer,
    UserRuleDraftChanged(String),
    UserRuleKindChanged(UserRuleKind),
    UserRuleActionChanged(UserRuleAction),
    SubmitUserRule,
    ReloadGlobalRules,
    ToggleAutoFailover,
    ToggleClaudeProtection,
    ToggleMihomo,
    ToggleBlockAds,
    ToggleLocalProxy,
    LocalProxyPortDraftChanged(String),
    ApplyLocalProxyPort,
    ToggleAllowLan,
    CopyTerminalProxyCmd,
    UrlInputChanged(String),
    ToggleImportUa,
    ImportUaChanged(String),
    ApplyImportUaPreset(Option<&'static str>),
    DefaultUaChanged(String),
    SaveDefaultUa,
    ApplyDefaultUaPreset(Option<&'static str>),
    StartEditProfile(String),
    CancelEditProfile,
    EditProfileNameChanged(String),
    EditProfileUrlChanged(String),
    SetEditProfileAutoHours(Option<u64>),
    EditProfileUaChanged(String),
    ApplyEditProfileUaPreset(Option<&'static str>),
    SaveEditProfile,
    ToggleAiPicker,
    SetAiProfile(Option<String>),
    AiProfileLoaded(u64, String, bool, Result<LoadedProfile, String>),
    SelectAiNode(String),
    AiNodeApplied(u64, String, Result<(), String>),
    StartAiDelayTest,
    CancelAiDelayTest(u64),
    AiDelayProgress(u64, Vec<(usize, DelayResult)>),
    AiDelaysDone(u64, Result<(), String>),
    RefreshDiagnostics,
    DiagnosticsLoaded(u64, Result<Vec<ConnectionTrace>, String>),
    DiagFilterChanged(DiagFilter),
    DiagQueryChanged(String),
    ClearDiagQuery,
    CopyDiagnosticSummary,
    #[cfg(not(target_os = "android"))]
    Network(network::Action),
    #[cfg(target_os = "android")]
    LoadInstalledApps,
    #[cfg(target_os = "android")]
    InstalledAppsLoaded(Result<Vec<InstalledApp>, String>),
    #[cfg(target_os = "android")]
    SetAppProxyMode(AppProxyMode),
    #[cfg(target_os = "android")]
    ToggleAppProxyPackage(String),
    #[cfg(target_os = "android")]
    ClearAppProxyPackages,
    #[cfg(target_os = "android")]
    AppProxyQueryChanged(String),
    #[cfg(target_os = "android")]
    ClearAppProxyQuery,
    #[cfg(target_os = "android")]
    ToggleAppProxyShowSystem,
    #[cfg(target_os = "android")]
    ReconnectForAppProxy,
    SubmitUrlImport,
    UrlImportDone {
        url: String,
        explicit_name: Option<String>,
        user_agent: Option<String>,
        result: Result<FetchedSubscription, String>,
    },
    PickLocalYaml,
    LocalFilePicked(Option<PathBuf>),
    #[cfg(target_os = "android")]
    PickedDocuments(Result<Vec<(String, String)>, String>),
    #[cfg(target_os = "android")]
    PickedGlobalRules(PickedYaml),
    ActivateProfile(String),
    RefreshUrlProfile(String),
    UrlRefreshDone {
        profile_id: String,
        result: Result<FetchedSubscription, String>,
    },
    ProfilePrepared(u64, Result<PreparedImport, String>),
    RefreshDue(Refresh),
    RefreshPrepared(u64, Refresh, Result<PreparedImport, String>),
    RefreshApplied(u64, u64, Refresh, PreparedImport, Result<(), String>),
    Activated(u64, String, Result<LoadedProfile, String>),
    DeleteProfile(String),
    ToggleGlobalRules,
    OpenGlobalRulesFile,
    ResetGlobalRulesFile,
    ToggleOverrideDns,
    ToggleIpv6,
    AcceptDisclaimer,
    DeclineDisclaimer,
    OpenDisclaimerPreview,
    CloseDisclaimerPreview,
    ToggleLaunchOnStartup,
    ToggleAutoCheckUpdates,
    OpenExternalUrl(&'static str),
    CheckForUpdates(bool),
    UpdateCheckDone {
        manual: bool,
        result: Result<CheckOutcome, String>,
    },
    StartUpdateDownload,
    CancelUpdateDownload,
    UpdateProgressTick,
    UpdateDownloadDone {
        gen_id: u64,
        version: String,
        result: Result<PathBuf, String>,
    },
    UpdateHandoffReady {
        gen_id: u64,
        version: String,
        package_path: PathBuf,
    },
    SkipAvailableUpdate,
    ToggleThemeQuick,
    CycleUiScale,
    SetScale(Option<u16>),
    SetTheme(ThemeMode),
    InstallHelper,
    UninstallHelper,
    HelperOpDone(Result<String, String>),
    TrafficPollTick,
    ResetPollClock,
    #[cfg(not(target_os = "android"))]
    OsNetworkChanged,
    #[cfg(not(target_os = "android"))]
    PathSettled(u64, Instant, PhysicalPath),
    TrafficSampleReady(u64, Option<TrafficSample>, bool),
    WakeRecoveryDone(u64, bool),
    Noop,
}

#[derive(Default)]
struct BatchProbe {
    completed: usize,
    generation: u64,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

impl BatchProbe {
    fn start(&mut self) -> Option<(u64, tokio::sync::oneshot::Receiver<()>)> {
        if self.cancel.is_some() {
            return None;
        }
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        self.generation = self.generation.wrapping_add(1);
        self.completed = 0;
        self.cancel = Some(cancel);
        Some((self.generation, cancelled))
    }

    fn invalidate(&mut self) {
        self.cancel.take();
    }

    fn accept(&mut self, generation: u64, count: usize) -> bool {
        if self.generation != generation || self.cancel.is_none() { return false; }
        self.completed += count;
        true
    }

    fn finish(&mut self, generation: u64) -> bool {
        self.generation == generation && self.cancel.take().is_some()
    }
}

// Only one selector write may be in flight. Intermediate clicks are replaceable,
// including a click back to the previously confirmed node.
#[derive(Default)]
struct NodeSwitch {
    writing: Option<String>,
    queued: Option<String>,
}

impl NodeSwitch {
    fn desired(&self) -> Option<&str> {
        self.queued.as_deref().or(self.writing.as_deref())
    }

    fn request(&mut self, name: &str, current: &str, connecting: bool) -> bool {
        if self.writing.is_some() || connecting {
            let target = self.writing.as_deref().unwrap_or(current);
            self.queued = (target != name).then(|| name.to_owned());
            return false;
        }
        if name == current { return false; }
        self.writing = Some(name.to_owned());
        true
    }
}

fn select_failover_candidates(
    nodes: &[NodeItem],
    delays: &[NodeDelay],
    favorites: &[String],
    exclude: &str,
) -> Vec<String> {
    let mut out = Vec::with_capacity(12);
    let mut seen = std::collections::HashSet::new();
    seen.insert(exclude.to_string());
    let active_region = nodes
        .iter()
        .find(|n| n.name == exclude)
        .map(|n| n.region_code.as_str());

    let mut push_if_valid = |node: &NodeItem| -> bool {
        if out.len() < 12 && !node.is_info_placeholder() && seen.insert(node.name.clone()) {
            out.push(node.name.clone());
        }
        out.len() >= 12
    };

    // 1. Recent successes ordered by stability-adjusted latency
    let mut alive: Vec<(u32, &NodeItem)> = nodes
        .iter()
        .enumerate()
        .filter_map(|(i, n)| delays.get(i).and_then(NodeDelay::score).map(|ms| (ms, n)))
        .collect();
    alive.sort_by_key(|(ms, _)| *ms);
    for (_, node) in alive {
        if push_if_valid(node) {
            break;
        }
    }
    // 2. Favorite nodes
    for fav in favorites {
        if let Some(node) = nodes.iter().find(|n| &n.name == fav)
            && push_if_valid(node)
        {
            break;
        }
    }
    // 3. Same-region peers
    if let Some(reg) = active_region {
        for n in nodes {
            if n.region_code == reg && push_if_valid(n) {
                break;
            }
        }
    }
    // 4. Diverse fallback across remaining real nodes
    for n in nodes {
        if push_if_valid(n) {
            break;
        }
    }
    out
}

/// Prioritizes up to 12 healthy candidate AI nodes, strictly ranking non-AI-restricted regions
/// (US/JP/SG/TW/GB/DE/etc.) ahead of restricted regions (CN/HK/MO/RU/...).
fn select_ai_failover_candidates(
    nodes: &[NodeItem],
    delays: &[NodeDelay],
    exclude: &str,
    prefer_us: bool,
) -> Vec<String> {
    let mut out = Vec::with_capacity(12);
    let mut seen = std::collections::HashSet::new();
    let mut push_if_valid = |node: &NodeItem| -> bool {
        if out.len() >= 12 || node.is_info_placeholder() || node.name == exclude {
            return out.len() >= 12;
        }
        if seen.insert(node.name.clone()) {
            out.push(node.name.clone());
        }
        out.len() >= 12
    };
    if prefer_us {
        // The label only affects probe order, never authorization.
        for node in nodes.iter().filter(|n| n.region_code.eq_ignore_ascii_case("US")) {
            if push_if_valid(node) { return out; }
        }
    }
    let mut alive_unrestricted: Vec<(u32, &NodeItem)> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !is_ai_restricted_region_code(&n.region_code))
        .filter_map(|(i, n)| delays.get(i).and_then(NodeDelay::score).map(|ms| (ms, n)))
        .collect();
    alive_unrestricted.sort_by_key(|(ms, _)| *ms);
    for (_, node) in alive_unrestricted {
        if push_if_valid(node) {
            return out;
        }
    }
    for n in nodes {
        if !is_ai_restricted_region_code(&n.region_code) && push_if_valid(n) {
            return out;
        }
    }
    for n in nodes {
        if push_if_valid(n) {
            break;
        }
    }
    out
}

/// Enforces a 30s cooldown and at most 3 automatic failovers in any rolling 5-minute window
/// so network-wide jitter can never cause 0ms failover ping-pong storms.
fn allow_auto_failover_slot(
    last: &mut Option<Instant>,
    window: &mut VecDeque<Instant>,
    now: Instant,
) -> bool {
    if last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(30)) {
        return false;
    }
    while let Some(&front) = window.front() {
        if now.duration_since(front) >= Duration::from_secs(300) {
            window.pop_front();
        } else {
            break;
        }
    }
    if window.len() >= 3 {
        return false;
    }
    *last = Some(now);
    window.push_back(now);
    true
}

/// Bounds automatic core-crash restarts to at most 2 within a rolling 10-minute window so
/// transient OOM/signal exits self-heal cleanly without risking infinite crash loops.
fn allow_crash_restart_slot(window: &mut VecDeque<Instant>, now: Instant) -> bool {
    while let Some(&front) = window.front() {
        if now.duration_since(front) >= Duration::from_secs(600) {
            window.pop_front();
        } else {
            break;
        }
    }
    if window.len() >= 2 {
        return false;
    }
    window.push_back(now);
    true
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PendingDeepLink {
    pub raw_uri: String,
    pub url: String,
    pub name: Option<String>,
    pub scheme: String,
    pub host: String,
}

impl PendingDeepLink {
    pub(super) fn from_uri(uri: &str) -> Option<Self> {
        let (url, name) = parse_deep_link_subscription_url(uri)?;
        let (scheme, host) = {
            let (scheme_raw, after_scheme) = url.split_once("://")?;
            let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
            let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            let host_raw = if let Some(rest) = host_port.strip_prefix('[') {
                rest.split(']').next().unwrap_or(host_port)
            } else {
                host_port.split(':').next().unwrap_or(host_port)
            };
            if host_raw.is_empty() {
                return None;
            }
            (scheme_raw.to_ascii_lowercase(), host_raw.to_string())
        };
        Some(Self {
            raw_uri: uri.to_string(),
            url,
            name,
            scheme,
            host,
        })
    }
}

fn missed_health_check(misses: &mut u32, healthy: bool) -> bool {
    *misses = if healthy { 0 } else { misses.saturating_add(1) };
    *misses >= 3
}

/// Detects system sleep-wake jumps by comparing wall-clock progression against monotonic uptime
/// (which pauses during OS sleep) as well as severe process suspension gaps on desktop.
/// On Android, `Lifecycle::Background` intentionally stops UI traffic polling while the VPN
/// service stays alive in the background, so `mono_elapsed > 25s` is normal backgrounding rather
/// than OS deep sleep; only genuine wall-vs-monotonic skew indicates deep sleep there.
fn detect_sleep_wake_jump(mono_elapsed: Duration, wall_elapsed: Duration) -> bool {
    detect_sleep_wake_jump_for_platform(mono_elapsed, wall_elapsed, cfg!(target_os = "android"))
}

fn detect_sleep_wake_jump_for_platform(
    mono_elapsed: Duration,
    wall_elapsed: Duration,
    is_android: bool,
) -> bool {
    let wall_skew = wall_elapsed > mono_elapsed.saturating_add(Duration::from_secs(15));
    if is_android {
        wall_skew
    } else {
        wall_skew || mono_elapsed > Duration::from_secs(25)
    }
}

pub struct OrbsiApp {
    tx: UnboundedSender<Message>,
    pub view_menu_request: u64,
    pub mini: bool,
    #[cfg(windows)]
    pub mini_origin: Option<(i32, i32)>,
    #[cfg(windows)]
    last_main_phys_size: Option<(i32, i32)>,
    pub visible: bool,
    pub minimized: bool,
    pub display_plan: crate::window_plan::DisplayPlan,
    quitting: bool,
    traffic_pending: bool,
    env_check_ticks: u32,
    pub(super) claude_blocked: bool,
    paths: AppPaths,
    engine: ProxyEngine,
    pub(super) settings: AppSettings,
    pub(super) profiles: Vec<ProfileMeta>,
    pub(super) nodes: Arc<Vec<NodeItem>>,
    pub(super) node_delays: Arc<Vec<NodeDelay>>,
    active_raw_yaml: Option<Arc<String>>,
    providers_due: Option<u64>,
    refresh_in_flight: bool,
    subscription_retry: std::collections::HashMap<String, u64>,
    applying_providers: bool,
    pub(super) core_version_label: Option<String>,
    pub(super) helper_state: HelperServiceState,
    pub(super) system_proxy_warning: Option<String>,
    pub(super) pane: ActivePane,
    pane_history: Vec<ActivePane>,
    pub(super) conn: ConnState,
    connect_gen: u64,
    mode_request: Option<ProxyMode>,
    queued_mode: Option<ProxyMode>,
    node_switch: NodeSwitch,
    probe_id: u64,
    pub(super) loading_initial: bool,
    batch_probe: BatchProbe,
    profile_epoch: Arc<AtomicU64>,
    activation_queue: Arc<tokio::sync::Mutex<()>>,
    pending_profile: Option<String>,
    import_epoch: u64,
    pub(super) importing_busy: bool,
    pub(super) helper_busy: bool,
    pub(super) banner_msg: Option<(BannerKind, String)>,
    pub(super) banner_action: Option<BannerAction>,
    pub(super) pending_deep_link: Option<PendingDeepLink>,
    pub(super) url_draft: String,
    pub(super) import_ua_open: bool,
    pub(super) import_ua_draft: String,
    pub(super) default_ua_draft: String,
    pub(super) editing_profile_id: Option<String>,
    pub(super) edit_profile_name: String,
    pub(super) edit_profile_url: String,
    pub(super) edit_profile_auto_hours: Option<u64>,
    pub(super) edit_profile_ua: String,
    pub(super) confirm_delete_profile_id: Option<String>,
    pub(super) ai_picker_open: bool,
    pub(super) ai_nodes: Arc<Vec<NodeItem>>,
    pub(super) ai_delays: Arc<Vec<NodeDelay>>,
    pub(super) ai_node_query: String,
    pub(super) ai_sort_by_delay: bool,
    pub(super) ai_hide_dead: bool,
    ai_raw_yaml: Option<Arc<String>>,
    ai_load_gen: u64,
    ai_node_switch: NodeSwitch,
    ai_batch_probe: BatchProbe,
    mini_style_save_gen: u64,
    pub(super) node_query: String,
    pub(super) region_filter: Option<String>,
    pub(super) hide_dead_nodes: bool,
    pub(super) sort_by_delay: bool,
    pub(super) favorites_only: bool,
    pub(super) scroll_to_active_tick: u64,
    pub(super) batch_total: usize,
    auto_pick_after_batch: bool,
    failover_in_flight: bool,
    failover_gen: u64,
    last_failover_at: Option<Instant>,
    failover_window: VecDeque<Instant>,
    ai_failover_in_flight: bool,
    ai_failover_gen: u64,
    last_ai_failover_at: Option<Instant>,
    ai_failover_window: VecDeque<Instant>,
    core_crash_restarts: VecDeque<Instant>,
    reload_gen: u64,
    pub(super) outlet_checking: bool,
    pub(super) outlet_result: Option<OutletVerification>,
    outlet_check_gen: u64,
    pub(super) file_drag_hover: bool,
    pub(super) diag_connections: Arc<Vec<ConnectionTrace>>,
    pub(super) diag_loading: bool,
    pub(super) diag_error: Option<String>,
    pub(super) diag_filter: DiagFilter,
    pub(super) diag_query: String,
    pub(super) diag_paused: bool,
    pub(super) diag_selected_id: Option<String>,
    pub(super) user_rules_open: bool,
    pub(super) user_rule_draft: String,
    pub(super) user_rule_kind: UserRuleKind,
    pub(super) user_rule_action: UserRuleAction,
    pub(super) rule_tester_open: bool,
    pub(super) rule_test_query: String,
    pub(super) rule_test_result: Option<Result<orbsi_core::global_rules::DomainRouteSimulation, String>>,
    pub(super) local_proxy_port_draft: String,
    diag_gen: u64,
    diag_tick: u32,
    #[cfg(target_os = "android")]
    pub(super) installed_apps: Arc<Vec<InstalledApp>>,
    #[cfg(target_os = "android")]
    pub(super) installed_apps_loading: bool,
    #[cfg(target_os = "android")]
    pub(super) app_proxy_query: String,
    #[cfg(target_os = "android")]
    pub(super) app_proxy_show_system: bool,
    #[cfg(target_os = "android")]
    pub(super) app_proxy_dirty: bool,
    pub(super) speed_down_bps: u64,
    pub(super) speed_up_bps: u64,
    pub(super) total_down_bytes: u64,
    pub(super) total_up_bytes: u64,
    pub(super) speed_history: VecDeque<u64>,
    nic_last_sample: Option<(u64, u64, Instant)>,
    pub(super) mini_down_bps: u64,
    pub(super) mini_history: VecDeque<u64>,
    pub(super) mini_up_bps: u64,
    pub(super) disclaimer_preview_open: bool,
    pub(super) install_kind: InstallKind,
    update_state: UpdateState,
    pub(super) update_checking: bool,
    pub(super) update_available: Option<(ReleaseInfo, Option<ReleaseAsset>)>,
    pub(super) update_error: Option<String>,
    pub(super) update_status_msg: Option<String>,
    pub(super) update_stage: UpdateStage,
    update_cancel: Option<Arc<AtomicBool>>,
    update_download_gen: u64,
    update_progress_shared: Arc<(AtomicU64, AtomicU64)>,
    pub(super) tutorial_step: Option<u8>,
    traffic_miss_count: u32,
    last_poll_mono: Option<Instant>,
    last_poll_wall: Option<SystemTime>,
    #[cfg(not(target_os = "android"))]
    last_os_net_change: Option<Instant>,
    #[cfg(not(target_os = "android"))]
    physical_path: PhysicalPath,
    wake_recovering: bool,
    #[cfg(not(target_os = "android"))]
    network: network::Monitor,
}

impl OrbsiApp {
    pub fn boot(tx: UnboundedSender<Message>) -> Result<Self, String> {
        let paths = AppPaths::default_app()?;
        #[cfg(target_os = "android")]
        let engine = ProxyEngine::for_android_service(paths.clone());
        #[cfg(not(target_os = "android"))]
        let engine = ProxyEngine::new(paths.clone());
        let mut settings = paths.load_settings();
        #[cfg(windows)]
        {
            settings.launch_on_startup = window_win::is_autostart_enabled();
        }
        #[cfg(target_os = "macos")]
        {
            settings.launch_on_startup = orbsi_core::macos::is_autostart_enabled();
        }
        let silent_autostart = std::env::args().any(|a| a.eq_ignore_ascii_case("--autostart"))
            && settings.disclaimer_accepted;
        let profiles = paths.load_profiles();
        let initial = settings.active_profile_id.clone()
            .filter(|id| profiles.iter().any(|p| &p.id == id))
            .or_else(|| profiles.first().map(|p| p.id.clone()));
        settings.active_profile_id = initial.clone();
        if initial.is_none() { settings.selected_node = None; }
        if let Some(ai_id) = settings.ai_profile_id.as_deref()
            && !profiles.iter().any(|p| p.id == ai_id)
        {
            settings.ai_profile_id = None;
            settings.ai_selected_node = None;
        }
        let _ = paths.save_settings(&settings);

        let helper_state = HelperServiceState::NotInstalled;
        let system_proxy_warning = None;

        let display_plan = display_plan(settings.ui_scale_percent);
        let tutorial_step =
            (settings.disclaimer_accepted && !settings.onboarding_done).then_some(0);
        let install_kind = detect_install_kind(&paths);
        let startup_banner = startup_post_update_check(&paths, APP_VERSION).map(|n| {
            (
                if n.is_error {
                    BannerKind::Error
                } else {
                    BannerKind::Success
                },
                n.message,
            )
        });
        let update_state = UpdateState::load(&paths);
        let auto_updates = settings.auto_check_updates;
        let default_ua_draft = settings.subscription_user_agent.clone().unwrap_or_default();
        let local_proxy_port_draft = settings.local_proxy_port.unwrap_or(7897).to_string();
        let _ = paths.ensure_global_rules_file();
        #[cfg_attr(target_os = "android", allow(unused_mut))]
        let mut app = Self {
            #[cfg(not(target_os = "android"))]
            network: network::Monitor::new(paths.root.clone()),
            tx,
            view_menu_request: 0,
            mini: false,
            #[cfg(windows)]
            mini_origin: None,
            #[cfg(windows)]
            last_main_phys_size: None,
            visible: !silent_autostart,
            minimized: false,
            display_plan,
            quitting: false,
            traffic_pending: false,
            env_check_ticks: 0,
            claude_blocked: false,
            conn: ConnState::Disconnected,
            connect_gen: 0,
            mode_request: None,
            queued_mode: None,
            node_switch: NodeSwitch::default(),
            probe_id: 0,
            loading_initial: initial.is_some(),
            batch_probe: BatchProbe::default(),
            profile_epoch: Default::default(),
            activation_queue: Default::default(),
            pending_profile: None,
            import_epoch: 0,
            importing_busy: false,
            helper_busy: false,
            banner_msg: startup_banner,
            banner_action: None,
            pending_deep_link: None,
            url_draft: String::new(),
            import_ua_open: false,
            import_ua_draft: String::new(),
            default_ua_draft,
            editing_profile_id: None,
            edit_profile_name: String::new(),
            edit_profile_url: String::new(),
            edit_profile_auto_hours: None,
            edit_profile_ua: String::new(),
            confirm_delete_profile_id: None,
            ai_picker_open: false,
            ai_nodes: Arc::default(),
            ai_delays: Arc::default(),
            ai_node_query: String::new(),
            ai_sort_by_delay: false,
            ai_hide_dead: false,
            ai_raw_yaml: None,
            ai_load_gen: 0,
            ai_node_switch: NodeSwitch::default(),
            ai_batch_probe: BatchProbe::default(),
            mini_style_save_gen: 0,
            node_query: String::new(),
            region_filter: None,
            hide_dead_nodes: false,
            sort_by_delay: false,
            favorites_only: false,
            scroll_to_active_tick: 0,
            batch_total: 0,
            auto_pick_after_batch: false,
            failover_in_flight: false,
            failover_gen: 0,
            last_failover_at: None,
            failover_window: VecDeque::new(),
            ai_failover_in_flight: false,
            ai_failover_gen: 0,
            last_ai_failover_at: None,
            ai_failover_window: VecDeque::new(),
            core_crash_restarts: VecDeque::new(),
            reload_gen: 0,
            outlet_checking: false,
            outlet_result: None,
            outlet_check_gen: 0,
            file_drag_hover: false,
            diag_connections: Arc::default(),
            diag_loading: false,
            diag_error: None,
            diag_filter: DiagFilter::All,
            diag_query: String::new(),
            diag_paused: false,
            diag_selected_id: None,
            user_rules_open: false,
            user_rule_draft: String::new(),
            user_rule_kind: UserRuleKind::DomainSuffix,
            user_rule_action: UserRuleAction::Direct,
            rule_tester_open: false,
            rule_test_query: String::new(),
            rule_test_result: None,
            local_proxy_port_draft,
            diag_gen: 0,
            diag_tick: 0,
            #[cfg(target_os = "android")]
            installed_apps: Arc::default(),
            #[cfg(target_os = "android")]
            installed_apps_loading: false,
            #[cfg(target_os = "android")]
            app_proxy_query: String::new(),
            #[cfg(target_os = "android")]
            app_proxy_show_system: false,
            #[cfg(target_os = "android")]
            app_proxy_dirty: false,
            speed_down_bps: 0,
            speed_up_bps: 0,
            total_down_bytes: 0,
            total_up_bytes: 0,
            speed_history: VecDeque::from(vec![0; 24]),
            nic_last_sample: None,
            mini_down_bps: 0,
            mini_history: VecDeque::from(vec![0; 24]),
            mini_up_bps: 0,
            disclaimer_preview_open: false,
            install_kind,
            update_state,
            update_checking: false,
            update_available: None,
            update_error: None,
            update_status_msg: None,
            update_stage: UpdateStage::Idle,
            update_cancel: None,
            update_download_gen: 0,
            update_progress_shared: Arc::new((AtomicU64::new(0), AtomicU64::new(0))),
            tutorial_step,
            traffic_miss_count: 0,
            last_poll_mono: None,
            last_poll_wall: None,
            #[cfg(not(target_os = "android"))]
            last_os_net_change: None,
            #[cfg(not(target_os = "android"))]
            physical_path: PhysicalPath::default(),
            wake_recovering: false,

            paths,
            engine: engine.clone(),
            settings,
            profiles,
            nodes: Arc::default(),
            node_delays: Arc::default(),
            active_raw_yaml: None,
            providers_due: None,
            refresh_in_flight: false,
            subscription_retry: Default::default(),
            applying_providers: false,
            core_version_label: None,
            helper_state,
            system_proxy_warning,
            pane: ActivePane::Nodes,
            pane_history: Vec::new(),
        };
        #[cfg(target_os = "android")]
        {
            let service = engine.clone();
            app.perform(async move {
                let session = service.active_session().await?;
                service.is_core_alive().await.then_some(session.core_version)
            }, Message::ExistingVpn);
            let mut rx = engine.subscribe_android_state();
            let tx_state = app.tx.clone();
            spawn(async move {
                while rx.changed().await.is_ok() {
                    let snap = rx.borrow().clone();
                    if tx_state.send(Message::AndroidServiceState(snap)).is_err() {
                        break;
                    }
                }
            });
        }
        let reconnect = silent_autostart && app.settings.last_connected && initial.is_some();
        if let Some(id) = initial {
            let paths = app.paths.clone();
            let saved = app.settings.selected_node.clone();
            let target = id.clone();
            app.perform(async move {
                tokio::task::spawn_blocking(move || LoadedProfile::restore(&paths, &target, saved))
                    .await.unwrap_or_else(|_| Err("配置加载任务未完成".into()))
            }, move |result| Message::BootProfile(id, reconnect, result));
        }
        if let Some(ai_id) = app.settings.ai_profile_id.clone() {
            let paths = app.paths.clone();
            let saved_ai = app.settings.ai_selected_node.clone();
            let target = ai_id.clone();
            app.perform(async move {
                tokio::task::spawn_blocking(move || LoadedProfile::restore(&paths, &target, saved_ai))
                    .await.unwrap_or_else(|_| Err("AI 专线配置加载未完成".into()))
            }, move |result| Message::AiProfileLoaded(0, ai_id, false, result));
        }
        app.refresh_env_status();
        if !reconnect {
            app.perform(async move { engine.cleanup_orphan_helper_core().await }, |_| Message::Noop);
        }
        if auto_updates {
            #[cfg(any(test, debug_assertions))]
            let delay = if std::env::var_os("ORBSI_UPDATE_FEED").is_some() {
                Duration::from_millis(600)
            } else {
                Duration::from_secs(15)
            };
            #[cfg(not(any(test, debug_assertions)))]
            let delay = Duration::from_secs(15);
            app.perform(async move { tokio::time::sleep(delay).await }, |_| {
                Message::CheckForUpdates(false)
            });
        }
        #[cfg(not(target_os = "android"))]
        if let Some(uri) = std::env::args()
            .skip(1)
            .find(|arg| parse_deep_link_subscription_url(arg).is_some())
            && let Some(pending) = PendingDeepLink::from_uri(&uri)
        {
            // Never auto-fetch or auto-switch active subscriptions from external URI arguments;
            // always require explicit user confirmation on the Import pane (P0-2).
            app.url_draft = pending.url.clone();
            app.pending_deep_link = Some(pending);
            app.pane = ActivePane::Import;
        }
        Ok(app)
    }
    fn perform<F, T>(&self, job: F, finish: impl FnOnce(T) -> Message + 'static)
    where
        F: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let tx = self.tx.clone();
        spawn(async move {
            match background(job).await {
                Ok(out) => {
                    let _ = tx.send(finish(out));
                }
                Err(e) => {
                    let _ = tx.send(Message::BackgroundTaskFailed(format!("后台任务失败: {e}")));
                }
            }
        });
    }
    pub fn has_unskipped_update(&self) -> bool {
        let Some((info, _)) = &self.update_available else {
            return false;
        };
        self.update_state.skipped_version.as_deref() != Some(info.version.as_str())
    }

    pub(super) fn delay_progress(&self) -> Option<(u64, usize)> {
        self.testing_delays().then_some((self.batch_probe.generation, self.batch_probe.completed))
    }

    pub(super) fn testing_delays(&self) -> bool {
        self.batch_probe.cancel.is_some()
    }

    pub fn is_connected(&self) -> bool {
        matches!(self.conn, ConnState::Connected { .. })
    }

    pub fn is_connecting(&self) -> bool {
        matches!(self.conn, ConnState::Connecting)
    }

    pub fn displayed_mode(&self) -> ProxyMode {
        self.queued_mode.or(self.mode_request).unwrap_or(self.settings.mode)
    }

    pub fn active_node(&self) -> Option<&NodeItem> {
        self.active_node_index().and_then(|i| self.nodes.get(i))
    }

    pub fn active_node_index(&self) -> Option<usize> {
        let sel = self.settings.selected_node.as_deref();
        sel.and_then(|name| self.nodes.iter().position(|n| n.name == name))
            .or_else(|| self.nodes.iter().position(|n| !n.is_info_placeholder()))
            .or_else(|| (!self.nodes.is_empty()).then_some(0))
    }

    pub fn displayed_node(&self) -> Option<&NodeItem> {
        self.displayed_node_index().and_then(|i| self.nodes.get(i))
    }

    pub fn displayed_node_index(&self) -> Option<usize> {
        self.node_switch
            .desired()
            .and_then(|name| self.nodes.iter().position(|n| n.name == name))
            .or_else(|| self.active_node_index())
    }

    pub fn active_node_delay(&self) -> NodeDelay {
        self.active_node_index()
            .and_then(|i| self.node_delays.get(i).copied())
            .unwrap_or_default()
    }

    pub fn displayed_node_delay(&self) -> NodeDelay {
        self.displayed_node_index()
            .and_then(|i| self.node_delays.get(i).copied())
            .unwrap_or_default()
    }

    pub(super) fn clear_banner(&mut self) {
        self.banner_msg = None;
        self.banner_action = None;
    }

    pub(super) fn set_banner_info(&mut self, msg: impl Into<String>) {
        self.banner_msg = Some((BannerKind::Info, msg.into()));
        self.banner_action = None;
    }

    pub(super) fn set_banner_ok(&mut self, msg: impl Into<String>) {
        self.banner_msg = Some((BannerKind::Success, msg.into()));
        self.banner_action = None;
    }

    pub(super) fn set_banner_err(&mut self, msg: impl Into<String>) {
        let text = msg.into();
        let action = self.suggest_banner_action(&text);
        self.banner_msg = Some((BannerKind::Error, text));
        self.banner_action = action;
    }

    fn suggest_banner_action(&self, err: &str) -> Option<BannerAction> {
        #[cfg(any(windows, target_os = "macos"))]
        if err.contains("权限服务")
            || err.contains("orbsi-helper")
            || err.contains("LaunchDaemon")
            || err.contains("Named Pipe")
            || err.contains("管理员")
        {
            return Some(BannerAction::InstallHelper);
        }
        if err.contains("global-rules") || err.contains("全局规则") {
            return Some(BannerAction::ResetGlobalRules);
        }
        if (err.contains("不可达") || err.contains("超时"))
            && self.is_connected()
            && self.nodes.len() > 1
            && self.settings.mode != ProxyMode::Direct
        {
            return Some(BannerAction::SelectFastestNode);
        }
        None
    }

    pub fn set_nodes(&mut self, nodes: Arc<Vec<NodeItem>>) {
        let prev: std::collections::HashMap<&str, NodeDelay> = self
            .nodes
            .iter()
            .zip(self.node_delays.iter())
            .filter(|(_, d)| d.ms.is_some() || d.err.is_some())
            .map(|(n, d)| (n.name.as_str(), *d))
            .collect();
        let next_delays: Vec<NodeDelay> = nodes
            .iter()
            .map(|n| prev.get(n.name.as_str()).copied().unwrap_or_default())
            .collect();
        self.nodes = nodes;
        self.node_delays = Arc::new(next_delays);
    }

    pub fn set_ai_nodes(&mut self, nodes: Arc<Vec<NodeItem>>) {
        let prev: std::collections::HashMap<&str, NodeDelay> = self
            .ai_nodes
            .iter()
            .zip(self.ai_delays.iter())
            .filter(|(_, d)| d.ms.is_some() || d.err.is_some())
            .map(|(n, d)| (n.name.as_str(), *d))
            .collect();
        let next_delays: Vec<NodeDelay> = nodes
            .iter()
            .map(|n| prev.get(n.name.as_str()).copied().unwrap_or_default())
            .collect();
        self.ai_nodes = nodes;
        self.ai_delays = Arc::new(next_delays);
    }

    pub fn set_node_delay_by_name(&mut self, node_name: &str, result: DelayResult) {
        if let Some(idx) = self.nodes.iter().position(|n| n.name == node_name) {
            let delays = Arc::make_mut(&mut self.node_delays);
            if let Some(slot) = delays.get_mut(idx) {
                slot.apply(result);
            }
        }
    }

    pub fn set_ai_node_delay_by_name(&mut self, node_name: &str, result: DelayResult) {
        if let Some(idx) = self.ai_nodes.iter().position(|n| n.name == node_name) {
            let delays = Arc::make_mut(&mut self.ai_delays);
            if let Some(slot) = delays.get_mut(idx) {
                slot.apply(result);
            }
        }
    }

    /// Computes ordered indices of currently visible nodes matching search, region filter,
    /// favorites-only, hide-dead, and delay sort — shared by `StepNode`, filtered speedtest,
    /// and `SelectFastestNode`.
    pub fn visible_node_indices(&self) -> Vec<usize> {
        let q = self.node_query.trim().to_lowercase();
        let fav_set: std::collections::HashSet<&str> = self
            .settings
            .favorite_nodes
            .iter()
            .map(String::as_str)
            .collect();
        let reg = self.region_filter.as_deref();
        let active_name = self.displayed_node().map(|n| n.name.as_str());
        let mut order: Vec<usize> = (0..self.nodes.len())
            .filter(|&i| {
                let n = &self.nodes[i];
                if self.favorites_only && !fav_set.contains(n.name.as_str()) {
                    return false;
                }
                if let Some(r) = reg
                    && n.region_code != r
                {
                    return false;
                }
                if self.hide_dead_nodes
                    && self
                        .node_delays
                        .get(i)
                        .is_some_and(|d| d.err.is_some())
                    && active_name != Some(n.name.as_str())
                {
                    return false;
                }
                q.is_empty()
                    || n.name.to_lowercase().contains(&q)
                    || n.region_code.to_lowercase().contains(&q)
                    || n.protocol.to_lowercase().contains(&q)
            })
            .collect();
        if self.sort_by_delay {
            order.sort_by_cached_key(|&i| {
                let info = self.nodes[i].is_info_placeholder();
                let pinned = !info && fav_set.contains(self.nodes[i].name.as_str());
                let nd = self.node_delays.get(i).copied().unwrap_or_default();
                (info, !pinned, nd.ms.is_none(), nd.err.is_some(), nd.ms)
            });
        } else if !fav_set.is_empty() {
            let (mut pinned, rest): (Vec<_>, Vec<_>) = order.into_iter().partition(|&i| {
                !self.nodes[i].is_info_placeholder()
                    && fav_set.contains(self.nodes[i].name.as_str())
            });
            pinned.extend(rest);
            order = pinned;
        }
        order
    }

    /// Selects up to 12 diverse, non-placeholder backup candidate nodes for event-driven failover.
    pub(super) fn real_node_count(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| !n.is_info_placeholder())
            .count()
    }

    fn cancel_failover(&mut self) {
        self.failover_in_flight = false;
        self.failover_gen = self.failover_gen.wrapping_add(1);
    }

    fn cancel_ai_failover(&mut self) {
        self.ai_failover_in_flight = false;
        self.ai_failover_gen = self.ai_failover_gen.wrapping_add(1);
    }

    fn invalidate_outlet_check(&mut self) {
        self.outlet_checking = false;
        self.outlet_result = None;
        self.outlet_check_gen = self.outlet_check_gen.wrapping_add(1);
    }

    pub(super) fn has_dedicated_ai_outlet(&self) -> bool {
        self.settings.ai_profile_id.is_some() && !self.ai_nodes.is_empty()
    }

    pub(super) fn failover_candidates(&self, exclude: &str) -> Vec<String> {
        select_failover_candidates(
            &self.nodes,
            &self.node_delays,
            &self.settings.favorite_nodes,
            exclude,
        )
    }

    pub(super) fn trigger_auto_failover(
        &mut self,
        manual: bool,
        #[cfg(not(target_os = "android"))] fallback_reason: Option<Reason>,
        reason_label: &'static str,
    ) -> bool {
        if self.failover_in_flight || !self.is_connected() || self.nodes.len() <= 1 {
            return false;
        }
        if !manual
            && !allow_auto_failover_slot(
                &mut self.last_failover_at,
                &mut self.failover_window,
                Instant::now(),
            )
        {
            self.set_banner_info("近期已多次自动切换节点，已暂缓切换以保护当前连接，可手动点「选优」");
            return false;
        }
        let current = self
            .active_node()
            .map(|n| n.name.clone())
            .unwrap_or_default();
        let candidates = self.failover_candidates(&current);
        if candidates.is_empty() {
            return false;
        }
        self.failover_in_flight = true;
        self.failover_gen = self.failover_gen.wrapping_add(1);
        let failover_gen = self.failover_gen;
        let gen_id = self.connect_gen;
        let engine = self.engine.clone();
        let operation = engine.current_operation();
        self.set_banner_info(format!("{reason_label}，正在探测备用节点…"));
        self.perform(
            async move { engine.probe_failover_nodes(operation, &candidates).await },
            move |res| {
                let probed = res.unwrap_or_default();
                Message::FailoverDone {
                    gen_id,
                    failover_gen,
                    #[cfg(not(target_os = "android"))]
                    fallback_reason,
                    reason_label,
                    probed,
                }
            },
        );
        true
    }

    pub(super) fn trigger_ai_auto_failover(
        &mut self,
        manual: bool,
        reason_label: &'static str,
    ) -> bool {
        if self.ai_failover_in_flight
            || !self.is_connected()
            || !self.has_dedicated_ai_outlet()
            || self.ai_nodes.len() <= 1
            || self.settings.mode != ProxyMode::Rule
        {
            return false;
        }
        if !manual
            && !allow_auto_failover_slot(
                &mut self.last_ai_failover_at,
                &mut self.ai_failover_window,
                Instant::now(),
            )
        {
            return false;
        }
        let current = self
            .active_ai_node()
            .map(|n| n.name.clone())
            .unwrap_or_default();
        let us_only = self.settings.claude_us_only;
        let exclude = if manual && us_only { "" } else { &current };
        let candidates = select_ai_failover_candidates(&self.ai_nodes, &self.ai_delays, exclude, us_only);
        // Other clients use the same AI selector. Preserve their normal recovery options
        // when no US candidate verifies. The kernel still checks every Claude dial.
        let shared = (us_only && !manual).then(|| {
            select_ai_failover_candidates(&self.ai_nodes, &self.ai_delays, &current, false)
        });
        if candidates.is_empty() {
            return false;
        }
        self.ai_failover_in_flight = true;
        self.ai_failover_gen = self.ai_failover_gen.wrapping_add(1);
        let failover_gen = self.ai_failover_gen;
        let gen_id = self.connect_gen;
        let engine = self.engine.clone();
        let operation = engine.current_operation();
        self.set_banner_info(format!("{reason_label}，正在探测备用 AI 节点…"));
        self.perform(
            async move {
                let first = engine.probe_ai_failover_nodes(operation, &candidates, us_only).await;
                if first.as_ref().is_some_and(Vec::is_empty)
                    && let Some(shared) = shared
                {
                    return (engine.probe_ai_failover_nodes(operation, &shared, false).await, true);
                }
                (first, false)
            },
            move |(res, shared_fallback)| Message::AiFailoverDone {
                gen_id,
                failover_gen,
                reason_label,
                shared_fallback,
                probed: res.unwrap_or_default(),
            },
        );
        true
    }

    pub(super) fn hot_reload_or_reconnect(
        &mut self,
        cleanup: ReloadCleanup,
        ok_banner: Option<String>,
        force_restart: bool,
    ) {
        let Some(raw) = self.active_raw_yaml.clone() else {
            return;
        };
        if !self.is_connected() {
            if self.is_connecting() {
                self.start_connect(raw);
            }
            return;
        }
        if force_restart {
            self.start_connect(raw);
            return;
        }
        self.probe_id = self.probe_id.wrapping_add(1);
        self.cancel_failover();
        self.cancel_ai_failover();
        self.invalidate_outlet_check();
        self.reload_gen = self.reload_gen.wrapping_add(1);
        let reload_gen = self.reload_gen;
        let gen_id = self.connect_gen;
        self.applying_providers = true;
        let engine = self.engine.clone();
        // Resolve any in-flight desired node / AI node / mode into the hot-reload snapshot so
        // concurrent clicks are never reverted behind the UI's back by `PUT /configs`.
        let mut settings = self.settings.clone();
        if let Some(desired) = self.node_switch.desired() {
            settings.selected_node = Some(desired.to_string());
        }
        if let Some(desired_ai) = self.ai_node_switch.desired() {
            settings.ai_selected_node = Some(desired_ai.to_string());
        }
        if let Some(desired_mode) = self.queued_mode.or(self.mode_request) {
            settings.mode = desired_mode;
        }
        let operation = engine.current_operation();
        let fallback_raw = raw.clone();
        self.perform(
            async move {
                engine
                    .reload_session_config(operation, &raw, &settings, cleanup)
                    .await
            },
            move |result| Message::ConfigReloaded {
                gen_id,
                reload_gen,
                ok_banner,
                fallback_raw,
                result,
            },
        );
    }

    fn probe_active_ai_node(&mut self) {
        if self.settings.mode == ProxyMode::Direct || self.testing_ai_delays() {
            return;
        }
        let Some(ai_node) = self.active_ai_node().map(|n| n.name.clone()) else {
            return;
        };
        let token = self.ai_failover_gen;
        let gen_id = self.connect_gen;
        let engine = self.engine.clone();
        let operation = engine.current_operation();
        self.perform(
            async move {
                let delay = engine.test_single_ai_node_delay(operation, &ai_node).await;
                (ai_node, delay)
            },
            move |(node_name, delay)| Message::ActiveAiProbeDone {
                token,
                gen_id,
                node_name,
                delay,
            },
        );
    }

    fn refresh_env_status(&self) {
        self.perform(
            async move {
                tokio::task::spawn_blocking(|| (query_helper_state(), detect_system_proxy_warning()))
                    .await
                    .unwrap_or((HelperServiceState::NotInstalled, None))
            },
            |(helper, warning)| Message::EnvStatusReady(helper, warning),
        );
    }

    pub fn can_go_back(&self) -> bool {
        !self.pane_history.is_empty()
    }
    pub fn active_profile(&self) -> Option<&ProfileMeta> {
        let id = self.settings.active_profile_id.as_deref()?;
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn ai_profile(&self) -> Option<&ProfileMeta> {
        let id = self.settings.ai_profile_id.as_deref()?;
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn active_ai_node(&self) -> Option<&NodeItem> {
        self.active_ai_node_index().and_then(|i| self.ai_nodes.get(i))
    }

    pub fn active_ai_node_index(&self) -> Option<usize> {
        self.settings.ai_profile_id.as_ref()?;
        let sel = self.settings.ai_selected_node.as_deref();
        sel.and_then(|name| self.ai_nodes.iter().position(|n| n.name == name))
            .or_else(|| self.ai_nodes.iter().position(|n| !n.is_info_placeholder()))
            .or_else(|| (!self.ai_nodes.is_empty()).then_some(0))
    }

    pub fn displayed_ai_node(&self) -> Option<&NodeItem> {
        self.displayed_ai_node_index()
            .and_then(|i| self.ai_nodes.get(i))
    }

    pub fn displayed_ai_node_index(&self) -> Option<usize> {
        self.settings.ai_profile_id.as_ref()?;
        self.ai_node_switch
            .desired()
            .and_then(|name| self.ai_nodes.iter().position(|n| n.name == name))
            .or_else(|| self.active_ai_node_index())
    }

    pub fn active_ai_node_delay(&self) -> NodeDelay {
        self.active_ai_node_index()
            .and_then(|i| self.ai_delays.get(i).copied())
            .unwrap_or_default()
    }

    pub fn displayed_ai_node_delay(&self) -> NodeDelay {
        self.displayed_ai_node_index()
            .and_then(|i| self.ai_delays.get(i).copied())
            .unwrap_or_default()
    }

    pub(super) fn ai_delay_progress(&self) -> Option<(u64, usize)> {
        self.testing_ai_delays()
            .then_some((self.ai_batch_probe.generation, self.ai_batch_probe.completed))
    }

    pub(super) fn testing_ai_delays(&self) -> bool {
        self.ai_batch_probe.cancel.is_some()
    }

    #[cfg(target_os = "android")]
    fn pick_yaml(&self, finish: fn(PickedYaml) -> Message) {
        let tx = self.tx.clone();
        spawn(async move {
            use nsh_core::picker::{FilePickRequest, PickedStatus};
            let files = nsh_core::element::pick_files(FilePickRequest::default()).await;
            let picked = if let Some(file) = files.into_iter().next() {
                let content = if file.status == PickedStatus::Read {
                    let data = file.data;
                    background(async move {
                        std::str::from_utf8(data.as_ref()).map(str::to_owned)
                            .map_err(|_| "文件需要使用 UTF-8 编码".to_owned())
                    }).await.unwrap_or_else(|_| Err("文件读取任务未完成".into()))
                } else {
                    Err("文件过大或读取失败".to_owned())
                };
                Some((file.name, content))
            } else { None };
            let _ = tx.send(finish(picked));
        });
    }

    fn save_settings_quiet(&self) {
        let _ = self.paths.save_settings(&self.settings);
        #[cfg(target_os = "android")]
        {
            let paths = self.paths.clone();
            spawn(async move {
                let _ = background(async move {
                    orbsi_core::refresh_tile_from_disk(&paths);
                })
                .await;
            });
        }
    }

    fn switch_window(&mut self, mini: bool) {
        #[cfg(windows)]
        if self.mini != mini {
            let plan = self.display_plan;
            let from = if mini {
                MAIN_WINDOW_TITLE
            } else {
                MINI_WINDOW_TITLE
            };
            if let Some(hwnd) = window_win::named_hwnd(from)
                && let Some((x, y, w, h)) = window_win::get_window_rect(hwnd)
            {
                let monitor =
                    window_win::query_window_monitor_metrics(hwnd).unwrap_or(plan.monitor);
                let next = crate::window_plan::plan_for_monitor(
                    monitor,
                    window_win::read_windows_text_scale_percent(),
                    self.settings.ui_scale_percent,
                );
                let style = self.settings.mini_style;
                if mini {
                    self.last_main_phys_size = Some((w, h));
                    let (x, y, _, _) = crate::window_plan::place_mini_on_shrink_button(
                        (x, y),
                        w,
                        style,
                        next.effective_scale(),
                        monitor,
                    );
                    self.mini_origin = Some((x, y));
                } else if let Some(main) = window_win::orbsi_hwnd() {
                    let main_size = self
                        .last_main_phys_size
                        .unwrap_or((next.target_phys_w as i32, next.target_phys_h as i32));
                    let (x, y) = crate::window_plan::place_main_on_expand_button(
                        (x, y),
                        main_size,
                        style,
                        plan.effective_scale(),
                        next.effective_scale(),
                        monitor,
                    );
                    window_win::move_window_to(main, x, y);
                }
                self.display_plan = next;
            }
        }
        self.mini = mini;
        self.visible = true;
        self.nic_last_sample = None;
    }

    pub fn update(&mut self, msg: Message) {
        match msg {
            #[cfg(not(target_os = "android"))]
            Message::Network(action) => self.network_action(action),
            Message::ViewMenuRequested => {
                if !self.mini
                    && self.settings.disclaimer_accepted
                    && !self.disclaimer_preview_open
                    && self.tutorial_step.is_none()
                {
                    self.view_menu_request = self.view_menu_request.wrapping_add(1);
                }
            }
            Message::OpenPane(pane) => self.update(Message::Navigate(if self.pane == pane {
                ActivePane::Nodes
            } else {
                pane
            })),
            Message::Navigate(pane) => {
                self.clear_banner();
                if self.pane != pane {
                    if self.pane_history.last() != Some(&self.pane) {
                        self.pane_history.push(self.pane);
                    }
                    if self.pane_history.len() > 16 {
                        self.pane_history.remove(0);
                    }
                    self.pane = pane;
                }
                if pane == ActivePane::About && self.core_version_label.is_none() {
                    self.core_version_label = Some("正在校验内核…".into());
                    let paths = self.paths.clone();
                    let use_mihomo = self.settings.use_mihomo;
                    let engine_name = self.settings.engine_name();
                    self.perform(async move {
                        tokio::task::spawn_blocking(move || orbsi_core::core_binary::locate_backend(&paths, use_mihomo))
                            .await.ok().and_then(Result::ok)
                            .map(|core| format!("{engine_name} {}", core.version))
                            .unwrap_or_else(|| "内核未就绪".into())
                    }, move |label| Message::CoreLabelReady(use_mihomo, label));
                }
                if pane == ActivePane::Settings {
                    self.refresh_env_status();
                }
                if pane == ActivePane::Diagnostics {
                    self.refresh_diagnostics();
                }
                #[cfg(target_os = "android")]
                if pane == ActivePane::AppProxy && self.installed_apps.is_empty() && !self.installed_apps_loading {
                    self.load_installed_apps();
                }
            }
            Message::CoreLabelReady(use_mihomo, label) => {
                // A successful connection may have supplied the live version in the meantime.
                if !self.is_connected() && use_mihomo == self.settings.use_mihomo {
                    self.core_version_label = Some(label);
                }
            }
            Message::EnvStatusReady(helper_state, system_proxy_warning) => {
                self.helper_state = helper_state;
                self.system_proxy_warning = system_proxy_warning;
            }
            Message::FlushMiniStyleSave(gen_id) => {
                if gen_id == self.mini_style_save_gen {
                    self.save_settings_quiet();
                }
            }
            Message::Back => {
                if self.settings.disclaimer_accepted
                    && self.tutorial_step.is_none()
                    && !self.disclaimer_preview_open
                    && let Some(previous) = self.pane_history.pop()
                {
                    self.pane = previous;
                    self.clear_banner();
                }
            }
            Message::ToggleMini => self.switch_window(!self.mini),
            Message::ToggleMiniStyle => {
                self.settings.mini_style = self.settings.mini_style.toggled();
                self.mini_style_save_gen = self.mini_style_save_gen.wrapping_add(1);
                let gen_id = self.mini_style_save_gen;
                self.perform(
                    async move { tokio::time::sleep(Duration::from_millis(400)).await },
                    move |_| Message::FlushMiniStyleSave(gen_id),
                );
            }
            Message::ShowMain => self.switch_window(false),
            Message::ToggleVisible if self.mini => self.update(Message::ShowMain),
            Message::ToggleVisible => {
                self.visible = !self.visible;
            }
            Message::CloseWindow if self.mini => self.update(Message::ShowMain),
            Message::CloseWindow => {
                // Always hide to tray/menu bar on desktop X button instead of unexpectedly
                // terminating the app (especially while disconnected or mid-connecting).
                // Explicit quit remains available in Tray -> "退出 Orbsi" and macOS Cmd+Q.
                self.visible = false;
            }
            Message::ForceQuit => {
                if self.quitting {
                    return;
                }
                self.quitting = true;
                #[cfg(not(target_os = "android"))]
                self.network.record(Event::Disconnect);
                self.batch_probe.invalidate();
                let engine = self.engine.clone();
                let operation = engine.reserve_tun_operation();
                self.perform(async move { engine.stop_reserved_tun(operation).await }, |_| {
                    Message::GracefulExitDone
                });
            }
            Message::GracefulExitDone => {
                #[cfg(target_os = "android")]
                if let Err(error) = orbsi_core::finish_activity() { self.set_banner_err(error); }
                #[cfg(not(target_os = "android"))]
                nsh_core::element::desktop::quit();
            }
            Message::Refit => {
                #[cfg(target_os = "macos")]
                { self.display_plan = crate::window_plan::plan_for_monitor(self.display_plan.monitor, 100, self.settings.ui_scale_percent); }
                #[cfg(not(target_os = "macos"))]
                { self.display_plan = display_plan(self.settings.ui_scale_percent); }
            }
            #[cfg(target_os = "macos")]
            Message::MacDisplay(id) => {
                if let Some(display) = nsh_core::element::desktop::display(id) {
                    self.display_plan = crate::window_plan::plan_for_monitor(mac_monitor(&display), 100, self.settings.ui_scale_percent);
                }
            }
            Message::MiniSpeedPollTick => {
                if !self.mini || self.is_connected() {
                    return;
                }
                #[cfg(windows)]
                let sample = window_win::read_system_nic_totals();
                #[cfg(target_os = "macos")]
                let sample = orbsi_core::macos::read_system_nic_totals();
                #[cfg(not(any(windows, target_os = "macos")))]
                let sample: Option<(u64, u64)> = None;
                if let Some((rx, tx)) = sample {
                    let now = Instant::now();
                    if let Some((prev_rx, prev_tx, prev_at)) = self.nic_last_sample {
                        let dt = now.saturating_duration_since(prev_at).as_secs_f64();
                        if dt >= 0.2 {
                            self.mini_down_bps =
                                ((rx.saturating_sub(prev_rx)) as f64 / dt).round() as u64;
                            self.mini_up_bps =
                                ((tx.saturating_sub(prev_tx)) as f64 / dt).round() as u64;
                        }
                    }
                    self.mini_history.pop_front();
                    self.mini_history.push_back(self.mini_down_bps);
                    self.nic_last_sample = Some((rx, tx, now));
                }
            }
            Message::OpenTutorial => {
                self.pane = ActivePane::Nodes;
                self.disclaimer_preview_open = false;
                self.tutorial_step = Some(0);
                self.clear_banner();
            }
            Message::TutorialNext => match self.tutorial_step {
                Some(0) => {
                    self.pane = ActivePane::Nodes;
                    self.tutorial_step = Some(1);
                }
                _ => {
                    self.tutorial_step = None;
                    if !self.settings.onboarding_done {
                        self.settings.onboarding_done = true;
                        self.save_settings_quiet();
                    }
                }
            },
            Message::TutorialPrev => {
                if self.tutorial_step == Some(1) {
                    self.tutorial_step = Some(0);
                }
            }
            Message::TutorialSkip => {
                self.tutorial_step = None;
                if !self.settings.onboarding_done {
                    self.settings.onboarding_done = true;
                    self.save_settings_quiet();
                }
            }
            #[cfg(target_os = "android")]
            Message::ExistingVpn(version) => {
                if self.connect_gen == 0 && let Some(core_version) = version {
                    self.core_version_label = Some(format!("{} {core_version}", self.settings.engine_name()));
                    self.conn = ConnState::Connected { core_version };
                }
            }
            #[cfg(target_os = "android")]
            Message::AndroidServiceState(snap) => {
                use orbsi_core::mihomo::{
                    ANDROID_STATE_CONNECTED, ANDROID_STATE_CONNECTING, ANDROID_STATE_DISCONNECTED,
                };
                match snap.state {
                    ANDROID_STATE_CONNECTED => {
                        let ver = snap.core_version.unwrap_or_default();
                        if !self.is_connected() {
                            self.core_version_label = Some(format!("{} {ver}", self.settings.engine_name()));
                            self.conn = ConnState::Connected { core_version: ver };
                            self.banner_msg = None;
                            self.traffic_miss_count = 0;
                            self.last_poll_mono = Some(Instant::now());
                            self.last_poll_wall = Some(SystemTime::now());
                        }
                        if let Some(node) = snap.node_name
                            && self.nodes.iter().any(|n| n.name == node)
                            && self.settings.selected_node.as_deref() != Some(node.as_str())
                        {
                            self.settings.selected_node = Some(node);
                            self.save_settings_quiet();
                        }
                    }
                    ANDROID_STATE_CONNECTING => {
                        if matches!(self.conn, ConnState::Disconnected | ConnState::Error(_)) {
                            self.conn = ConnState::Connecting;
                            self.banner_msg = None;
                        }
                    }
                    ANDROID_STATE_DISCONNECTED => {
                        if self.is_connected() || self.is_connecting() {
                            self.settle_mode_preference();
                            self.traffic_pending = false;
                            self.wake_recovering = false;
                            self.last_poll_mono = None;
                            self.last_poll_wall = None;
                            self.new_connection_generation();
                            self.conn = ConnState::Disconnected;
                            self.speed_down_bps = 0;
                            self.speed_up_bps = 0;
                            for v in self.speed_history.iter_mut() {
                                *v = 0;
                            }
                        }
                    }
                    _ => {}
                }
            }
            Message::ToggleConnect => {
                // Clicking Earth while connecting cancels cleanly instead of stranding the user!
                if self.is_connecting() || self.is_connected() {
                    return self.start_disconnect();
                }
                if self.loading_initial { return; }
                let Some(raw_yaml) = self.active_raw_yaml.clone() else {
                    self.visible = true;
                    self.mini = false;
                    self.pane = ActivePane::Import;
                    self.set_banner_err("请先导入订阅链接或本地 YAML 配置文件，再点击地球连接");
                    return;
                };
                self.start_connect(raw_yaml)
            }
            Message::BootProfile(id, reconnect, result) => {
                if !self.loading_initial || self.settings.active_profile_id.as_ref() != Some(&id) || self.quitting {
                    return;
                }
                self.loading_initial = false;
                match result {
                    Ok(profile) => {
                        // Restoring the view must not restart an existing Android VPN,
                        // navigate away from the user's current pane, or change their selection.
                        self.settings.selected_node = profile.selected;
                        self.set_nodes(profile.nodes);
                        self.active_raw_yaml = Some(profile.raw);
                        self.providers_due = profile.next_refresh;
                        self.save_settings_quiet();
                        if reconnect && self.profile_epoch.load(Ordering::Relaxed) == 0 {
                            let engine = self.engine.clone();
                            self.perform(async move { engine.wait_boot_reconnect_ready().await }, Message::BootAutoReconnectReady);
                        }
                    }
                    Err(err) => {
                        self.set_banner_err(err);
                        if reconnect {
                            let engine = self.engine.clone();
                            self.perform(async move { engine.cleanup_orphan_helper_core().await }, |_| Message::Noop);
                        }
                    }
                }
            }
            Message::BootAutoReconnectReady(ready) => {
                if !ready || self.quitting || self.connect_gen != 0 || self.profile_epoch.load(Ordering::Relaxed) != 0
                    || !self.settings.last_connected
                    || !matches!(self.conn, ConnState::Disconnected)
                {
                    return;
                }
                let Some(raw_yaml) = self.active_raw_yaml.clone() else {
                    return;
                };
                self.start_connect_internal(raw_yaml, false)
            }

            Message::ConnectDone { gen_id, result } => {
                // Discard stale async connect results (e.g. user clicked cancel or switched profile mid-connect)
                if gen_id != self.connect_gen {
                    return;
                }
                #[cfg(not(target_os = "android"))]
                self.network.record(if result.is_ok() { Event::Connected } else { Event::ConnectFailed });
                match result {
                    Ok(ver) => {
                        self.core_version_label = Some(format!("{} {ver}", self.settings.engine_name()));
                        self.refresh_env_status();
                        self.conn = ConnState::Connected { core_version: ver };
                        #[cfg(not(target_os = "android"))]
                        {
                            let generation = self.connect_gen;
                            self.last_os_net_change = None;
                            self.perform(async { PhysicalPath::read() }, move |path| {
                                Message::Network(network::Action::Baseline(generation, path))
                            });
                        }
                        if !self.settings.last_connected {
                            self.settings.last_connected = true;
                            self.save_settings_quiet();
                        }
                        self.banner_msg = self
                            .system_proxy_warning
                            .clone()
                            .map(|w| (BannerKind::Error, w));
                        self.banner_action = None;
                        self.traffic_miss_count = 0;
                        self.last_poll_mono = Some(Instant::now());
                        self.last_poll_wall = Some(SystemTime::now());
                        self.wake_recovering = false;
                        self.outlet_result = None;
                        if let Some(mode) = self.queued_mode.take() {
                            self.update(Message::SelectMode(mode));
                        }

                        if let Some(name) = self.node_switch.queued.take() {
                            self.update(Message::SelectNode(name));
                        } else {
                            self.probe_active_node();
                        }
                        if let Some(ai_name) = self.ai_node_switch.queued.take() {
                            self.update(Message::SelectAiNode(ai_name));
                        } else {
                            self.probe_active_ai_node();
                        }
                    }
                    Err(err) => {
                        self.refresh_env_status();
                        self.visible = true;
                        self.set_banner_err(err.clone());
                        self.conn = ConnState::Error(err);
                        if let Some(name) = self.node_switch.queued.take() {
                            self.update(Message::SelectNode(name));
                        }
                        if let Some(ai_name) = self.ai_node_switch.queued.take() {
                            self.update(Message::SelectAiNode(ai_name));
                        }
                        if let Some(mode) = self.queued_mode.take() {
                            self.update(Message::SelectMode(mode));
                        }
                    }
                }
            }
            Message::ActiveNodeProbeDone {
                gen_id, probe_id,
                node_name,
                delay,
            } => {
                if gen_id != self.connect_gen || probe_id != self.probe_id || !self.is_connected() {
                    return;
                }
                #[cfg(not(target_os = "android"))]
                self.network.probed(delay);
                self.set_node_delay_by_name(&node_name, delay);
                if delay.is_err()
                    && self.settings.auto_failover
                    && self.settings.mode != ProxyMode::Direct
                {
                    #[cfg(not(target_os = "android"))]
                    self.check_network(Reason::ProbeFailed);
                    #[cfg(target_os = "android")]
                    let _ = self.trigger_auto_failover(false, "当前节点不可用");
                }
            }
            Message::ActiveAiProbeDone {
                token,
                gen_id,
                node_name,
                delay,
            } => {
                if gen_id != self.connect_gen || token != self.ai_failover_gen || !self.is_connected() {
                    return;
                }
                #[cfg(not(target_os = "android"))]
                self.network.outlet_result(true, delay, false);
                self.set_ai_node_delay_by_name(&node_name, delay);
                if delay.is_err()
                    && self.settings.auto_failover
                    && self.has_dedicated_ai_outlet()
                    && self.settings.mode == ProxyMode::Rule
                {
                    #[cfg(not(target_os = "android"))]
                    self.check_network(Reason::AiOutletTimeouts);
                    #[cfg(target_os = "android")]
                    let _ = self.trigger_ai_auto_failover(false, "当前 AI 节点不可用");
                }
            }
            Message::PingSingleNode(node_name) => {
                let is_info = self
                    .nodes
                    .iter()
                    .find(|n| n.name == node_name)
                    .is_some_and(NodeItem::is_info_placeholder);
                if !self.is_connected() || is_info {
                    return;
                }
                let gen_id = self.connect_gen;
                let engine = self.engine.clone();
                let operation = engine.current_operation();
                self.perform(
                    async move {
                        let delay = engine.test_single_node_delay(operation, &node_name).await;
                        (node_name, delay)
                    },
                    move |(node_name, delay)| Message::SingleNodePingDone {
                        gen_id,
                        node_name,
                        delay,
                    },
                );
            }
            Message::SingleNodePingDone {
                gen_id,
                node_name,
                delay,
            } => {
                if gen_id != self.connect_gen || !self.is_connected() {
                    return;
                }
                self.set_node_delay_by_name(&node_name, delay);
            }
            Message::SelectFastestNode => {
                let visible = self.visible_node_indices();
                let pool: Vec<usize> = visible
                    .into_iter()
                    .filter(|&i| !self.nodes[i].is_info_placeholder())
                    .collect();
                let best_known = pool
                    .iter()
                    .filter_map(|&i| {
                        self.node_delays
                            .get(i)
                            .and_then(|d| Some((d.score()?, d.ms?, self.nodes[i].name.clone())))
                    })
                    .min_by_key(|v| v.0)
                    .map(|(_, ms, name)| (ms, name));
                if let Some((ms, name)) = best_known {
                    self.update(Message::SelectNode(name.clone()));
                    self.set_banner_ok(format!("已选用节点：{name} ({ms}ms)"));
                    return;
                }
                if self.is_connected() {
                    if !self.trigger_auto_failover(
                        true,
                        #[cfg(not(target_os = "android"))]
                        None,
                        "正在智能选优",
                    ) {
                        self.set_banner_info("暂无可切换的其他节点");
                    }
                } else if !self.nodes.is_empty() {
                    self.auto_pick_after_batch = true;
                    self.set_banner_info("正在测速并自动选优…");
                    self.update(Message::StartDelayTest);
                }
            }
            Message::FailoverDone {
                gen_id,
                failover_gen,
                #[cfg(not(target_os = "android"))]
                fallback_reason,
                reason_label,
                probed,
            } => {
                if gen_id != self.connect_gen
                    || failover_gen != self.failover_gen
                    || !self.is_connected()
                    || self.wake_recovering
                    || self.settings.mode == ProxyMode::Direct
                {
                    return;
                }
                self.failover_in_flight = false;
                for (name, delay) in &probed {
                    self.set_node_delay_by_name(name, *delay);
                }
                let best = ranked_probe(&self.nodes, &self.node_delays, &probed, false);
                #[cfg(not(target_os = "android"))]
                self.network.record_selection(false, &probed, best.as_ref().map(|v| v.1));
                if let Some((best_name, best_ms)) = best {
                    self.set_banner_ok(format!(
                        "{reason_label}，已切换至 {best_name} ({best_ms}ms)"
                    ));
                    self.update(Message::SelectNode(best_name));
                } else {
                    #[cfg(not(target_os = "android"))]
                    if let Some(reason) = fallback_reason
                        && matches!(
                            reason,
                            Reason::Wake | Reason::NetworkReturned | Reason::AdapterLost
                        )
                    {
                        self.restart_network(reason);
                        return;
                    }
                    self.set_banner_err("探测的候选节点均不可达，已保持连接不断开，请检查网络或更新订阅");
                }
            }
            Message::AiFailoverDone {
                shared_fallback,
                gen_id,
                failover_gen,
                reason_label,
                probed,
            } => {
                if gen_id != self.connect_gen
                    || failover_gen != self.ai_failover_gen
                    || !self.is_connected()
                    || self.wake_recovering
                    || !self.has_dedicated_ai_outlet()
                    || self.settings.mode != ProxyMode::Rule
                {
                    return;
                }
                self.ai_failover_in_flight = false;
                for (name, delay) in &probed {
                    self.set_ai_node_delay_by_name(name, *delay);
                }
                let best = ranked_probe(&self.ai_nodes, &self.ai_delays, &probed, true);
                #[cfg(not(target_os = "android"))]
                self.network.record_selection(true, &probed, best.as_ref().map(|v| v.1));
                if let Some((best_name, best_ms)) = best {
                    if shared_fallback {
                        self.set_banner_info("正在为其他应用切换 AI 专线，Claude 仍需核验美国出口");
                    } else {
                        self.set_banner_ok(format!("{reason_label}，正在切换 AI 专线 ({best_ms}ms)"));
                    }
                    self.update(Message::SelectAiNode(best_name));
                } else {
                    self.set_banner_err(if self.settings.claude_us_only {
                        "未找到经核验的美国出口，Claude 将继续受保护"
                    } else {
                        "备用 AI 节点均不可达，已保持日常出口不受影响"
                    });
                }
            }
            Message::ConfigReloaded {
                gen_id,
                reload_gen,
                ok_banner,
                fallback_raw,
                result,
            } => {
                if gen_id != self.connect_gen || reload_gen != self.reload_gen || self.quitting {
                    return;
                }
                self.applying_providers = false;
                match result {
                    Ok(()) => {
                        self.invalidate_outlet_check();
                        if let Some(msg) = ok_banner {
                            self.set_banner_ok(msg);
                        }
                        if let Some(mode) = self.queued_mode.take() {
                            self.update(Message::SelectMode(mode));
                        }
                        if let Some(node) = self.node_switch.queued.take() {
                            self.update(Message::SelectNode(node));
                        }
                        if let Some(ai_node) = self.ai_node_switch.queued.take() {
                            self.update(Message::SelectAiNode(ai_node));
                        } else {
                            self.probe_active_ai_node();
                        }
                    }
                    Err(_) => {
                        // Graceful fallback to full TUN reconnect only if live config swap fails.
                        self.set_banner_info("热重载未完成，正在平滑重连…");
                        self.start_connect(fallback_raw);
                    }
                }
            }
            Message::VerifyOutlets => {
                if !self.is_connected() || self.outlet_checking {
                    return;
                }
                self.outlet_checking = true;
                self.outlet_check_gen = self.outlet_check_gen.wrapping_add(1);
                let check_gen = self.outlet_check_gen;
                let engine = self.engine.clone();
                let protected = self.settings.claude_us_only;
                self.perform(
                    async move { engine.verify_outlets(protected).await },
                    move |res| Message::OutletsVerified(check_gen, res),
                );
            }
            Message::OutletsVerified(check_gen, res) => {
                if check_gen != self.outlet_check_gen || !self.is_connected() {
                    return;
                }
                self.outlet_checking = false;
                self.outlet_result = Some(res);
            }
            Message::DisconnectDone => {
                self.refresh_env_status();
            }

            Message::SelectMode(mode) => {
                if self.is_connecting() || self.applying_providers || self.mode_request.is_some() {
                    self.queued_mode = Some(mode);
                    return;
                }
                if self.settings.mode == mode {
                    return;
                }
                let prev_mode = self.settings.mode;
                if self.is_connected() {
                    self.probe_id = self.probe_id.wrapping_add(1);
                    self.cancel_failover();
                    self.invalidate_outlet_check();
                    // Switching between Rule <-> Global <-> Direct changes active rules and DNS
                    // (`nameserver`, `fake-ip-filter`, `nameserver-policy`, Safe Global rules).
                    // Hot-reload via `PUT /configs?force=false` so rules & DNS stay 100% in sync
                    // without dropping TUN.
                    let needs_dns_reload = prev_mode != mode && self.active_raw_yaml.is_some();
                    if needs_dns_reload {
                        self.settings.mode = mode;
                        #[cfg(not(target_os = "android"))]
                        self.network.record(Event::Mode { mode });
                        self.save_settings_quiet();
                        self.hot_reload_or_reconnect(ReloadCleanup::Mode(mode), None, false);
                        return;
                    }
                    self.mode_request = Some(mode);
                    let generation = self.connect_gen;
                    let engine = self.engine.clone();
                    self.perform(
                        async move { engine.set_mode(mode).await },
                        move |result| Message::ModeApplied { generation, mode, result },
                    );
                } else {
                    self.settings.mode = mode;
                    self.save_settings_quiet();
                }
            }
            Message::ModeApplied { generation, mode, result } => {
                if generation != self.connect_gen || self.mode_request != Some(mode) {
                    return;
                }
                self.mode_request = None;
                match result {
                    Ok(()) => {
                        self.settings.mode = mode;
                        #[cfg(not(target_os = "android"))]
                        self.network.record(Event::Mode { mode });
                        self.save_settings_quiet();
                    }
                    Err(error) => self.set_banner_err(error),
                }
                if let Some(latest) = self.queued_mode.take() && latest != mode {
                    self.update(Message::SelectMode(latest));
                }
            }
            Message::CycleMode => {
                let next = match self.queued_mode.or(self.mode_request).unwrap_or(self.settings.mode) {
                    ProxyMode::Rule => ProxyMode::Global,
                    ProxyMode::Global => ProxyMode::Direct,
                    ProxyMode::Direct => ProxyMode::Rule,
                };
                self.update(Message::SelectMode(next))
            }
            Message::StepNode(delta) => {
                if self.pane != ActivePane::Nodes
                    || self.nodes.is_empty()
                    || self.ai_picker_open
                    || self.user_rules_open
                    || self.pending_deep_link.is_some()
                    || self.disclaimer_preview_open
                    || self.tutorial_step.is_some()
                    || !self.settings.disclaimer_accepted
                {
                    return;
                }
                let visible: Vec<usize> = self
                    .visible_node_indices()
                    .into_iter()
                    .filter(|&i| !self.nodes[i].is_info_placeholder())
                    .collect();
                if visible.is_empty() {
                    return;
                }
                let desired = self
                    .node_switch
                    .desired()
                    .or(self.settings.selected_node.as_deref());
                let cur_pos = desired
                    .and_then(|name| visible.iter().position(|&i| self.nodes[i].name == name))
                    .unwrap_or(0);
                let len = visible.len() as i32;
                let next_pos = ((cur_pos as i32 + delta).rem_euclid(len)) as usize;
                let next_name = self.nodes[visible[next_pos]].name.clone();
                self.update(Message::SelectNode(next_name))
            }
            Message::SelectNode(name) => self.select_node_inner(name, true),
            Message::SelectNodeFromRow(name) => self.select_node_inner(name, false),
            Message::NodeApplied(gen_id, name, result) => {
                if gen_id != self.connect_gen || !self.is_connected() ||
                    self.node_switch.writing.as_ref() != Some(&name) { return; }
                self.node_switch.writing = None;
                #[cfg(not(target_os = "android"))]
                self.network.record(Event::NodeSwitch { ok: result.is_ok() });
                if result.is_ok() {
                    self.settings.selected_node = Some(name);
                    self.save_settings_quiet();
                }
                if let Some(next) = self.node_switch.queued.take()
                    && self.settings.selected_node.as_ref() != Some(&next)
                {
                    return self.select_node_inner(next, false);
                }
                if let Err(err) = result {
                    self.set_banner_err(err);
                } else {
                    self.probe_active_node();
                }
            }
            Message::ModeSyncErr(e) => self.set_banner_err(e),

            Message::StartDelayTest => {
                if self.testing_delays() || self.nodes.is_empty() {
                    return;
                }
                let Some(raw_yaml) = self.active_raw_yaml.clone() else { return };
                let filtered: Vec<usize> = self
                    .visible_node_indices()
                    .into_iter()
                    .filter(|&i| !self.nodes[i].is_info_placeholder())
                    .collect();
                let target_indices: Vec<usize> = if filtered.is_empty() {
                    (0..self.nodes.len()).collect()
                } else {
                    filtered
                };
                let subset: Vec<NodeItem> = target_indices
                    .iter()
                    .map(|&i| self.nodes[i].clone())
                    .collect();
                let Some((generation, cancelled)) = self.batch_probe.start() else { return };
                self.batch_total = subset.len();
                let engine = self.engine.clone();
                let settings = self.settings.clone();
                let live = self.is_connected();
                #[cfg(not(target_os = "android"))]
                {
                    self.network.batch_live = live;
                    self.network.counts = Default::default();
                    self.network.record(Event::BatchStart { live, nodes: subset.len() });
                }
                self.probe_id = self.probe_id.wrapping_add(1);
                let tx = self.tx.clone();
                self.perform(
                    async move {
                        tokio::select! {
                            biased;
                            _ = cancelled => None,
                            res = engine.test_nodes_delay(&raw_yaml, &settings, &subset, live, move |chunk| {
                                let remapped: Vec<(usize, DelayResult)> = chunk
                                    .into_iter()
                                    .filter_map(|(sub_i, r)| target_indices.get(sub_i).copied().map(|orig| (orig, r)))
                                    .collect();
                                if !remapped.is_empty() {
                                    let _ = tx.send(Message::DelayProgress(generation, remapped));
                                }
                            }) => Some(res),
                        }
                    },
                    move |result| result.map_or(Message::Noop, |res| Message::DelaysDone(generation, res)),
                )
            }
            Message::CancelDelayTest(generation) => {
                self.auto_pick_after_batch = false;
                if self.batch_probe.finish(generation) {
                    #[cfg(not(target_os = "android"))]
                    self.finish_batch(false);
                }
            }
            Message::DelayProgress(generation, chunk) => {
                if !self.batch_probe.accept(generation, chunk.len()) { return; }
                let delays = Arc::make_mut(&mut self.node_delays);
                for (index, delay) in chunk {
                    #[cfg(not(target_os = "android"))]
                    self.network.counts.add(delay);
                    if let Some(slot) = delays.get_mut(index) { slot.apply(delay); }
                }
            }
            Message::DelaysDone(generation, result) => {
                if !self.batch_probe.finish(generation) { return; }
                let auto_pick = std::mem::take(&mut self.auto_pick_after_batch);
                #[cfg(not(target_os = "android"))]
                self.finish_batch(result.is_ok());
                if let Err(err) = result {
                    self.set_banner_err(err);
                } else {
                    let best = self
                        .nodes
                        .iter()
                        .enumerate()
                        .filter(|(_, n)| !n.is_info_placeholder())
                        .filter_map(|(i, n)| {
                            self.node_delays
                                .get(i)
                                .and_then(|d| Some((if auto_pick { d.score()? } else { d.ms? }, d.ms?, n.name.clone())))
                        })
                        .min_by_key(|v| v.0)
                        .map(|(_, ms, name)| (ms, name));
                    let alive_cnt = self.node_delays.iter().filter(|d| d.ms.is_some()).count();
                    if auto_pick {
                        if let Some((ms, name)) = best {
                            self.update(Message::SelectNode(name.clone()));
                            self.set_banner_ok(format!("已自动选用节点：{name} ({ms}ms)"));
                        } else {
                            self.set_banner_err("测速完成，未发现可用节点");
                        }
                    } else if let Some((ms, name)) = best {
                        self.set_banner_ok(format!(
                            "测速完成：{alive_cnt} 个可用 · 最快 {name} ({ms}ms)"
                        ));
                    }
                }
            }
            Message::NodeSearchChanged(q) => {
                self.node_query = q;
            }
            Message::ClearNodeSearch => {
                self.node_query.clear();
            }
            Message::SetRegionFilter(reg) => {
                self.region_filter = if self.region_filter == reg { None } else { reg };
            }
            Message::ToggleHideDeadNodes => {
                self.hide_dead_nodes = !self.hide_dead_nodes;
            }
            Message::ToggleSortByDelay => {
                self.sort_by_delay = !self.sort_by_delay;
            }
            Message::ToggleFavoriteNode(name) => {
                self.settings.toggle_favorite_node(&name);
                if self.favorites_only
                    && !self
                        .nodes
                        .iter()
                        .any(|n| self.settings.is_favorite_node(&n.name))
                {
                    self.favorites_only = false;
                }
                self.save_settings_quiet();
            }
            Message::ToggleFavoritesOnly => {
                self.favorites_only = !self.favorites_only;
            }
            Message::EscapePressed => match self.pane {
                ActivePane::Nodes => {
                    if self.ai_picker_open {
                        if !self.ai_node_query.is_empty() {
                            self.ai_node_query.clear();
                        } else {
                            self.ai_picker_open = false;
                        }
                    } else if !self.node_query.is_empty() {
                        self.node_query.clear();
                    } else if self.region_filter.is_some() {
                        self.region_filter = None;
                    }
                }
                ActivePane::Import => {
                    if self.pending_deep_link.is_some() {
                        self.update(Message::CancelDeepLinkImport);
                    } else if self.editing_profile_id.is_some()
                        || self.confirm_delete_profile_id.is_some()
                    {
                        self.editing_profile_id = None;
                        self.confirm_delete_profile_id = None;
                    } else {
                        self.update(Message::Navigate(ActivePane::Nodes));
                    }
                }
                ActivePane::Diagnostics => {
                    if self.diag_selected_id.is_some() {
                        self.diag_selected_id = None;
                    } else if self.rule_tester_open {
                        self.rule_tester_open = false;
                    } else if self.user_rules_open {
                        self.user_rules_open = false;
                    } else if !self.diag_query.is_empty() {
                        self.diag_query.clear();
                    } else {
                        self.update(Message::Navigate(ActivePane::Nodes));
                    }
                }
                _ => self.update(Message::Navigate(ActivePane::Nodes)),
            },
            Message::DismissBanner => {
                self.clear_banner();
            }
            Message::ImportFromClipboard => {
                if self.importing_busy {
                    return;
                }
                let tx = self.tx.clone();
                spawn(async move {
                    let clip = nsh_core::element::clipboard_string().await;
                    let _ = tx.send(Message::ClipboardReadDone(clip));
                });
            }
            Message::ClipboardReadDone(raw) => {
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() {
                    self.set_banner_err("剪贴板为空，请先复制订阅链接或节点内容");
                    return;
                }
                self.url_draft = trimmed;
                self.pane = ActivePane::Import;
                self.update(Message::SubmitUrlImport);
            }
            Message::FileDragHover(hovering) => {
                self.file_drag_hover = hovering;
            }
            Message::FileDropped(uris) => {
                self.file_drag_hover = false;
                if self.importing_busy {
                    return;
                }
                let picked = uris.into_iter().find_map(|raw| {
                    let path = url::Url::parse(&raw)
                        .ok()
                        .and_then(|u| u.to_file_path().ok())
                        .unwrap_or_else(|| PathBuf::from(&raw));
                    let ext = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.to_ascii_lowercase());
                    matches!(ext.as_deref(), Some("yaml" | "yml" | "txt")).then_some(path)
                });
                if let Some(path) = picked {
                    self.begin_import();
                    self.update(Message::LocalFilePicked(Some(path)));
                } else {
                    self.set_banner_err("请拖入 .yaml / .yml 配置文件");
                }
            }
            Message::RequestDeleteProfile(id) => {
                self.confirm_delete_profile_id = Some(id);
            }
            Message::CancelDeleteProfile => {
                self.confirm_delete_profile_id = None;
            }
            Message::AiNodeSearchChanged(q) => {
                self.ai_node_query = q;
            }
            Message::ClearAiNodeSearch => {
                self.ai_node_query.clear();
            }
            Message::ToggleAiSortByDelay => {
                self.ai_sort_by_delay = !self.ai_sort_by_delay;
            }
            Message::ToggleAiHideDead => {
                self.ai_hide_dead = !self.ai_hide_dead;
            }
            Message::SelectBestAiNode => {
                if !self.has_dedicated_ai_outlet() {
                    return;
                }
                if self.settings.claude_us_only {
                    // Cached latency or a region label cannot authorize an AI smart pick.
                    if !self.is_connected() || self.settings.mode != ProxyMode::Rule {
                        self.set_banner_info("请先在规则模式下连接，再核验 AI 专线出口");
                    } else if !self.trigger_ai_auto_failover(true, "正在为 AI 专线智能选优") {
                        self.set_banner_info("暂无可核验的其他 AI 节点");
                    }
                    return;
                }
                let best_unrestricted = self
                    .ai_nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| {
                        !n.is_info_placeholder() && !is_ai_restricted_region_code(&n.region_code)
                    })
                    .filter_map(|(i, n)| {
                        self.ai_delays
                            .get(i)
                            .and_then(|d| Some((d.score()?, d.ms?, n.name.clone())))
                    })
                    .min_by_key(|v| v.0)
                    .map(|(_, ms, name)| (ms, name));
                if let Some((ms, name)) = best_unrestricted {
                    self.update(Message::SelectAiNode(name.clone()));
                    self.set_banner_ok(format!("AI 专线已切至最优非受限节点：{name} ({ms}ms)"));
                    return;
                }
                let best_any = self
                    .ai_nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| !n.is_info_placeholder())
                    .filter_map(|(i, n)| {
                        self.ai_delays
                            .get(i)
                            .and_then(|d| Some((d.score()?, d.ms?, n.name.clone())))
                    })
                    .min_by_key(|v| v.0)
                    .map(|(_, ms, name)| (ms, name));
                if let Some((ms, name)) = best_any {
                    self.update(Message::SelectAiNode(name.clone()));
                    self.set_banner_info(format!("AI 专线已切至 {name} ({ms}ms，建议选择非受限地区)"));
                    return;
                }
                if self.is_connected() && self.settings.mode == ProxyMode::Rule {
                    if !self.trigger_ai_auto_failover(true, "正在为 AI 专线智能选优") {
                        self.set_banner_info("暂无可切换的其他 AI 节点");
                    }
                } else if !self.ai_nodes.is_empty() {
                    self.set_banner_info("正在测速 AI 专线节点…");
                    self.update(Message::StartAiDelayTest);
                }
            }
            Message::FlushDnsCache => {
                if !self.is_connected() {
                    self.set_banner_info("当前未连接，连接后即可刷新 DNS 与 Fake-IP 缓存");
                    return;
                }
                self.set_banner_info("正在刷新 DNS 与 Fake-IP 缓存…");
                let engine = self.engine.clone();
                self.perform(
                    async move { engine.flush_dns_and_fakeip().await },
                    Message::DnsFlushed,
                );
            }
            Message::DnsFlushed(res) => match res {
                Ok(()) => self.set_banner_ok("已清空 DNS 与 Fake-IP 缓存，新请求将重新解析"),
                Err(e) => self.set_banner_err(e),
            },
            Message::ToggleRuleTester => {
                self.rule_tester_open = !self.rule_tester_open;
                if self.rule_tester_open {
                    self.user_rules_open = false;
                }
            }
            Message::RuleTestQueryChanged(q) => {
                self.rule_test_query = q;
                if self.rule_test_query.trim().is_empty() {
                    self.rule_test_result = None;
                }
            }
            Message::RunRuleTest => {
                self.rule_test_result = Some(orbsi_core::global_rules::simulate_domain_route(
                    &self.rule_test_query,
                    &self.settings,
                    self.has_dedicated_ai_outlet(),
                ));
            }
            Message::ToggleUserRuleEnabled(idx) => {
                if let Some(toggled) = self.settings.toggle_user_rule(idx) {
                    self.save_settings_quiet();
                    if self.rule_tester_open && !self.rule_test_query.trim().is_empty() {
                        self.rule_test_result = Some(
                            orbsi_core::global_rules::simulate_domain_route(
                                &self.rule_test_query,
                                &self.settings,
                                self.has_dedicated_ai_outlet(),
                            ),
                        );
                    }
                    let state_txt = if toggled.enabled { "已启用" } else { "已暂停" };
                    let msg = format!("{state_txt}自定义规则「{}」", toggled.value);
                    let cleanup = ReloadCleanup::UserRule(toggled);
                    if self.is_connected() || self.is_connecting() {
                        self.hot_reload_or_reconnect(cleanup, Some(msg), false);
                    } else {
                        self.set_banner_ok(msg);
                    }
                }
            }
            Message::ToggleDiagPause => {
                self.diag_paused = !self.diag_paused;
                if !self.diag_paused && self.pane == ActivePane::Diagnostics {
                    self.refresh_diagnostics();
                }
            }
            Message::SelectDiagRow(id) => {
                self.diag_selected_id = if self.diag_selected_id == id { None } else { id };
            }
            Message::CloseDiagConnection(id) => {
                let engine = self.engine.clone();
                self.perform(
                    async move { engine.close_connection(&id).await },
                    Message::DiagConnectionClosed,
                );
            }
            Message::DiagConnectionClosed(res) => match res {
                Ok(()) => {
                    self.diag_selected_id = None;
                    self.set_banner_ok("已断开该连接");
                    self.refresh_diagnostics();
                }
                Err(e) => self.set_banner_err(e),
            },
            Message::CloseAllDiagConnections => {
                let engine = self.engine.clone();
                self.perform(
                    async move { engine.close_all_connections().await },
                    Message::AllDiagConnectionsClosed,
                );
            }
            Message::AllDiagConnectionsClosed(res) => match res {
                Ok(()) => {
                    self.diag_selected_id = None;
                    self.set_banner_ok("已断开全部活动连接（TUN 未中断）");
                    self.refresh_diagnostics();
                }
                Err(e) => self.set_banner_err(e),
            },
            Message::CopyDiagHost(host) => {
                drop(nsh_core::element::set_clipboard(host.clone()));
                self.set_banner_ok(format!("已复制：{host}"));
            }
            Message::QuickRouteRule {
                kind,
                value,
                action,
            } => {
                let cleaned = if matches!(kind, UserRuleKind::DomainSuffix | UserRuleKind::Domain) {
                    extract_target_host(&value)
                } else {
                    value
                };
                match UserRule::new(kind, &cleaned, action) {
                    Ok(rule) => {
                        let summary = format!(
                            "已设置「{}」→ {}（热生效）",
                            rule.value,
                            rule.action.label_zh()
                        );
                        let cleanup = ReloadCleanup::UserRule(rule.clone());
                        self.settings.upsert_user_rule(rule);
                        self.save_settings_quiet();
                        self.diag_selected_id = None;
                        if self.is_connected() || self.is_connecting() {
                            self.set_banner_info("正在热应用自定义分流规则…");
                            self.hot_reload_or_reconnect(cleanup, Some(summary), false);
                        } else {
                            self.set_banner_ok(summary);
                        }
                    }
                    Err(e) => self.set_banner_err(e),
                }
            }
            Message::RemoveUserRule(idx) => {
                if let Some(removed) = self.settings.remove_user_rule(idx) {
                    self.save_settings_quiet();
                    let msg = format!("已移除自定义规则「{}」", removed.value);
                    let cleanup = ReloadCleanup::UserRule(removed);
                    if self.is_connected() || self.is_connecting() {
                        self.hot_reload_or_reconnect(cleanup, Some(msg), false);
                    } else {
                        self.set_banner_ok(msg);
                    }
                }
            }
            Message::OpenUserRules => {
                self.user_rules_open = true;
                self.rule_tester_open = false;
                self.update(Message::Navigate(ActivePane::Diagnostics));
            }
            Message::ToggleUserRulesDrawer => {
                self.user_rules_open = !self.user_rules_open;
                if self.user_rules_open {
                    self.rule_tester_open = false;
                }
            }
            Message::UserRuleDraftChanged(v) => {
                self.user_rule_draft = v;
            }
            Message::UserRuleKindChanged(k) => {
                self.user_rule_kind = k;
            }
            Message::UserRuleActionChanged(a) => {
                self.user_rule_action = a;
            }
            Message::SubmitUserRule => {
                let draft = self.user_rule_draft.trim().to_string();
                if draft.is_empty() {
                    self.set_banner_err("请输入域名、进程名或 IP 网段");
                    return;
                }
                let kind = self.user_rule_kind;
                let action = self.user_rule_action;
                if let Err(e) = UserRule::new(kind, &draft, action) {
                    self.set_banner_err(e);
                    return;
                }
                self.user_rule_draft.clear();
                self.update(Message::QuickRouteRule {
                    kind,
                    value: draft,
                    action,
                });
            }
            Message::ReloadGlobalRules => {
                if self.is_connected() || self.is_connecting() {
                    self.set_banner_info("正在热重载全局分流规则…");
                    self.hot_reload_or_reconnect(
                        ReloadCleanup::NonLan,
                        Some("已热重载全局分流规则".into()),
                        false,
                    );
                } else {
                    self.set_banner_ok("全局分流规则将在下次连接时生效");
                }
            }
            Message::ToggleMihomo => {
                if self.is_connecting() || self.is_connected() || self.applying_providers
                    || self.testing_delays() || self.testing_ai_delays()
                {
                    self.set_banner_info("请先断开连接并结束测速，再切换内核");
                    return;
                }
                self.settings.use_mihomo = !self.settings.use_mihomo;
                if self.paths.save_settings(&self.settings).is_err() {
                    self.settings.use_mihomo = !self.settings.use_mihomo;
                    self.set_banner_err("无法保存内核选择，已保留原设置");
                    return;
                }
                self.core_version_label = None;
                self.cancel_failover();
                self.cancel_ai_failover();
                self.invalidate_outlet_check();
                self.set_banner_info(format!("下次连接将使用 {} 内核", self.settings.engine_name()));
            }
            Message::ToggleClaudeProtection => {
                // Never show a new policy while an old TUN session can still forward traffic.
                if self.is_connected() || self.is_connecting() {
                    self.set_banner_info("请先断开 Orbsi，再更改 Claude 出口保护");
                    return;
                }
                self.settings.claude_us_only = !self.settings.claude_us_only;
                if self.paths.save_settings(&self.settings).is_err() {
                    self.settings.claude_us_only = !self.settings.claude_us_only;
                    self.set_banner_err("无法保存出口保护设置，已保留原设置");
                    return;
                }
                self.claude_blocked = false;
                self.set_banner_info(if self.settings.claude_us_only {
                    "连接后仅允许 Claude 使用经核验的美国出口"
                } else {
                    "Claude 出口保护已关闭"
                });
            }
            Message::ToggleAutoFailover => {
                self.settings.auto_failover = !self.settings.auto_failover;
                self.save_settings_quiet();
            }
            Message::ToggleBlockAds => {
                self.settings.block_ads = !self.settings.block_ads;
                self.save_settings_quiet();
                let msg = if self.settings.block_ads {
                    "已开启内置去广告规则"
                } else {
                    "已关闭内置去广告规则"
                };
                if (self.is_connected() || self.is_connecting()) && self.settings.use_global_rules {
                    self.hot_reload_or_reconnect(ReloadCleanup::None, Some(msg.into()), false);
                } else {
                    self.set_banner_ok(msg);
                }
            }
            Message::ToggleLocalProxy => {
                self.settings.local_proxy_port = if self.settings.local_proxy_port.is_some() {
                    None
                } else {
                    let chosen = self
                        .local_proxy_port_draft
                        .trim()
                        .parse::<u16>()
                        .ok()
                        .filter(|p| (1024..=65535).contains(p))
                        .unwrap_or(7897);
                    self.local_proxy_port_draft = chosen.to_string();
                    Some(chosen)
                };
                self.save_settings_quiet();
                let msg = match self.settings.local_proxy_port {
                    Some(p) => format!("已开启本地混合代理端口 127.0.0.1:{p}"),
                    None => "已关闭本地混合代理端口（仅纯 TUN）".to_string(),
                };
                if self.is_connected() || self.is_connecting() {
                    self.hot_reload_or_reconnect(ReloadCleanup::None, Some(msg), false);
                } else {
                    self.set_banner_ok(msg);
                }
            }
            Message::LocalProxyPortDraftChanged(val) => {
                self.local_proxy_port_draft =
                    val.chars().filter(|c| c.is_ascii_digit()).take(5).collect();
            }
            Message::ApplyLocalProxyPort => {
                let parsed = self.local_proxy_port_draft.trim().parse::<u16>();
                let Some(port) = parsed.ok().filter(|p| (1024..=65535).contains(p)) else {
                    self.set_banner_err("本地代理端口需为 1024–65535 之间的数字");
                    return;
                };
                if self.settings.local_proxy_port == Some(port) {
                    self.set_banner_info(format!("本地混合代理端口已是 {port}"));
                    return;
                }
                self.settings.local_proxy_port = Some(port);
                self.local_proxy_port_draft = port.to_string();
                self.save_settings_quiet();
                let msg = format!("已热更新本地混合代理端口为 {port}");
                if self.is_connected() || self.is_connecting() {
                    self.hot_reload_or_reconnect(ReloadCleanup::None, Some(msg), false);
                } else {
                    self.set_banner_ok(msg);
                }
            }
            Message::ToggleAllowLan => {
                self.settings.allow_lan = !self.settings.allow_lan;
                self.save_settings_quiet();
                if (self.is_connected() || self.is_connecting())
                    && self.settings.local_proxy_port.is_some()
                {
                    let (cleanup, msg) = if self.settings.allow_lan {
                        (ReloadCleanup::None, "已允许局域网设备通过本地端口共享代理")
                    } else {
                        (
                            ReloadCleanup::NonLoopbackMixed,
                            "已限制本地代理仅本机访问",
                        )
                    };
                    self.hot_reload_or_reconnect(cleanup, Some(msg.into()), false);
                }
            }
            Message::CopyTerminalProxyCmd => {
                let port = self.settings.local_proxy_port.unwrap_or(7897);
                #[cfg(windows)]
                let cmd = format!(
                    "$env:HTTP_PROXY=\"http://127.0.0.1:{port}\"; $env:HTTPS_PROXY=\"http://127.0.0.1:{port}\"; $env:ALL_PROXY=\"socks5://127.0.0.1:{port}\""
                );
                #[cfg(not(windows))]
                let cmd = format!(
                    "export https_proxy=http://127.0.0.1:{port} http_proxy=http://127.0.0.1:{port} all_proxy=socks5://127.0.0.1:{port}"
                );
                drop(nsh_core::element::set_clipboard(cmd));
                self.set_banner_ok(format!("已复制终端代理命令（端口 {port}）"));
            }

            Message::UrlInputChanged(val) => {
                self.url_draft = val;
            }
            Message::ToggleImportUa => {
                self.import_ua_open = !self.import_ua_open;
            }
            Message::ImportUaChanged(val) => {
                self.import_ua_draft = val;
            }
            Message::ApplyImportUaPreset(preset) => {
                self.import_ua_draft = preset.unwrap_or("").to_string();
            }
            Message::DefaultUaChanged(val) => {
                self.default_ua_draft = val;
            }
            Message::SaveDefaultUa => match normalize_user_agent(Some(&self.default_ua_draft)) {
                Ok(ua) => {
                    self.default_ua_draft = ua.clone().unwrap_or_default();
                    self.settings.subscription_user_agent = ua.clone();
                    self.save_settings_quiet();
                    self.set_banner_ok(match ua {
                        Some(val) => format!("已保存默认订阅 UA：{val}"),
                        None => "已恢复内置默认订阅 UA".to_string(),
                    });
                }
                Err(e) => self.set_banner_err(e),
            },
            Message::ApplyDefaultUaPreset(preset) => {
                let ua = preset.map(str::to_string);
                self.default_ua_draft = ua.clone().unwrap_or_default();
                self.settings.subscription_user_agent = ua.clone();
                self.save_settings_quiet();
                self.set_banner_ok(match ua {
                    Some(val) => format!("已切换默认订阅 UA：{val}"),
                    None => "已恢复内置默认订阅 UA".to_string(),
                });
            }
            Message::StartEditProfile(id) => {
                if self.editing_profile_id.as_deref() == Some(id.as_str()) {
                    self.editing_profile_id = None;
                    return;
                }
                if let Some(prof) = self.profiles.iter().find(|p| p.id == id) {
                    self.editing_profile_id = Some(id);
                    self.edit_profile_name = prof.name.clone();
                    self.edit_profile_auto_hours = prof.auto_update_hours;
                    match &prof.source {
                        ProfileSource::Url { url, user_agent } => {
                            self.edit_profile_url = url.clone();
                            self.edit_profile_ua = user_agent.clone().unwrap_or_default();
                        }
                        ProfileSource::LocalFile { .. } => {
                            self.edit_profile_url.clear();
                            self.edit_profile_ua.clear();
                        }
                    }
                }
            }
            Message::CancelEditProfile => {
                self.editing_profile_id = None;
            }
            Message::EditProfileNameChanged(val) => {
                self.edit_profile_name = val;
            }
            Message::EditProfileUrlChanged(val) => {
                self.edit_profile_url = val;
            }
            Message::SetEditProfileAutoHours(hours) => {
                self.edit_profile_auto_hours = hours;
            }
            Message::EditProfileUaChanged(val) => {
                self.edit_profile_ua = val;
            }
            Message::ApplyEditProfileUaPreset(preset) => {
                self.edit_profile_ua = preset.unwrap_or("").to_string();
            }
            Message::SaveEditProfile => {
                let Some(id) = self.editing_profile_id.clone() else {
                    return;
                };
                let new_name = match normalize_profile_name(&self.edit_profile_name) {
                    Ok(n) => n,
                    Err(e) => {
                        self.set_banner_err(e);
                        return;
                    }
                };
                let Some(slot) = self.profiles.iter_mut().find(|p| p.id == id) else {
                    self.editing_profile_id = None;
                    return;
                };
                let mut should_refresh = false;
                if let ProfileSource::Url { url, user_agent } = &mut slot.source {
                    let new_url = match normalize_subscription_url(&self.edit_profile_url) {
                        Ok(u) => u,
                        Err(e) => {
                            self.set_banner_err(e);
                            return;
                        }
                    };
                    let new_ua = match normalize_user_agent(Some(&self.edit_profile_ua)) {
                        Ok(ua) => ua,
                        Err(e) => {
                            self.set_banner_err(e);
                            return;
                        }
                    };
                    should_refresh = *url != new_url || *user_agent != new_ua;
                    *url = new_url;
                    *user_agent = new_ua;
                    slot.auto_update_hours = self.edit_profile_auto_hours;
                }
                if slot.name != new_name {
                    slot.name = new_name.clone();
                    slot.custom_name = true;
                }
                if let Err(e) = self.paths.save_profiles_index(&self.profiles) {
                    self.set_banner_err(e);
                    return;
                }
                self.subscription_retry.remove(&id);
                self.editing_profile_id = None;
                if should_refresh && !self.importing_busy {
                    return self.update(Message::RefreshUrlProfile(id));
                }
                self.set_banner_ok(format!("已保存「{new_name}」的订阅设置"));
            }
            Message::ToggleAiPicker => {
                self.ai_picker_open = !self.ai_picker_open;
            }
            Message::SetAiProfile(maybe_id) => {
                match maybe_id {
                    None => {
                        let was_set = self.settings.ai_profile_id.is_some();
                        self.ai_load_gen = self.ai_load_gen.wrapping_add(1);
                        self.ai_batch_probe.invalidate();
                        self.ai_node_switch = NodeSwitch::default();
                        self.ai_node_query.clear();
                        self.ai_sort_by_delay = false;
                        self.ai_hide_dead = false;
                        self.set_ai_nodes(Arc::default());
                        self.ai_raw_yaml = None;
                        self.settings.ai_profile_id = None;
                        self.settings.ai_selected_node = None;
                        if self.user_rule_action == UserRuleAction::Ai {
                            self.user_rule_action = UserRuleAction::Direct;
                        }
                        self.save_settings_quiet();
                        if was_set {
                            let msg = "已关闭独立 AI 专线，AI 流量将跟随日常主节点";
                            if self.is_connected() || self.is_connecting() {
                                self.set_banner_info("正在热切换 AI 出口…");
                                self.hot_reload_or_reconnect(
                                    ReloadCleanup::AiOutlet,
                                    Some(msg.into()),
                                    false,
                                );
                            } else {
                                self.set_banner_ok(msg);
                            }
                        }
                    }
                    Some(id) => {
                        if !self.profiles.iter().any(|p| p.id == id) {
                            return;
                        }
                        let changed = self.settings.ai_profile_id.as_deref() != Some(id.as_str());
                        if !changed && !self.ai_nodes.is_empty() {
                            return;
                        }
                        self.settings.ai_profile_id = Some(id.clone());
                        if changed {
                            self.ai_delays = Arc::default();
                            self.settings.ai_selected_node = None;
                            self.ai_node_query.clear();
                            self.ai_sort_by_delay = false;
                            self.ai_hide_dead = false;
                        }
                        self.save_settings_quiet();
                        self.load_ai_profile(id, true);
                    }
                }
            }
            Message::AiProfileLoaded(gen_id, id, reload_if_connected, result) => {
                if gen_id != self.ai_load_gen || self.settings.ai_profile_id.as_deref() != Some(id.as_str()) {
                    return;
                }
                match result {
                    Ok(profile) => {
                        self.ai_batch_probe.invalidate();
                        self.set_ai_nodes(profile.nodes);
                        self.ai_raw_yaml = Some(profile.raw);
                        self.settings.ai_selected_node = profile.selected;
                        self.save_settings_quiet();
                        if reload_if_connected {
                            let prof_name = self.ai_profile().map(|p| p.name.as_str()).unwrap_or("AI 订阅").to_string();
                            let node_name = self.active_ai_node().map(|n| n.name.as_str()).unwrap_or("").to_string();
                            if self.is_connected() || self.is_connecting() {
                                self.set_banner_info(format!("正在热加载 AI 专线（{prof_name} · {node_name}）…"));
                                self.hot_reload_or_reconnect(
                                    ReloadCleanup::AiOutlet,
                                    Some(format!("已启用 AI 专线：{prof_name} · {node_name}")),
                                    false,
                                );
                            } else {
                                self.set_banner_ok(format!("已设置 AI 专线：{prof_name} · {node_name}"));
                            }
                        }
                    }
                    Err(e) => self.set_banner_err(format!("加载 AI 专线订阅失败: {e}")),
                }
            }
            Message::SelectAiNode(name) => {
                let Some(target) = self.ai_nodes.iter().find(|n| n.name == name) else {
                    return;
                };
                if target.is_info_placeholder()
                    && self.ai_nodes.iter().any(|n| !n.is_info_placeholder())
                {
                    return;
                }
                let previous = self.active_ai_node().map(|n| n.name.clone()).unwrap_or_default();
                if !self.is_connected() && !self.is_connecting() {
                    if previous != name {
                        self.settings.ai_selected_node = Some(name);
                        self.save_settings_quiet();
                    }
                    return;
                }
                let connecting = self.is_connecting() || self.applying_providers;
                if !self.ai_node_switch.request(&name, &previous, connecting) {
                    return;
                }
                self.cancel_ai_failover();
                self.invalidate_outlet_check();
                let engine = self.engine.clone();
                let operation = engine.current_operation();
                let gen_id = self.connect_gen;
                self.perform(
                    async move {
                        let result = engine.select_ai_node(operation, &previous, &name).await;
                        (name, result)
                    },
                    move |(name, result)| Message::AiNodeApplied(gen_id, name, result),
                );
            }
            Message::AiNodeApplied(gen_id, name, result) => {
                if gen_id != self.connect_gen
                    || !self.is_connected()
                    || self.ai_node_switch.writing.as_ref() != Some(&name)
                {
                    return;
                }
                self.ai_node_switch.writing = None;
                if result.is_ok() {
                    self.settings.ai_selected_node = Some(name);
                    self.save_settings_quiet();
                }
                if let Some(next) = self.ai_node_switch.queued.take()
                    && self.settings.ai_selected_node.as_ref() != Some(&next)
                {
                    return self.update(Message::SelectAiNode(next));
                }
                if let Err(err) = result {
                    self.set_banner_err(err);
                } else {
                    self.probe_active_ai_node();
                }
            }
            Message::StartAiDelayTest => {
                if self.testing_ai_delays() || self.ai_nodes.is_empty() {
                    return;
                }
                let Some(ai_raw) = self.ai_raw_yaml.clone() else {
                    return;
                };
                let Some((generation, cancelled)) = self.ai_batch_probe.start() else {
                    return;
                };
                let engine = self.engine.clone();
                let settings = self.settings.clone();
                let nodes = self.ai_nodes.clone();
                let live = self.is_connected();
                let tx = self.tx.clone();
                self.perform(
                    async move {
                        tokio::select! {
                            biased;
                            _ = cancelled => None,
                            res = engine.test_ai_nodes_delay(&ai_raw, &settings, &nodes, live, move |chunk| {
                                let _ = tx.send(Message::AiDelayProgress(generation, chunk));
                            }) => Some(res),
                        }
                    },
                    move |result| {
                        result.map_or(Message::Noop, |res| Message::AiDelaysDone(generation, res))
                    },
                );
            }
            Message::CancelAiDelayTest(generation) => {
                self.ai_batch_probe.finish(generation);
            }
            Message::AiDelayProgress(generation, chunk) => {
                if !self.ai_batch_probe.accept(generation, chunk.len()) {
                    return;
                }
                let delays = Arc::make_mut(&mut self.ai_delays);
                for (index, delay) in chunk {
                    if let Some(slot) = delays.get_mut(index) {
                        slot.apply(delay);
                    }
                }
            }
            Message::AiDelaysDone(generation, result) => {
                if self.ai_batch_probe.finish(generation)
                    && let Err(err) = result
                {
                    self.set_banner_err(err);
                }
            }
            Message::RefreshDiagnostics => {
                self.refresh_diagnostics();
            }
            Message::DiagnosticsLoaded(gen_id, result) => {
                if gen_id != self.diag_gen {
                    return;
                }
                self.diag_loading = false;
                match result {
                    Ok(items) => {
                        self.diag_error = None;
                        self.diag_connections = Arc::new(items);
                    }
                    Err(err) => {
                        self.diag_connections = Arc::default();
                        self.diag_error = Some(err);
                    }
                }
            }
            Message::DiagFilterChanged(filter) => {
                self.diag_filter = filter;
            }
            Message::DiagQueryChanged(q) => {
                self.diag_query = q;
            }
            Message::ClearDiagQuery => {
                self.diag_query.clear();
            }
            Message::CopyDiagnosticSummary => {
                let core_ver = match &self.conn {
                    ConnState::Connected { core_version } => Some(core_version.as_str()),
                    _ => self.core_version_label.as_deref(),
                };
                let active_with_delay = self.active_node().cloned().map(|mut node| {
                    let d = self.active_node_delay();
                    node.delay_ms = d.ms;
                    node.delay_error = d.err;
                    node
                });
                let summary = self.engine.build_diagnostic_summary(
                    &self.settings,
                    active_with_delay.as_ref(),
                    core_ver,
                    &self.diag_connections,
                );
                drop(nsh_core::element::set_clipboard(summary));
                self.set_banner_ok("已复制脱敏诊断摘要到剪贴板（不含订阅地址与节点凭据）");
            }
            #[cfg(target_os = "android")]
            Message::LoadInstalledApps => {
                self.load_installed_apps();
            }
            #[cfg(target_os = "android")]
            Message::InstalledAppsLoaded(result) => {
                self.installed_apps_loading = false;
                match result {
                    Ok(apps) => self.installed_apps = Arc::new(apps),
                    Err(e) => self.set_banner_err(format!("读取已安装应用失败: {e}")),
                }
            }
            #[cfg(target_os = "android")]
            Message::SetAppProxyMode(mode) => {
                if self.settings.android_app_proxy_mode != mode {
                    self.settings.android_app_proxy_mode = mode;
                    self.save_settings_quiet();
                    if self.is_connected() {
                        self.app_proxy_dirty = true;
                    }
                }
            }
            #[cfg(target_os = "android")]
            Message::ToggleAppProxyPackage(pkg) => {
                if let Some(pos) = self
                    .settings
                    .android_app_proxy_packages
                    .iter()
                    .position(|p| p == &pkg)
                {
                    self.settings.android_app_proxy_packages.remove(pos);
                } else {
                    self.settings.android_app_proxy_packages.push(pkg);
                    self.settings.android_app_proxy_packages =
                        normalize_package_list(&self.settings.android_app_proxy_packages);
                }
                self.save_settings_quiet();
                if self.is_connected() {
                    self.app_proxy_dirty = true;
                }
            }
            #[cfg(target_os = "android")]
            Message::ClearAppProxyPackages => {
                if !self.settings.android_app_proxy_packages.is_empty() {
                    self.settings.android_app_proxy_packages.clear();
                    self.save_settings_quiet();
                    if self.is_connected() {
                        self.app_proxy_dirty = true;
                    }
                }
            }
            #[cfg(target_os = "android")]
            Message::AppProxyQueryChanged(q) => {
                self.app_proxy_query = q;
            }
            #[cfg(target_os = "android")]
            Message::ClearAppProxyQuery => {
                self.app_proxy_query.clear();
            }
            #[cfg(target_os = "android")]
            Message::ToggleAppProxyShowSystem => {
                self.app_proxy_show_system = !self.app_proxy_show_system;
            }
            #[cfg(target_os = "android")]
            Message::ReconnectForAppProxy => {
                self.app_proxy_dirty = false;
                if let Some(raw) = self.active_raw_yaml.clone() {
                    self.start_connect(raw);
                }
            }
            Message::SubmitUrlImport => {
                if self.importing_busy {
                    return;
                }
                let raw_input = self.url_draft.trim().to_string();
                if raw_input.is_empty() {
                    self.set_banner_err("请先粘贴订阅链接、节点 URI 或 Clash YAML");
                    return;
                }
                // Accept direct URI lists, raw Clash/Mihomo YAML (with or without proxy-providers),
                // and raw Base64 subscription payloads pasted directly into the input box.
                if looks_like_inline_subscription_text(&raw_input) {
                    self.begin_import();
                    return self.prepare_import(None, None, ProfileSource::LocalFile {
                        original_path: "剪贴板粘贴".to_owned(),
                    }, ImportInput::Text(raw_input));
                }
                // Unwrap clash:// / orbsi:// / clash-verge:// one-click install deep links!
                let (fetch_url, explicit_name) =
                    if let Some((unwrapped, name)) = parse_deep_link_subscription_url(&raw_input) {
                        (unwrapped, name)
                    } else {
                        (raw_input, None)
                    };
                let custom_ua = match normalize_user_agent(Some(&self.import_ua_draft)) {
                    Ok(ua) => ua,
                    Err(e) => {
                        self.set_banner_err(e);
                        return;
                    }
                };
                let fetch_ua = effective_user_agent(
                    custom_ua.as_deref(),
                    self.settings.subscription_user_agent.as_deref(),
                )
                .to_string();
                self.begin_import();
                self.set_banner_info("正在拉取并解析订阅配置…");
                let engine = self.engine.clone();
                self.perform(
                    async move {
                        let result = engine
                            .fetch_subscription_url_with_ua(&fetch_url, Some(&fetch_ua))
                            .await;
                        (fetch_url, explicit_name, custom_ua, result)
                    },
                    |(url, explicit_name, user_agent, result)| Message::UrlImportDone {
                        url,
                        explicit_name,
                        user_agent,
                        result,
                    },
                )
            }
            Message::UrlImportDone {
                url,
                explicit_name,
                user_agent,
                result,
            } => {
                match result {
                    Ok(fetched) => {
                        let name = explicit_name
                            .or_else(|| fetched.suggested_name.clone())
                            .unwrap_or_else(|| infer_name_from_url(&url));
                        self.prepare_import(
                            None,
                            Some(name),
                            ProfileSource::Url { url, user_agent },
                            ImportInput::Remote(fetched),
                        )
                    }
                    Err(e) => self.import_error(e),
                }
            }
            Message::PickLocalYaml => {
                if self.importing_busy {
                    return;
                }
                self.begin_import();
                #[cfg(target_os = "macos")]
                {
                    let tx = self.tx.clone();
                    let self_epoch = self.import_epoch;
                    spawn(async move {
                        use nsh_core::file_dialog::{FileFilter, OpenDialog};
                        let dialog = OpenDialog::files().filter(FileFilter::new("YAML", ["yaml","yml"]));
                        let picked = nsh_core::element::pick_paths(dialog).await;
                        let _ = tx.send(match picked {
                            Ok(paths) => Message::LocalFilePicked(paths.and_then(|p| p.into_iter().next())),
                            Err(_) => Message::ProfilePrepared(self_epoch, Err("无法打开文件选择器".into())),
                        });
                    });
                }
                #[cfg(target_os = "android")]
                {
                    let tx = self.tx.clone();
                    spawn(async move {
                        use nsh_core::picker::{FilePickRequest, PickedStatus};
                        let files = nsh_core::element::pick_files(FilePickRequest::new(true, 0)).await;
                        let docs = background(async move {
                            files.into_iter().map(|f| {
                                if f.status != PickedStatus::Read { return Err("文件过大或读取失败".to_owned()); }
                                let content = std::str::from_utf8(f.data.as_ref()).map_err(|_| "文件需要使用 UTF-8 编码")?;
                                Ok((f.name,content.to_owned()))
                            }).collect::<Result<Vec<_>,String>>()
                        }).await.unwrap_or_else(|_| Err("文件读取任务未完成".into()));
                        let _ = tx.send(Message::PickedDocuments(docs));
                    });
                }
                #[cfg(windows)]
                self.perform(
                    async move {
                        tokio::task::spawn_blocking(pick_local_yaml_file)
                            .await
                            .ok()
                            .flatten()
                    },
                    Message::LocalFilePicked,
                )
            }
            #[cfg(target_os = "android")]
            Message::PickedDocuments(result) => match result {
                Ok(mut docs) if !docs.is_empty() => {
                    let main = docs.iter().position(|(_,raw)| raw.contains("proxy-providers:")).unwrap_or(0);
                    let (name, raw) = docs.remove(main);
                    let title = std::path::Path::new(&name).file_stem().and_then(|s| s.to_str()).unwrap_or("本地配置").to_owned();
                    self.prepare_import(None, Some(title), ProfileSource::LocalFile { original_path: name }, ImportInput::Picked(raw,docs));
                }
                Ok(_) => self.importing_busy = false,
                Err(e) => self.import_error(e),
            },
            Message::LocalFilePicked(maybe_path) => {
                if let Some(path) = maybe_path {
                    let name = path.file_stem().and_then(|s| s.to_str())
                        .filter(|s| !s.trim().is_empty()).unwrap_or("本地配置").to_owned();
                    self.prepare_import(None, Some(name), ProfileSource::LocalFile {
                        original_path: path.to_string_lossy().into_owned(),
                    }, ImportInput::File(path));
                } else { self.importing_busy = false; }
            }
            Message::ActivateProfile(id) => self.activate_profile(id),
            Message::Activated(epoch, id, result) => {
                if epoch != self.profile_epoch.load(Ordering::Relaxed) || self.pending_profile.as_ref() != Some(&id) { return; }
                self.pending_profile = None;
                match result {
                    Ok(profile) => self.apply_profile(id, profile, true),
                    Err(err) => {
                        if self.active_raw_yaml.is_none() && (self.is_connected() || self.is_connecting()) {
                            self.start_disconnect();
                        }
                        self.set_banner_err(err);
                    }
                }
            }
            Message::ProfilePrepared(epoch, result) => {
                self.importing_busy = false;
                match result {
                    Ok(import) => self.publish_import(epoch, import),
                    Err(e) => self.import_error(e),
                }
            }
            Message::RefreshDue(task) => self.start_scheduled_refresh(task),
            Message::RefreshPrepared(epoch, task, result) => {
                self.refresh_in_flight = false;
                if self.quitting || self.profile_epoch.load(Ordering::Relaxed) != epoch
                    || !self.profiles.iter().any(|p| p.id == task.id) { return; }
                let active = self.settings.active_profile_id.as_ref() == Some(&task.id);
                let is_ai = self.settings.ai_profile_id.as_ref() == Some(&task.id);
                if (active || is_ai) && self.refresh_busy() { return; }
                let Ok(mut import) = result else { return self.defer_refresh(&task) };
                if active {
                    // Preserve a selection made while the download was running.
                    if let Some(name) = self.settings.selected_node.as_ref()
                        && import.profile.nodes.iter().any(|node| &node.name == name) {
                        import.profile.selected = Some(name.clone());
                    }
                    if self.is_connected() && self.active_raw_yaml.as_ref() != Some(&import.profile.raw) {
                        let engine = self.engine.clone();
                        let mut settings = self.settings.clone();
                        settings.selected_node = import.profile.selected.clone();
                        if is_ai {
                            settings.ai_selected_node = self
                                .settings
                                .ai_selected_node
                                .as_ref()
                                .filter(|sel| import.profile.nodes.iter().any(|n| &n.name == *sel))
                                .cloned()
                                .or_else(|| import.profile.selected.clone());
                        }
                        let raw = import.profile.raw.clone();
                        let operation = engine.current_operation();
                        let generation = self.connect_gen;
                        self.reload_gen = self.reload_gen.wrapping_add(1);
                        let reload_gen = self.reload_gen;
                        self.applying_providers = true;
                        let cleanup = if is_ai {
                            ReloadCleanup::OutletsIfChanged
                        } else {
                            ReloadCleanup::PrimaryOutletIfChanged
                        };
                        return self.perform(
                            async move {
                                engine
                                    .reload_session_config(operation, &raw, &settings, cleanup)
                                    .await
                            },
                            move |result| {
                                Message::RefreshApplied(generation, reload_gen, task, import, result)
                            },
                        );
                    }
                }
                self.publish_scheduled(task, import);
            }
            Message::RefreshApplied(generation, reload_gen, task, import, result) => {
                if generation != self.connect_gen || reload_gen != self.reload_gen || self.quitting {
                    return;
                }
                self.applying_providers = false;
                if self.settings.active_profile_id.as_ref() == Some(&task.id) {
                    if result.is_ok() { self.publish_scheduled(task, import); }
                    else { self.defer_refresh(&task); }
                }
                if let Some(mode) = self.queued_mode.take() { self.update(Message::SelectMode(mode)); }
                if let Some(node) = self.node_switch.queued.take() { self.update(Message::SelectNode(node)); }
                if let Some(ai_node) = self.ai_node_switch.queued.take() { self.update(Message::SelectAiNode(ai_node)); }
            }
            Message::RefreshUrlProfile(profile_id) => {
                if self.importing_busy {
                    return;
                }
                let Some((url, user_agent)) = self.profiles.iter().find_map(|p| {
                    if p.id != profile_id {
                        return None;
                    }
                    match &p.source {
                        ProfileSource::Url { url, user_agent } => {
                            Some((url.clone(), user_agent.clone()))
                        }
                        ProfileSource::LocalFile { .. } => None,
                    }
                }) else {
                    return;
                };
                let fetch_ua = effective_user_agent(
                    user_agent.as_deref(),
                    self.settings.subscription_user_agent.as_deref(),
                )
                .to_string();
                self.begin_import();
                self.set_banner_info("正在更新远程订阅…");
                let engine = self.engine.clone();
                self.perform(
                    async move {
                        let result = engine
                            .fetch_subscription_url_with_ua(&url, Some(&fetch_ua))
                            .await;
                        (profile_id, result)
                    },
                    |(profile_id, result)| Message::UrlRefreshDone { profile_id, result },
                )
            }
            Message::UrlRefreshDone { profile_id, result } => {
                match result {
                    Ok(fetched) => {
                        if let Some(existing) =
                            self.profiles.iter().find(|p| p.id == profile_id).cloned()
                        {
                            let name = if existing.custom_name {
                                existing.name
                            } else {
                                fetched.suggested_name.clone().unwrap_or(existing.name)
                            };
                            return self.prepare_import(
                                Some(existing.id),
                                Some(name),
                                existing.source,
                                ImportInput::Remote(fetched),
                            );
                        }
                        self.importing_busy = false;
                    }
                    Err(e) => {
                        self.import_error(format!("订阅更新失败: {e}"));
                    }
                }
            }
            Message::DeleteProfile(id) => {
                self.confirm_delete_profile_id = None;
                match self.paths.remove_profile(&id) {
                Ok(remaining) => {
                    if self.editing_profile_id.as_deref() == Some(id.as_str()) {
                        self.editing_profile_id = None;
                    }
                    self.subscription_retry.remove(&id);
                    self.profiles = remaining;
                    if self.pending_profile.as_ref() == Some(&id) {
                        self.next_selection();
                    }
                    let mut reload_for_ai_delete = false;
                    if self.settings.ai_profile_id.as_ref() == Some(&id) {
                        self.ai_load_gen = self.ai_load_gen.wrapping_add(1);
                        self.ai_batch_probe.invalidate();
                        self.ai_node_switch = NodeSwitch::default();
                        self.set_ai_nodes(Arc::default());
                        self.ai_raw_yaml = None;
                        self.settings.ai_profile_id = None;
                        self.settings.ai_selected_node = None;
                        if self.user_rule_action == UserRuleAction::Ai {
                            self.user_rule_action = UserRuleAction::Direct;
                        }
                        self.save_settings_quiet();
                        reload_for_ai_delete = self.is_connected() || self.is_connecting();
                    }
                    if self.settings.active_profile_id.as_ref() == Some(&id) {
                        self.batch_probe.invalidate();
                        self.loading_initial = false;
                        self.active_raw_yaml = None;
                        self.providers_due = None;
                        self.set_nodes(Arc::default());
                        self.settings.active_profile_id = None;
                        self.settings.selected_node = None;
                        self.save_settings_quiet();
                        if self.pending_profile.is_none() {
                            if let Some(next) = self.profiles.first() { self.activate_profile(next.id.clone()); }
                            else if self.is_connected() || self.is_connecting() { self.start_disconnect(); }
                        }
                    } else if reload_for_ai_delete {
                        self.hot_reload_or_reconnect(ReloadCleanup::AiOutlet, None, false);
                    }
                }
                Err(e) => self.set_banner_err(e),
                }
            }

            Message::ToggleGlobalRules => {
                self.settings.use_global_rules = !self.settings.use_global_rules;
                self.save_settings_quiet();
                if self.is_connected() || self.is_connecting() {
                    let msg = if self.settings.use_global_rules {
                        "已热启用内置全局分流规则"
                    } else {
                        "已热切换为订阅自带规则"
                    };
                    self.hot_reload_or_reconnect(ReloadCleanup::NonLan, Some(msg.into()), false);
                }
            }
            #[cfg(target_os = "android")]
            Message::OpenGlobalRulesFile => {
                if !self.importing_busy {
                    self.importing_busy = true;
                    self.pick_yaml(Message::PickedGlobalRules);
                }
            }
            #[cfg(target_os = "android")]
            Message::PickedGlobalRules(picked) => {
                self.importing_busy = false;
                let Some((_, content)) = picked else { return };
                match content.and_then(|yaml| self.paths.import_global_rules(&yaml)) {
                    Ok(()) => {
                        if self.is_connected() || self.is_connecting() {
                            self.set_banner_info("正在热应用导入的分流规则…");
                            self.hot_reload_or_reconnect(
                                ReloadCleanup::NonLan,
                                Some("已热应用分流规则".into()),
                                false,
                            );
                        } else {
                            self.set_banner_ok("已导入分流规则");
                        }
                    }
                    Err(error) => self.set_banner_err(error),
                }
            }
            #[cfg(not(target_os = "android"))]
            Message::OpenGlobalRulesFile => match self.paths.ensure_global_rules_file() {
                Ok(path) => {
                    #[cfg(windows)]
                    window_win::open_external_url(&path.to_string_lossy());
                    #[cfg(target_os = "macos")]
                    if let Err(e) = std::process::Command::new("/usr/bin/open").arg("-t").arg(path).spawn() {
                        self.set_banner_err(e.to_string());
                    }
                }
                Err(e) => self.set_banner_err(e),
            },
            Message::ResetGlobalRulesFile => match self.paths.reset_global_rules_file() {
                Ok(()) => {
                    if (self.is_connected() || self.is_connecting()) && self.settings.use_global_rules {
                        self.set_banner_info("正在热恢复默认全局规则…");
                        self.hot_reload_or_reconnect(
                            ReloadCleanup::NonLan,
                            Some("已恢复默认全局规则".into()),
                            false,
                        );
                    } else {
                        self.set_banner_ok("已恢复默认全局规则");
                    }
                }
                Err(e) => self.set_banner_err(e),
            },
            Message::ToggleOverrideDns => {
                self.settings.override_dns = !self.settings.override_dns;
                self.save_settings_quiet();
                if self.is_connected() || self.is_connecting() {
                    let msg = if self.settings.override_dns {
                        "已热切换为加密 DoH DNS"
                    } else {
                        "已热恢复默认 DNS 策略"
                    };
                    self.hot_reload_or_reconnect(ReloadCleanup::NonLan, Some(msg.into()), false);
                }
            }
            Message::ToggleIpv6 => {
                self.settings.ipv6 = !self.settings.ipv6;
                self.save_settings_quiet();
                if self.is_connected() || self.is_connecting() {
                    // All platforms (Windows, macOS, Android) now add/remove `tun.inet6-address`,
                    // requiring a clean TUN recreate so IPv6 routes & interface state stay exact.
                    self.hot_reload_or_reconnect(
                        ReloadCleanup::None,
                        Some(if self.settings.ipv6 { "已启用 IPv6" } else { "已关闭 IPv6" }.into()),
                        true,
                    );
                }
            }
            Message::AcceptDisclaimer => {
                self.settings.disclaimer_accepted = true;
                self.disclaimer_preview_open = false;
                if !self.settings.onboarding_done && self.tutorial_step.is_none() {
                    self.tutorial_step = Some(0);
                }
                self.save_settings_quiet();
            }
            Message::DeclineDisclaimer => self.update(Message::ForceQuit),
            Message::OpenDisclaimerPreview => {
                self.disclaimer_preview_open = true;
            }
            Message::CloseDisclaimerPreview => {
                self.disclaimer_preview_open = false;
            }
            Message::ToggleLaunchOnStartup => {
                let next = !self.settings.launch_on_startup;
                #[cfg(windows)]
                {
                    match window_win::set_autostart_enabled(next) {
                        Ok(()) => {
                            self.settings.launch_on_startup = next;
                            self.save_settings_quiet();
                        }
                        Err(e) => self.set_banner_err(e),
                    }
                }
                #[cfg(target_os = "macos")]
                {
                    match orbsi_core::macos::set_autostart_enabled(next) {
                        Ok(()) => {
                            self.settings.launch_on_startup = next;
                            self.save_settings_quiet();
                        }
                        Err(e) => self.set_banner_err(e),
                    }
                }
                #[cfg(not(any(windows, target_os = "macos")))]
                {
                    self.settings.launch_on_startup = next;
                    self.save_settings_quiet();
                }
            }
            Message::ToggleAutoCheckUpdates => {
                self.settings.auto_check_updates = !self.settings.auto_check_updates;
                self.save_settings_quiet();
            }
            Message::OpenExternalUrl(url) => {
                #[cfg(windows)]
                window_win::open_external_url(url);
                #[cfg(not(windows))]
                spawn(async move { let _ = nsh_core::element::open_url(url).await; });
            }
            Message::CheckForUpdates(manual) => {
                if self.update_checking || self.update_stage != UpdateStage::Idle {
                    return;
                }
                self.update_checking = true;
                if manual {
                    self.update_error = None;
                    self.update_status_msg = Some("正在检查更新…".to_string());
                }
                let kind = self.install_kind;
                let etag = if manual {
                    None
                } else {
                    self.update_state.etag.clone()
                };
                self.perform(
                    async move { check_for_update(APP_VERSION, kind, etag.as_deref()).await },
                    move |result| Message::UpdateCheckDone { manual, result },
                )
            }
            Message::UpdateCheckDone { manual, result } => {
                self.update_checking = false;
                self.update_state.last_checked_secs = now_epoch_secs();
                match result {
                    Ok(CheckOutcome::NotModified) => {
                        if manual {
                            self.update_status_msg = Some(format!("已是最新版本 v{APP_VERSION}"));
                        }
                    }
                    Ok(CheckOutcome::UpToDate { etag }) => {
                        if etag.is_some() {
                            self.update_state.etag = etag;
                        }
                        self.update_available = None;
                        self.update_error = None;
                        if manual {
                            self.update_status_msg = Some(format!("已是最新版本 v{APP_VERSION}"));
                        }
                        let _ = self.update_state.save(&self.paths);
                    }
                    Ok(CheckOutcome::UpdateAvailable {
                        release,
                        asset,
                        etag,
                    }) => {
                        if etag.is_some() {
                            self.update_state.etag = etag;
                        }
                        if manual
                            && self.update_state.skipped_version.as_deref()
                                == Some(release.version.as_str())
                        {
                            self.update_state.skipped_version = None;
                        }
                        self.update_error = None;
                        self.update_status_msg = None;
                        self.update_available = Some((*release, asset));
                        let _ = self.update_state.save(&self.paths);
                    }
                    Err(e) => {
                        if manual {
                            self.update_status_msg = None;
                            self.update_error = Some(e);
                        }
                    }
                }
            }
            Message::StartUpdateDownload => {
                if self.update_stage != UpdateStage::Idle {
                    return;
                }
                let Some((release, maybe_asset)) = self.update_available.clone() else {
                    return;
                };
                let Some(asset) = maybe_asset else {
                    #[cfg(windows)]
                    window_win::open_external_url(&release.page_url);
                    #[cfg(not(windows))]
                    { let url = release.page_url.clone(); spawn(async move { let _ = nsh_core::element::open_url(url).await; }); }
                    return;
                };
                if !self.install_kind.can_self_update() {
                    #[cfg(windows)]
                    window_win::open_external_url(&release.page_url);
                    #[cfg(not(windows))]
                    { let url = release.page_url.clone(); spawn(async move { let _ = nsh_core::element::open_url(url).await; }); }
                    return;
                }

                self.update_download_gen = self.update_download_gen.wrapping_add(1);
                let gen_id = self.update_download_gen;
                let target = package_target_path(&self.paths, &release.version, self.install_kind);
                let cancel = Arc::new(AtomicBool::new(false));
                self.update_cancel = Some(cancel.clone());
                let shared = Arc::new((AtomicU64::new(0), AtomicU64::new(asset.size)));
                self.update_progress_shared = shared.clone();
                self.update_stage = UpdateStage::Downloading {
                    received: 0,
                    total: asset.size,
                };
                self.update_error = None;
                self.update_status_msg = Some("正在下载并校验更新包…".to_string());

                let ver = release.version.clone();
                self.perform(
                    async move {
                        download_and_verify_asset(&asset, &target, cancel, |rec, tot| {
                            shared.0.store(rec, Ordering::Relaxed);
                            shared.1.store(tot, Ordering::Relaxed);
                        })
                        .await
                    },
                    move |result| Message::UpdateDownloadDone {
                        gen_id,
                        version: ver,
                        result,
                    },
                )
            }
            Message::CancelUpdateDownload => {
                self.update_download_gen = self.update_download_gen.wrapping_add(1);
                if let Some(flag) = &self.update_cancel {
                    flag.store(true, Ordering::Relaxed);
                }
                self.update_stage = UpdateStage::Idle;
                self.update_cancel = None;
                self.update_status_msg = Some("已取消下载".to_string());
            }
            Message::UpdateProgressTick => {
                if matches!(self.update_stage, UpdateStage::Downloading { .. }) {
                    let rec = self.update_progress_shared.0.load(Ordering::Relaxed);
                    let tot = self.update_progress_shared.1.load(Ordering::Relaxed);
                    self.update_stage = UpdateStage::Downloading {
                        received: rec,
                        total: tot,
                    };
                }
            }
            Message::UpdateDownloadDone {
                gen_id,
                version,
                result,
            } => {
                if gen_id != self.update_download_gen {
                    return;
                }
                self.update_cancel = None;
                match result {
                    Ok(package_path) => {
                        self.update_stage = UpdateStage::Installing;
                        self.update_error = None;
                        self.update_status_msg = Some("校验通过，正在准备重启更新…".to_string());
                        let engine = self.engine.clone();
                        let operation = engine.reserve_tun_operation();
                        self.perform(
                            async move {
                                engine.stop_reserved_tun(operation).await;
                                (version, package_path)
                            },
                            move |(version, package_path)| Message::UpdateHandoffReady {
                                gen_id,
                                version,
                                package_path,
                            },
                        )
                    }
                    Err(e) => {
                        self.update_stage = UpdateStage::Idle;
                        self.update_status_msg = None;
                        self.update_error = Some(e);
                    }
                }
            }
            Message::UpdateHandoffReady {
                gen_id,
                version,
                package_path,
            } => {
                if gen_id != self.update_download_gen {
                    return;
                }
                match launch_prepared_update(
                    &self.paths,
                    self.install_kind,
                    &version,
                    &package_path,
                ) {
                    Ok(()) => nsh_core::element::desktop::quit(),
                    Err(e) => {
                        self.update_stage = UpdateStage::Idle;
                        self.update_status_msg = None;
                        self.update_error = Some(e);
                    }
                }
            }
            Message::SkipAvailableUpdate => {
                if let Some((info, _)) = &self.update_available {
                    self.update_state.skipped_version = Some(info.version.clone());
                    let _ = self.update_state.save(&self.paths);
                }
                self.update_available = None;
                self.update_error = None;
                self.update_status_msg = None;
            }
            Message::SetTheme(theme) => {
                self.settings.theme = theme;
                self.save_settings_quiet();
            }
            Message::SetScale(value) => {
                self.settings.ui_scale_percent = value;
                self.save_settings_quiet();
                self.update(Message::Refit);
            }
            Message::ToggleThemeQuick => {
                let next = match self.settings.theme {
                    ThemeMode::Light => ThemeMode::Dark,
                    ThemeMode::Dark => ThemeMode::Light,
                };
                self.settings.theme = next;
                self.save_settings_quiet();
            }
            Message::CycleUiScale => {
                let presets = crate::window_plan::SCALE_PRESETS;
                let idx = presets
                    .iter()
                    .position(|(v, _)| *v == self.settings.ui_scale_percent)
                    .map(|i| (i + 1) % presets.len())
                    .unwrap_or(0);
                self.settings.ui_scale_percent = presets[idx].0;
                self.save_settings_quiet();
                self.update(Message::Refit)
            }

            #[cfg(not(any(windows, target_os = "macos")))]
            Message::InstallHelper | Message::UninstallHelper => {}
            #[cfg(target_os = "macos")]
            Message::InstallHelper => {
                if self.helper_busy {
                    return;
                }
                let Some(helper_exe) = locate_helper_exe() else {
                    self.set_banner_err("未找到应用内嵌的 orbsi-helper 服务程序");
                    return;
                };
                let paths = self.paths.clone();
                self.helper_busy = true;
                self.perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let core = locate_and_verify_core(&paths)
                                .map_err(|_| "未找到已校验的 Mihomo 内核".to_string())?;
                            orbsi_core::macos::install_helper_via_prompt(&helper_exe, &core.path)
                                .map(|()| "Orbsi TUN 服务已安装并启动，后续开关免输密码".to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("安装线程失败: {e}")))
                    },
                    Message::HelperOpDone,
                )
            }
            #[cfg(target_os = "macos")]
            Message::UninstallHelper => {
                if self.helper_busy {
                    return;
                }
                if self.is_connected() {
                    self.start_disconnect()
                }
                let helper_exe = locate_helper_exe();
                self.helper_busy = true;
                self.perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            orbsi_core::macos::uninstall_helper_via_prompt(helper_exe.as_deref())
                                .map(|()| "已卸载 Orbsi TUN 权限服务".to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("卸载线程失败: {e}")))
                    },
                    Message::HelperOpDone,
                );
            }
            #[cfg(windows)]
            Message::InstallHelper => {
                if self.helper_busy {
                    return;
                }
                let Some(helper_exe) = locate_helper_exe() else {
                    self.set_banner_err("未找到同目录的 orbsi-helper.exe");
                    return;
                };
                let paths = self.paths.clone();
                self.helper_busy = true;
                self.perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let core = locate_and_verify_core(&paths)
                                .map_err(|_| "未找到已校验的 Mihomo 内核".to_string())?;
                            orbsi_core::win_net::install_helper_via_uac(&helper_exe, &core.path)
                                .map(|()| "Orbsi TUN 服务已安装并启动，后续开关免弹窗".to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("安装线程失败: {e}")))
                    },
                    Message::HelperOpDone,
                )
            }
            #[cfg(windows)]
            Message::UninstallHelper => {
                if self.helper_busy {
                    return;
                }
                let Some(helper_exe) = locate_helper_exe() else {
                    self.set_banner_err("未找到同目录的 orbsi-helper.exe");
                    return;
                };
                if self.is_connected() {
                    self.start_disconnect()
                }
                self.helper_busy = true;
                self.perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            orbsi_core::win_net::uninstall_helper_via_uac(&helper_exe)
                                .map(|()| "已卸载 Orbsi TUN 权限服务".to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("卸载线程失败: {e}")))
                    },
                    Message::HelperOpDone,
                );
            }
            Message::HelperOpDone(res) => {
                self.helper_busy = false;
                self.refresh_env_status();
                match res {
                    Ok(msg) => self.set_banner_ok(msg),
                    Err(e) => self.set_banner_err(e),
                }
            }

            Message::TrafficPollTick => {
                #[cfg(target_os = "android")]
                if self.is_connected() && self.engine.vpn_revoked_by_system() {
                    self.start_disconnect();
                    self.set_banner_info("系统已断开 VPN 连接");
                    return;
                }
                if !self.is_connected() {
                    return;
                }
                let now_mono = Instant::now();
                let now_wall = SystemTime::now();
                let woke = match (self.last_poll_mono, self.last_poll_wall) {
                    (Some(pm), Some(pw)) => {
                        let mono_dt = now_mono.saturating_duration_since(pm);
                        let wall_dt = now_wall.duration_since(pw).unwrap_or(mono_dt);
                        detect_sleep_wake_jump(mono_dt, wall_dt)
                    }
                    _ => false,
                };
                self.last_poll_mono = Some(now_mono);
                self.last_poll_wall = Some(now_wall);
                if woke && !self.wake_recovering {
                    self.wake_recovering = true;
                    #[cfg(not(target_os = "android"))]
                    self.network.record(Event::Wake);
                    self.probe_id = self.probe_id.wrapping_add(1);
                    self.cancel_failover();
                    self.cancel_ai_failover();
                    self.invalidate_outlet_check();
                    self.traffic_miss_count = 0;
                    self.traffic_pending = false;
                    let generation = self.connect_gen;
                    let engine = self.engine.clone();
                    let operation = engine.current_operation();
                    return self.perform(
                        async move { engine.recover_after_wake(operation).await },
                        move |recovered| Message::WakeRecoveryDone(generation, recovered),
                    );
                }
                if self.wake_recovering || self.traffic_pending {
                    return;
                }
                #[cfg(not(target_os = "android"))]
                self.poll_network();
                self.env_check_ticks = self.env_check_ticks.wrapping_add(1);
                if self.env_check_ticks.is_multiple_of(60) {
                    self.refresh_env_status();
                }
                if self.pane == ActivePane::Diagnostics
                    && !self.diag_loading
                    && !self.diag_paused
                    && self.diag_selected_id.is_none()
                {
                    self.diag_tick = self.diag_tick.wrapping_add(1);
                    if self.diag_tick.is_multiple_of(2) {
                        self.refresh_diagnostics();
                    }
                }
                self.traffic_pending = true;
                let generation = self.connect_gen;
                let engine = self.engine.clone();
                self.perform(
                    async move {
                        let sample = engine.read_one_traffic_sample().await;
                        let alive = if sample.is_some() {
                            true
                        } else {
                            engine.is_core_alive().await
                        };
                        (sample, alive)
                    },
                    move |(sample, alive)| Message::TrafficSampleReady(generation, sample, alive),
                )
            }
            Message::WakeRecoveryDone(generation, recovered) => {
                if generation != self.connect_gen || !self.is_connected() || self.quitting {
                    return;
                }
                self.wake_recovering = false;
                self.last_poll_mono = Some(Instant::now());
                self.last_poll_wall = Some(SystemTime::now());
                self.traffic_miss_count = 0;
                #[cfg(not(target_os = "android"))]
                if recovered {
                    self.check_network(Reason::Wake);
                } else {
                    self.restart_network(Reason::Wake);
                }
                #[cfg(target_os = "android")]
                if recovered {
                    self.probe_active_node();
                } else if let Some(raw_yaml) = self.active_raw_yaml.clone() {
                    self.start_connect_internal(raw_yaml, false);
                    self.set_banner_info("系统唤醒后正在自动恢复 TUN 连接…");
                }
            }
            Message::TrafficSampleReady(generation, maybe_sample, alive) => {
                if generation != self.connect_gen {
                    return;
                }
                self.traffic_pending = false;
                if !self.is_connected() {
                    return;
                }
                let lost = missed_health_check(&mut self.traffic_miss_count, alive || maybe_sample.is_some());
                if let Some(sample) = maybe_sample {
                    if self.settings.claude_us_only && sample.claude_blocked && !self.claude_blocked {
                        self.set_banner_info("Claude 连接已拦截，当前未确认可用的美国出口");
                    }
                    self.claude_blocked = sample.claude_blocked;
                    self.speed_down_bps = sample.down_bytes_per_sec;
                    self.speed_up_bps = sample.up_bytes_per_sec;
                    self.total_down_bytes = self
                        .total_down_bytes
                        .saturating_add(sample.down_bytes_per_sec);
                    self.total_up_bytes =
                        self.total_up_bytes.saturating_add(sample.up_bytes_per_sec);
                    if self.speed_history.len() >= 24 {
                        self.speed_history.pop_front();
                    }
                    self.speed_history.push_back(sample.down_bytes_per_sec);
                } else if lost {
                    #[cfg(not(target_os = "android"))]
                    self.network.record(Event::ControllerLost);
                    // Bounded auto-restart on unexpected core crash (up to 2 restarts / 10 min)
                    // so unattended sessions self-heal without risking an infinite crash loop.
                    if !self.quitting
                        && let Some(raw) = self.active_raw_yaml.clone()
                        && allow_crash_restart_slot(&mut self.core_crash_restarts, Instant::now())
                    {
                        self.start_connect_internal(raw, false);
                        self.set_banner_info("代理内核意外退出，正在自动拉起恢复连接…");
                        return;
                    }
                    self.traffic_pending = false;
                    self.settle_mode_preference();
                    self.new_connection_generation();
                    let err_text = "代理内核意外退出，已清理并释放 TUN 网卡".to_string();
                    self.set_banner_err(err_text.clone());
                    self.conn = ConnState::Error(err_text);
                    self.speed_down_bps = 0;
                    self.speed_up_bps = 0;
                    for v in self.speed_history.iter_mut() {
                        *v = 0;
                    }

                    // Actively tear down any hung core/Wintun & flush Windows DNS cache!
                    let engine = self.engine.clone();
                    let operation = engine.reserve_tun_operation();
                    self.perform(
                        async move {
                            engine.stop_reserved_tun(operation).await;
                        },
                        |_| Message::DisconnectDone,
                    )
                }
            }
            Message::ResetPollClock => {
                if self.is_connected() {
                    self.last_poll_mono = Some(Instant::now());
                    self.last_poll_wall = Some(SystemTime::now());
                }
            }
            #[cfg(not(target_os = "android"))]
            Message::OsNetworkChanged => {
                if !self.is_connected() || self.wake_recovering || self.refresh_busy() {
                    return;
                }
                let now = Instant::now();
                self.last_os_net_change = Some(now);
                let generation = self.connect_gen;
                self.perform(
                    async {
                        tokio::time::sleep(Duration::from_millis(1600)).await;
                        PhysicalPath::read()
                    },
                    move |path| Message::PathSettled(generation, now, path),
                );
            }
            #[cfg(not(target_os = "android"))]
            Message::PathSettled(generation, stamp, path) => {
                if generation != self.connect_gen || self.last_os_net_change != Some(stamp)
                    || !self.is_connected() || self.wake_recovering || self.refresh_busy() {
                    return;
                }
                let Some(interface_changed) = self.physical_path.update(path) else { return };
                self.network.record(Event::PathChanged { interface_changed });
                self.probe_id = self.probe_id.wrapping_add(1);
                self.cancel_failover();
                self.cancel_ai_failover();
                if interface_changed && self.active_raw_yaml.is_some() {
                    // Refresh interface-bound DHCP without evicting surviving streams.
                    self.hot_reload_or_reconnect(ReloadCleanup::None, None, false);
                    return;
                }
                let engine = self.engine.clone();
                let operation = engine.current_operation();
                let probe = self.probe_id;
                self.perform(
                    async move { engine.on_network_changed(operation).await },
                    move |ok| Message::Network(network::Action::PathReady(generation, stamp, probe, ok)),
                );
            }
            Message::OpenDeepLink(uri) => {
                if let Some(pending) = PendingDeepLink::from_uri(&uri) {
                    // Bring window to foreground and present an explicit confirmation card before
                    // sending any HTTP request or switching active subscription / TUN routes.
                    self.visible = true;
                    self.mini = false;
                    self.url_draft = pending.url.clone();
                    self.pending_deep_link = Some(pending);
                    self.pane = ActivePane::Import;
                }
            }
            Message::ConfirmDeepLinkImport => {
                if let Some(pending) = self.pending_deep_link.take()
                    && self.settings.disclaimer_accepted
                {
                    self.update(Message::ClipboardReadDone(pending.raw_uri));
                }
            }
            Message::CancelDeepLinkImport => {
                if let Some(pending) = self.pending_deep_link.take()
                    && self.url_draft == pending.url
                {
                    self.url_draft.clear();
                }
            }
            Message::WindowMinimized(is_min) => {
                self.minimized = is_min;
            }
            Message::BackgroundTaskFailed(err) => {
                // Guarantee a panicked or aborted background task can never permanently lock
                // any UI busy/pending flag.
                self.importing_busy = false;
                self.helper_busy = false;
                self.traffic_pending = false;
                self.failover_in_flight = false;
                self.ai_failover_in_flight = false;
                self.outlet_checking = false;
                self.diag_loading = false;
                self.update_checking = false;
                self.refresh_in_flight = false;
                self.applying_providers = false;
                self.wake_recovering = false;
                self.set_banner_err(err);
            }
            Message::Noop => {}
        }
    }
    fn select_node_inner(&mut self, name: String, reveal_in_list: bool) {
        let Some(target) = self.nodes.iter().find(|n| n.name == name) else {
            return;
        };
        if target.is_info_placeholder()
            && self.nodes.iter().any(|n| !n.is_info_placeholder())
        {
            return;
        }
        let previous = self
            .active_node()
            .map(|n| n.name.clone())
            .unwrap_or_default();
        if !self.is_connected() && !self.is_connecting() {
            if previous != name {
                self.settings.selected_node = Some(name);
                self.save_settings_quiet();
            }
            if reveal_in_list {
                self.scroll_to_active_tick = self.scroll_to_active_tick.wrapping_add(1);
            }
            return;
        }
        let connecting = self.is_connecting() || self.applying_providers;
        let send_now = self.node_switch.request(&name, &previous, connecting);
        if reveal_in_list {
            self.scroll_to_active_tick = self.scroll_to_active_tick.wrapping_add(1);
        }
        if !send_now {
            return;
        }
        self.probe_id = self.probe_id.wrapping_add(1);
        self.cancel_failover();
        self.cancel_ai_failover();
        self.invalidate_outlet_check();
        let engine = self.engine.clone();
        let operation = engine.current_operation();
        let gen_id = self.connect_gen;
        self.perform(
            async move {
                let result = engine.select_node(operation, &previous, &name).await;
                (name, result)
            },
            move |(name, result)| Message::NodeApplied(gen_id, name, result),
        );
    }

    fn new_connection_generation(&mut self) {
        #[cfg(not(target_os = "android"))]
        self.network.reset();
        self.diag_gen = self.diag_gen.wrapping_add(1);
        self.diag_loading = false;
        self.diag_connections = Arc::default();
        self.diag_selected_id = None;
        self.applying_providers = false;
        self.failover_in_flight = false;
        self.failover_gen = self.failover_gen.wrapping_add(1);
        self.ai_failover_in_flight = false;
        self.ai_failover_gen = self.ai_failover_gen.wrapping_add(1);
        self.reload_gen = self.reload_gen.wrapping_add(1);
        self.outlet_checking = false;
        self.outlet_result = None;
        self.outlet_check_gen = self.outlet_check_gen.wrapping_add(1);
        self.batch_probe.invalidate();
        self.ai_batch_probe.invalidate();
        self.node_switch = NodeSwitch::default();
        self.ai_node_switch = NodeSwitch::default();
        self.connect_gen = self.connect_gen.wrapping_add(1);
    }

    fn load_ai_profile(&mut self, id: String, reload_if_connected: bool) {
        self.ai_load_gen = self.ai_load_gen.wrapping_add(1);
        let gen_id = self.ai_load_gen;
        let paths = self.paths.clone();
        let saved = self.settings.ai_selected_node.clone();
        let target = id.clone();
        self.perform(
            async move {
                tokio::task::spawn_blocking(move || LoadedProfile::restore(&paths, &target, saved))
                    .await
                    .unwrap_or_else(|_| Err("AI 专线配置加载未完成".into()))
            },
            move |result| Message::AiProfileLoaded(gen_id, id, reload_if_connected, result),
        );
    }

    fn probe_active_node(&mut self) {
        if self.settings.mode == ProxyMode::Direct || self.testing_delays() { return; }
        let Some(node_name) = self.active_node().map(|n| n.name.clone()) else { return };
        self.probe_id = self.probe_id.wrapping_add(1);
        let probe_id = self.probe_id;
        let gen_id = self.connect_gen;
        let engine = self.engine.clone();
        let operation = engine.current_operation();
        self.perform(async move {
            let delay = engine.test_single_node_delay(operation, &node_name).await;
            (node_name, delay)
        }, move |(node_name, delay)| Message::ActiveNodeProbeDone { gen_id, probe_id, node_name, delay });
    }

    fn start_connect(&mut self, raw_yaml: Arc<String>) {
        self.core_crash_restarts.clear();
        self.last_failover_at = None;
        self.failover_window.clear();
        self.last_ai_failover_at = None;
        self.ai_failover_window.clear();
        #[cfg(not(target_os = "android"))]
        self.network.reset_recovery();
        self.start_connect_internal(raw_yaml, true)
    }

    fn settle_mode_preference(&mut self) {
        let requested = self.mode_request.take();
        if let Some(mode) = self.queued_mode.take().or(requested) {
            self.settings.mode = mode;
            self.save_settings_quiet();
        }
    }

    fn start_connect_internal(&mut self, raw_yaml: Arc<String>, allow_uac: bool) {
        self.settle_mode_preference();
        self.traffic_pending = false;
        self.wake_recovering = false;
        self.last_poll_mono = None;
        self.last_poll_wall = None;
        #[cfg(target_os = "android")]
        {
            self.app_proxy_dirty = false;
        }
        self.new_connection_generation();
        let gen_id = self.connect_gen;
        self.refresh_env_status();
        self.conn = ConnState::Connecting;
        #[cfg(not(target_os = "android"))]
        self.network.record(Event::Connecting {
            mode: self.settings.mode, ipv6: self.settings.ipv6, override_dns: self.settings.override_dns,
            builtin_rules: self.settings.use_global_rules,
        });
        self.clear_banner();
        self.speed_down_bps = 0;
        self.speed_up_bps = 0;
        self.total_down_bytes = 0;
        self.total_up_bytes = 0;

        let engine = self.engine.clone();
        let settings = self.settings.clone();
        let operation = engine.reserve_tun_operation();
        self.perform(
            async move {
                engine
                    .start_reserved_tun(operation, &raw_yaml, &settings, allow_uac)
                    .await
                    .map(|s| s.core_version)
            },
            move |result| Message::ConnectDone { gen_id, result },
        )
    }

    fn start_disconnect(&mut self) {
        self.core_crash_restarts.clear();
        self.last_failover_at = None;
        self.failover_window.clear();
        self.last_ai_failover_at = None;
        self.ai_failover_window.clear();
        #[cfg(not(target_os = "android"))]
        {
            self.network.reset_recovery();
            self.network.record(Event::Disconnect);
        }
        self.settle_mode_preference();
        self.traffic_pending = false;
        self.wake_recovering = false;
        self.last_poll_mono = None;
        self.last_poll_wall = None;
        #[cfg(target_os = "android")]
        {
            self.app_proxy_dirty = false;
        }
        self.diag_connections = Arc::default();
        self.new_connection_generation();
        self.conn = ConnState::Disconnected;
        if self.settings.last_connected {
            self.settings.last_connected = false;
            self.save_settings_quiet();
        }
        self.speed_down_bps = 0;
        self.speed_up_bps = 0;
        for v in self.speed_history.iter_mut() {
            *v = 0;
        }

        let engine = self.engine.clone();
        let operation = engine.reserve_tun_operation();
        self.perform(
            async move {
                engine.stop_reserved_tun(operation).await;
            },
            |_| Message::DisconnectDone,
        )
    }

    fn next_selection(&mut self) -> u64 {
        self.pending_profile = None;
        self.profile_epoch.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    fn begin_import(&mut self) {
        self.importing_busy = true;
        self.import_epoch = self.next_selection();
    }

    fn import_error(&mut self, err: String) {
        self.importing_busy = false;
        if self.import_epoch == self.profile_epoch.load(Ordering::Relaxed) {
            self.set_banner_err(err);
        }
    }

    fn refresh_busy(&self) -> bool {
        self.quitting || self.loading_initial || self.importing_busy || self.pending_profile.is_some()
            || self.is_connecting() || self.testing_delays() || self.testing_ai_delays()
            || self.applying_providers || self.node_switch.writing.is_some()
            || self.ai_node_switch.writing.is_some() || self.mode_request.is_some()
    }

    pub(super) fn next_refresh(&self) -> Option<Refresh> {
        if self.refresh_in_flight || self.refresh_busy() { return None; }
        profile_work::earliest_refresh(&self.profiles, self.settings.active_profile_id.as_deref(),
            self.providers_due, &self.subscription_retry)
    }

    fn start_scheduled_refresh(&mut self, task: Refresh) {
        if self.next_refresh().as_ref() != Some(&task) { return; }
        let Some(meta) = self.profiles.iter().find(|p| p.id == task.id).cloned() else { return };
        let epoch = self.profile_epoch.load(Ordering::Relaxed);
        let engine = self.engine.clone();
        let selected = self.settings.selected_node.clone();
        let default_ua = self.settings.subscription_user_agent.clone();
        self.refresh_in_flight = true;
        self.perform(profile_work::refresh(engine, meta, task.kind, selected, default_ua),
            move |r| Message::RefreshPrepared(epoch, task, r));
    }

    fn defer_refresh(&mut self, task: &Refresh) {
        let now = now_epoch_secs();
        match task.kind {
            RefreshKind::Subscription => { self.subscription_retry.insert(task.id.clone(), now + 15 * 60); }
            RefreshKind::Providers => self.providers_due = Some(now + 60),
        }
    }

    fn publish_scheduled(&mut self, task: Refresh, import: PreparedImport) {
        let active = self.settings.active_profile_id.as_ref() == Some(&task.id);
        let is_ai = self.settings.ai_profile_id.as_ref() == Some(&task.id);
        let changed = active && self.active_raw_yaml.as_ref() != Some(&import.profile.raw);
        let ai_changed = is_ai && self.ai_raw_yaml.as_ref() != Some(&import.profile.raw);
        if import.staged.publish().is_err() {
            self.defer_refresh(&task);
            self.set_banner_err("订阅更新未能保存，稍后重试");
            if !changed || !self.is_connected() { return; }
        } else {
            if active { self.providers_due = import.profile.next_refresh; }
            if task.kind == RefreshKind::Subscription { self.subscription_retry.remove(&task.id); }
            // The quota can change independently of the actual node list.
            if let Some(slot) = self.profiles.iter_mut().find(|p| p.id == task.id) {
                let keep_custom = slot.custom_name;
                let prev_name = slot.name.clone();
                let keep_auto_hours = slot.auto_update_hours;
                let mut next_meta = import.meta;
                if keep_custom {
                    next_meta.name = prev_name;
                    next_meta.custom_name = true;
                }
                next_meta.auto_update_hours = keep_auto_hours;
                if *slot != next_meta {
                    *slot = next_meta;
                    if self.paths.save_profiles_index(&self.profiles).is_err() {
                        self.set_banner_err("订阅信息保存失败");
                    }
                }
            }
        }
        if ai_changed {
            self.ai_batch_probe.invalidate();
            self.set_ai_nodes(import.profile.nodes.clone());
            self.ai_raw_yaml = Some(import.profile.raw.clone());
            let kept = self
                .settings
                .ai_selected_node
                .as_ref()
                .filter(|sel| import.profile.nodes.iter().any(|n| &n.name == *sel))
                .cloned()
                .or_else(|| import.profile.selected.clone());
            self.settings.ai_selected_node = kept;
            self.save_settings_quiet();
            if !changed && self.is_connected() && self.active_raw_yaml.is_some() {
                // Use the unified reload path (`reload_gen` + `applying_providers` +
                // `AiOutletIfChanged`) so scheduled AI refreshes never race manual reloads
                // and properly retire stale AI flows when the AI node definition changed.
                self.hot_reload_or_reconnect(ReloadCleanup::AiOutletIfChanged, None, false);
            }
        }
        if !changed { return; }
        // Do not navigate, clear search or restart TUN on a scheduled update.
        self.batch_probe.invalidate();
        self.probe_id = self.probe_id.wrapping_add(1);
        self.set_nodes(import.profile.nodes);
        self.settings.selected_node = import.profile.selected;
        self.active_raw_yaml = Some(import.profile.raw);
        self.save_settings_quiet();
    }

    fn prepare_import(&self, id: Option<String>, title: Option<String>, source: ProfileSource, input: ImportInput) {
        let paths = self.paths.clone();
        let selected = self.settings.selected_node.clone();
        let default_ua = self.settings.subscription_user_agent.clone();
        let epoch = self.import_epoch;
        self.perform(async move {
            tokio::task::spawn_blocking(move || profile_work::prepare(paths, input, selected, id, title, source, default_ua))
                .await.map_err(|_| "订阅解析任务未完成".to_owned())?
        }, move |r| Message::ProfilePrepared(epoch, r));
    }

    fn activate_profile(&mut self, id: String) {
        let epoch = self.next_selection();
        self.pending_profile = Some(id.clone());
        let paths = self.paths.clone();
        let queue = self.activation_queue.clone();
        let latest = self.profile_epoch.clone();
        let target = id.clone();
        self.perform(async move {
            let _turn = queue.lock().await;
            if latest.load(Ordering::Relaxed) != epoch { return None; }
            Some(tokio::task::spawn_blocking(move || LoadedProfile::read(&paths, &target))
                .await.unwrap_or_else(|_| Err("配置加载任务未完成".into())))
        }, move |r| r.map_or(Message::Noop, |result| Message::Activated(epoch, id, result)));
    }

    fn apply_profile(&mut self, id: String, profile: LoadedProfile, trigger_reload: bool) {
        let reload = trigger_reload && (self.is_connected() || self.is_connecting());
        self.batch_probe.invalidate();
        self.cancel_failover();
        self.cancel_ai_failover();
        self.invalidate_outlet_check();
        self.loading_initial = false;
        if self.settings.active_profile_id.as_deref() != Some(id.as_str()) {
            self.node_delays = Arc::default();
        }
        self.settings.active_profile_id = Some(id);
        self.settings.selected_node = profile.selected;
        self.set_nodes(profile.nodes);
        self.active_raw_yaml = Some(profile.raw);
        self.providers_due = profile.next_refresh;
        self.node_query.clear();
        self.region_filter = None;
        self.hide_dead_nodes = false;
        self.sort_by_delay = false;
        self.scroll_to_active_tick = self.scroll_to_active_tick.wrapping_add(1);
        self.save_settings_quiet();
        if self.pane == ActivePane::Import { self.pane = ActivePane::Nodes; }
        self.clear_banner();
        if reload {
            self.set_banner_info("正在热切换订阅配置…");
            self.hot_reload_or_reconnect(
                ReloadCleanup::PrimaryOutlet,
                Some("已热切换订阅配置（未中断 TUN）".into()),
                false,
            );
        }
    }

    fn publish_import(&mut self, epoch: u64, import: PreparedImport) {
        let id = import.meta.id.clone();
        if import.refresh && !self.profiles.iter().any(|p| p.id == id) { return; }
        if let Err(e) = import.staged.publish() { return self.import_error(e); }
        self.subscription_retry.remove(&id);
        let count = import.meta.node_count;
        let title = if let Some(slot) = self.profiles.iter_mut().find(|p| p.id == id) {
            let keep_custom = slot.custom_name;
            let prev_name = slot.name.clone();
            let keep_auto_hours = slot.auto_update_hours;
            *slot = import.meta;
            if keep_custom {
                slot.name = prev_name;
                slot.custom_name = true;
            }
            slot.auto_update_hours = keep_auto_hours;
            slot.name.clone()
        } else {
            let t = import.meta.name.clone();
            self.profiles.insert(0, import.meta);
            t
        };
        if let Err(e) = self.paths.save_profiles_index(&self.profiles) { return self.import_error(e); }
        let is_ai_profile = self.settings.ai_profile_id.as_ref() == Some(&id);
        let ai_yaml_changed = is_ai_profile && self.ai_raw_yaml.as_ref() != Some(&import.profile.raw);
        if is_ai_profile {
            self.ai_batch_probe.invalidate();
            self.set_ai_nodes(import.profile.nodes.clone());
            self.ai_raw_yaml = Some(import.profile.raw.clone());
            let kept = self
                .settings
                .ai_selected_node
                .as_ref()
                .filter(|sel| import.profile.nodes.iter().any(|n| &n.name == *sel))
                .cloned()
                .or_else(|| import.profile.selected.clone());
            self.settings.ai_selected_node = kept;
            self.save_settings_quiet();
        }
        let current = self.profile_epoch.load(Ordering::Relaxed) == epoch;
        let activating_same = self.pending_profile.as_ref() == Some(&id);
        if !current && !activating_same &&
            !(self.pending_profile.is_none() && self.settings.active_profile_id.as_ref() == Some(&id)) { return; }
        if activating_same { self.next_selection(); }
        if import.refresh && !activating_same {
            let active = self.settings.active_profile_id.as_ref() == Some(&id);
            if !active || self.active_raw_yaml.as_ref() == Some(&import.profile.raw) {
                if active { self.providers_due = import.profile.next_refresh; }
                if ai_yaml_changed && (self.is_connected() || self.is_connecting()) {
                    self.set_banner_info(format!(
                        "正在热更新 AI 专线「{title}」（{count} 个节点）…"
                    ));
                    self.hot_reload_or_reconnect(
                        ReloadCleanup::AiOutletIfChanged,
                        Some(format!("已热更新 AI 专线「{title}」（{count} 个节点）")),
                        false,
                    );
                    return;
                }
                self.set_banner_ok(if import.unavailable > 0 {
                    format!("已保留可用缓存，{} 个来源暂不可用", import.unavailable)
                } else {
                    format!("已更新「{title}」，共 {count} 个节点")
                });
                return;
            }
        }
        let reload = self.is_connected() || self.is_connecting();
        self.apply_profile(id, import.profile, false);
        self.url_draft.clear();
        self.import_ua_draft.clear();
        self.import_ua_open = false;
        if reload {
            self.set_banner_info(format!("正在热重载「{title}」（{count} 个节点）…"));
            self.hot_reload_or_reconnect(
                if import.refresh {
                    if is_ai_profile {
                        ReloadCleanup::OutletsIfChanged
                    } else {
                        ReloadCleanup::PrimaryOutletIfChanged
                    }
                } else {
                    ReloadCleanup::PrimaryOutlet
                },
                Some(if import.unavailable > 0 {
                    format!("已载入 {count} 个节点，{} 个来源暂不可用", import.unavailable)
                } else {
                    format!("已热更新「{title}」（{count} 个节点）")
                }),
                false,
            );
        } else {
            self.set_banner_ok(if import.unavailable > 0 {
                format!("已载入 {count} 个节点，{} 个来源暂不可用，已保留可用缓存", import.unavailable)
            } else {
                format!("已导入「{title}」，共 {count} 个节点")
            });
        }
    }

    pub fn active_node_probe_banner(&self) -> Option<String> {
        if self.settings.mode == ProxyMode::Direct || self.testing_delays() {
            return None;
        }
        let error = self.active_node_delay().err?;
        let real_delays: Vec<NodeDelay> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| !n.is_info_placeholder())
            .map(|(i, _)| self.node_delays.get(i).copied().unwrap_or_default())
            .collect();
        let total = real_delays.len();
        let alive = real_delays.iter().filter(|d| d.ms.is_some()).count();
        let status = error.label_zh();
        if alive > 0 {
            Some(format!("{alive}/{total} 测速通过 · 当前节点测速{status}，可切换节点"))
        } else if total > 0 && real_delays.iter().all(|d| d.err.is_some()) {
            let all_timed_out = real_delays.iter().all(|d| d.err == Some(DelayError::TimedOut));
            let status = if all_timed_out { "超时" } else { "失败" };
            #[cfg(not(target_os = "android"))]
            if self.network.session_checking() {
                return Some("所有节点测速超时，正在复查连接…".into());
            }
            #[cfg(not(target_os = "android"))]
            return Some(format!("所有节点测速{status}"));
            #[cfg(target_os = "android")]
            Some(format!("所有节点测速{status}，请检查网络或更新订阅"))
        } else {
            Some(format!("当前节点测速{status}，可切换其他节点或重新测速"))
        }
    }

    fn refresh_diagnostics(&mut self) {
        self.diag_gen = self.diag_gen.wrapping_add(1);
        let gen_id = self.diag_gen;
        if !self.is_connected() {
            self.diag_loading = false;
            self.diag_connections = Arc::default();
            self.diag_error = Some("当前未连接，连接后即可查看实时分流命中".to_string());
            return;
        }
        self.diag_loading = true;
        let engine = self.engine.clone();
        self.perform(
            async move { engine.fetch_connections_snapshot(80).await },
            move |res| Message::DiagnosticsLoaded(gen_id, res),
        );
    }

    #[cfg(target_os = "android")]
    fn load_installed_apps(&mut self) {
        if self.installed_apps_loading {
            return;
        }
        self.installed_apps_loading = true;
        self.perform(
            async move {
                tokio::task::spawn_blocking(orbsi_core::android::list_installed_apps)
                    .await
                    .unwrap_or_else(|_| Err("读取应用列表任务未完成".to_string()))
            },
            Message::InstalledAppsLoaded,
        );
    }
}
fn display_plan(pref: Option<u16>) -> crate::window_plan::DisplayPlan {
    #[cfg(windows)]
    let (monitor, scale) = (
        window_win::orbsi_monitor(),
        window_win::read_windows_text_scale_percent(),
    );
    #[cfg(target_os = "macos")]
    let (monitor, scale) = (nsh_core::element::desktop::displays().iter().find(|d| d.primary)
        .map(mac_monitor).unwrap_or_else(crate::window_plan::MonitorMetrics::fallback_1080p), 100);
    #[cfg(not(any(windows, target_os = "macos")))]
    let (monitor, scale) = (crate::window_plan::MonitorMetrics::fallback_1080p(), 100);
    crate::window_plan::plan_for_monitor(monitor, scale, pref)
}

#[cfg(target_os = "macos")]
fn mac_monitor(display: &nsh_core::desktop::Display) -> crate::window_plan::MonitorMetrics {
    let scale = display.scale_factor;
    let pixels = |points: nsh_core::Points| (points.0 * scale).round() as i32;
    let work = display.visible_bounds;
    crate::window_plan::MonitorMetrics {
        phys_w: pixels(display.bounds.size.width),
        phys_h: pixels(display.bounds.size.height),
        work_left: pixels(work.origin.x),
        work_top: pixels(work.origin.y),
        work_w: pixels(work.size.width),
        work_h: pixels(work.size.height),
        dpi: (scale * 96.0).round() as u32,
    }
}


#[cfg(test)]
mod batch_tests {
    use super::{BatchProbe, NodeSwitch, detect_sleep_wake_jump_for_platform, missed_health_check};
    use std::time::Duration;

    #[test]
    fn sleep_wake_detector_distinguishes_normal_ticks_from_system_sleep() {
        // Desktop: both wall-clock skew and long mono suspension trigger wake recovery
        assert!(!detect_sleep_wake_jump_for_platform(Duration::from_secs(1), Duration::from_secs(1), false));
        assert!(!detect_sleep_wake_jump_for_platform(Duration::from_secs(1), Duration::from_secs(3), false));
        assert!(detect_sleep_wake_jump_for_platform(Duration::from_secs(1), Duration::from_secs(30), false));
        assert!(detect_sleep_wake_jump_for_platform(Duration::from_secs(30), Duration::from_secs(30), false));
        // Android: normal 60s backgrounding advances mono and wall together -> must NOT kill VPN!
        assert!(!detect_sleep_wake_jump_for_platform(Duration::from_secs(60), Duration::from_secs(60), true));
        // Android: true OS deep sleep advances wall clock >15s ahead of mono -> triggers recovery
        assert!(detect_sleep_wake_jump_for_platform(Duration::from_secs(10), Duration::from_secs(60), true));
    }

    #[test]
    fn switching_keeps_only_latest_click_including_return_to_original() {
        let mut state = NodeSwitch::default();
        assert!(!state.request("a", "a", false));
        assert!(state.request("b", "a", false));
        assert!(!state.request("c", "a", false));
        assert!(!state.request("d", "a", false));
        assert_eq!(state.desired(), Some("d"));
        assert!(!state.request("b", "a", false));
        assert!(state.queued.is_none());
        assert!(!state.request("a", "a", false));
        assert_eq!(state.queued.as_deref(), Some("a"));
        assert_eq!(state.writing.as_deref(), Some("b"));
    }

    #[test]
    fn clicks_during_connect_wait_for_controller() {
        let mut state = NodeSwitch::default();
        assert!(!state.request("b", "a", true));
        assert!(!state.request("c", "a", true));
        assert!(state.writing.is_none());
        assert_eq!(state.queued.take().as_deref(), Some("c"));
        assert!(state.request("c", "a", false));
    }

    #[test]
    fn health_requires_consecutive_misses_even_without_traffic() {
        let mut n = 0;
        for healthy in [false, false, true, false, true, false, false] {
            assert!(!missed_health_check(&mut n, healthy));
        }
        assert!(missed_health_check(&mut n, false));
        assert!(!missed_health_check(&mut n, true));
        assert_eq!(n, 0);
    }


    #[tokio::test]
    async fn stale_completion_cannot_finish_a_replacement_batch() {
        let mut batch = BatchProbe::default();
        let (old, cancelled) = batch.start().unwrap();
        assert!(batch.start().is_none());
        assert!(batch.accept(old, 4));
        assert_eq!(batch.completed, 4);
        batch.invalidate();
        assert!(cancelled.await.is_err());
        assert!(!batch.accept(old, 2));
        assert!(!batch.finish(old));
        let (new, mut live) = batch.start().unwrap();
        assert!(!batch.finish(old));
        assert!(!batch.accept(old, 5));
        assert_eq!(batch.completed, 0);
        assert!(matches!(live.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)));
        assert!(batch.finish(new));
        assert!(!batch.finish(new));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn stability_path_only_reacts_to_changes_and_redacts_addresses() {
        use super::PhysicalPath;
        let mut first = PhysicalPath { address: Some("192.0.2.1".into()),
            #[cfg(target_os = "macos")]
            interface: Some("en0".into()),
        };
        assert!(!format!("{first:?}").contains("192.0.2"));
        assert_eq!(first.update(first.clone()), None);
        let mut next = first.clone();
        next.address = Some("192.0.2.2".into());
        assert_eq!(first.update(next.clone()), Some(false));
        #[cfg(target_os = "macos")]
        {
            next.interface = Some("en1".into());
            assert_eq!(first.update(next), Some(true));
        }
        assert_eq!(first.update(PhysicalPath::default()), None);
    }

    #[test]
    fn stability_rank_requires_fresh_success_and_respects_ai_preference() {
        use super::{DelayError, NodeDelay, NodeItem, ranked_probe};
        let nodes = ["HK", "JP", "US"].map(|code| NodeItem {
            name: code.into(), protocol: "test".into(), region_code: code.into(),
            delay_ms: None, delay_error: None, is_info: false,
        });
        let mut delays = [NodeDelay::default(); 3];
        delays[0].apply(Ok(10));
        delays[1].apply(Ok(75));
        delays[2].apply(Ok(1));
        let probes = [("HK".into(), Ok(10)), ("JP".into(), Ok(75)), ("US".into(), Err(DelayError::Failed))];
        assert_eq!(ranked_probe(&nodes, &delays, &probes, true), Some(("JP".into(), 75)));
        assert_eq!(ranked_probe(&nodes, &delays, &probes, false), Some(("HK".into(), 10)));
        delays[0].apply(Err(DelayError::TimedOut));
        delays[0].apply(Ok(10));
        assert_eq!(ranked_probe(&nodes, &delays, &probes, false), Some(("JP".into(), 75)));
        assert!(ranked_probe(&nodes, &delays, &probes[2..], false).is_none());
    }

    #[test]
    fn failover_candidates_prioritize_fastest_favorites_same_region_and_skip_placeholders() {
        use super::{NodeDelay, NodeItem, select_failover_candidates};
        let mk = |name: &str, reg: &str| NodeItem {
            name: name.into(),
            protocol: "VLESS".into(),
            region_code: reg.into(),
            delay_ms: None,
            delay_error: None,
            is_info: false,
        };
        let nodes = vec![
            mk("剩余流量：120 GB", "GLOBAL"),
            mk("HK-Dead", "HK"),
            mk("US-Slow", "US"),
            mk("SG-Fast", "SG"),
            mk("JP-Fav", "JP"),
            mk("HK-Peer", "HK"),
            mk("DE-Other", "DE"),
        ];
        let delays = vec![
            NodeDelay::from(Ok(5)),
            NodeDelay::default(),
            NodeDelay::from(Ok(240)),
            NodeDelay::from(Ok(45)),
            NodeDelay::default(),
            NodeDelay::default(),
            NodeDelay::default(),
        ];
        let favorites = vec!["JP-Fav".into(), "Missing-Fav".into()];
        let picked = select_failover_candidates(&nodes, &delays, &favorites, "HK-Dead");
        assert_eq!(
            picked,
            vec!["SG-Fast", "US-Slow", "JP-Fav", "HK-Peer", "DE-Other"]
        );
    }

    fn make_test_app() -> (std::path::PathBuf, super::OrbsiApp) {
        use super::*;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "orbsi-ui-unit-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = AppPaths::from_root(dir.clone()).expect("temp AppPaths");
        let engine = ProxyEngine::new(paths.clone());
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let settings = AppSettings {
            disclaimer_accepted: true,
            onboarding_done: true,
            auto_check_updates: false,
            ..Default::default()
        };
        let plan = crate::window_plan::plan_for_monitor(
            crate::window_plan::MonitorMetrics {
                phys_w: 1920,
                phys_h: 1080,
                work_left: 0,
                work_top: 0,
                work_w: 1920,
                work_h: 1040,
                dpi: 96,
            },
            100,
            None,
        );
        let app = OrbsiApp {
            #[cfg(not(target_os = "android"))]
            network: network::Monitor::new(paths.root.clone()),
            tx,
            view_menu_request: 0,
            mini: false,
            #[cfg(windows)]
            mini_origin: None,
            #[cfg(windows)]
            last_main_phys_size: None,
            visible: true,
            minimized: false,
            display_plan: plan,
            quitting: false,
            traffic_pending: false,
            env_check_ticks: 0,
            claude_blocked: false,
            conn: ConnState::Disconnected,
            connect_gen: 0,
            mode_request: None,
            queued_mode: None,
            node_switch: NodeSwitch::default(),
            probe_id: 0,
            loading_initial: false,
            batch_probe: BatchProbe::default(),
            profile_epoch: Default::default(),
            activation_queue: Default::default(),
            pending_profile: None,
            import_epoch: 0,
            importing_busy: false,
            helper_busy: false,
            banner_msg: None,
            banner_action: None,
            pending_deep_link: None,
            url_draft: String::new(),
            import_ua_open: false,
            import_ua_draft: String::new(),
            default_ua_draft: String::new(),
            editing_profile_id: None,
            edit_profile_name: String::new(),
            edit_profile_url: String::new(),
            edit_profile_auto_hours: None,
            edit_profile_ua: String::new(),
            confirm_delete_profile_id: None,
            ai_picker_open: false,
            ai_nodes: Arc::default(),
            ai_delays: Arc::default(),
            ai_node_query: String::new(),
            ai_sort_by_delay: false,
            ai_hide_dead: false,
            ai_raw_yaml: None,
            ai_load_gen: 0,
            ai_node_switch: NodeSwitch::default(),
            ai_batch_probe: BatchProbe::default(),
            mini_style_save_gen: 0,
            node_query: String::new(),
            region_filter: None,
            hide_dead_nodes: false,
            sort_by_delay: false,
            favorites_only: false,
            scroll_to_active_tick: 0,
            batch_total: 0,
            auto_pick_after_batch: false,
            failover_in_flight: false,
            failover_gen: 0,
            last_failover_at: None,
            failover_window: VecDeque::new(),
            ai_failover_in_flight: false,
            ai_failover_gen: 0,
            last_ai_failover_at: None,
            ai_failover_window: VecDeque::new(),
            core_crash_restarts: VecDeque::new(),
            reload_gen: 0,
            outlet_checking: false,
            outlet_result: None,
            outlet_check_gen: 0,
            file_drag_hover: false,
            diag_connections: Arc::default(),
            diag_loading: false,
            diag_error: None,
            diag_filter: DiagFilter::All,
            diag_query: String::new(),
            diag_paused: false,
            diag_selected_id: None,
            user_rules_open: false,
            user_rule_draft: String::new(),
            user_rule_kind: UserRuleKind::DomainSuffix,
            user_rule_action: UserRuleAction::Direct,
            rule_tester_open: false,
            rule_test_query: String::new(),
            rule_test_result: None,
            local_proxy_port_draft: "7897".to_string(),
            diag_gen: 0,
            diag_tick: 0,
            #[cfg(target_os = "android")]
            installed_apps: Arc::default(),
            #[cfg(target_os = "android")]
            installed_apps_loading: false,
            #[cfg(target_os = "android")]
            app_proxy_query: String::new(),
            #[cfg(target_os = "android")]
            app_proxy_show_system: false,
            #[cfg(target_os = "android")]
            app_proxy_dirty: false,
            speed_down_bps: 0,
            speed_up_bps: 0,
            total_down_bytes: 0,
            total_up_bytes: 0,
            speed_history: std::collections::VecDeque::from(vec![0; 24]),
            nic_last_sample: None,
            mini_down_bps: 0,
            mini_history: std::collections::VecDeque::from(vec![0; 24]),
            mini_up_bps: 0,
            disclaimer_preview_open: false,
            install_kind: orbsi_core::updater::InstallKind::Portable,
            update_state: orbsi_core::updater::UpdateState::default(),
            update_checking: false,
            update_available: None,
            update_error: None,
            update_status_msg: None,
            update_stage: UpdateStage::Idle,
            update_cancel: None,
            update_download_gen: 0,
            update_progress_shared: Arc::new((AtomicU64::new(0), AtomicU64::new(0))),
            tutorial_step: None,
            traffic_miss_count: 0,
            last_poll_mono: None,
            last_poll_wall: None,
            #[cfg(not(target_os = "android"))]
            last_os_net_change: None,
            #[cfg(not(target_os = "android"))]
            physical_path: PhysicalPath::default(),
            wake_recovering: false,
            paths,
            engine,
            settings,
            profiles: Vec::new(),
            nodes: Arc::default(),
            node_delays: Arc::default(),
            active_raw_yaml: None,
            providers_due: None,
            refresh_in_flight: false,
            subscription_retry: Default::default(),
            applying_providers: false,
            core_version_label: None,
            helper_state: orbsi_core::win_net::HelperServiceState::NotInstalled,
            system_proxy_warning: None,
            pane: ActivePane::Nodes,
            pane_history: Vec::new(),
        };
        (dir, app)
    }

    #[test]
    fn row_click_does_not_yank_scroll_while_programmatic_select_and_step_do() {
        use super::{Message, NodeItem};
        use std::sync::Arc;
        let (dir, mut app) = make_test_app();
        let mk = |name: &str, reg: &str| NodeItem {
            name: name.into(),
            protocol: "VLESS".into(),
            region_code: reg.into(),
            delay_ms: None,
            delay_error: None,
            is_info: false,
        };
        app.set_nodes(Arc::new(vec![
            mk("HK-01", "HK"),
            mk("SG-02", "SG"),
            mk("JP-03", "JP"),
        ]));
        app.settings.selected_node = Some("HK-01".into());
        assert_eq!(app.scroll_to_active_tick, 0);

        app.update(Message::SelectNodeFromRow("SG-02".into()));
        assert_eq!(app.displayed_node().map(|n| n.name.as_str()), Some("SG-02"));
        assert_eq!(app.scroll_to_active_tick, 0);

        app.update(Message::StepNode(1));
        assert_eq!(app.displayed_node().map(|n| n.name.as_str()), Some("JP-03"));
        assert_eq!(app.scroll_to_active_tick, 1);

        app.update(Message::SelectNode("HK-01".into()));
        assert_eq!(app.displayed_node().map(|n| n.name.as_str()), Some("HK-01"));
        assert_eq!(app.scroll_to_active_tick, 2);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn displayed_getters_reflect_inflight_switches_and_roll_back_on_rpc_error() {
        use super::{ConnState, Message, NodeItem};
        use orbsi_core::config::ProxyMode;
        use std::sync::Arc;
        let (dir, mut app) = make_test_app();
        let mk = |name: &str| NodeItem {
            name: name.into(),
            protocol: "Trojan".into(),
            region_code: "US".into(),
            delay_ms: None,
            delay_error: None,
            is_info: false,
        };
        app.set_nodes(Arc::new(vec![mk("US-A"), mk("US-B")]));
        app.set_ai_nodes(Arc::new(vec![mk("AI-1"), mk("AI-2")]));
        app.settings.selected_node = Some("US-A".into());
        app.settings.ai_profile_id = Some("prof-1".into());
        app.settings.ai_selected_node = Some("AI-1".into());
        app.conn = ConnState::Connected {
            core_version: "v1.19.34".into(),
        };
        app.connect_gen = 7;

        assert!(app.node_switch.request("US-B", "US-A", false));
        assert!(app.ai_node_switch.request("AI-2", "AI-1", false));
        app.mode_request = Some(ProxyMode::Global);

        assert_eq!(app.active_node().map(|n| n.name.as_str()), Some("US-A"));
        assert_eq!(app.displayed_node().map(|n| n.name.as_str()), Some("US-B"));
        assert_eq!(app.active_ai_node().map(|n| n.name.as_str()), Some("AI-1"));
        assert_eq!(app.displayed_ai_node().map(|n| n.name.as_str()), Some("AI-2"));
        assert_eq!(app.settings.mode, ProxyMode::Rule);
        assert_eq!(app.displayed_mode(), ProxyMode::Global);

        // Simulate RPC failure: displayed getters cleanly roll back to confirmed state.
        app.update(Message::NodeApplied(7, "US-B".into(), Err("timeout".into())));
        app.update(Message::AiNodeApplied(7, "AI-2".into(), Err("timeout".into())));
        assert_eq!(app.displayed_node().map(|n| n.name.as_str()), Some("US-A"));
        assert_eq!(app.displayed_ai_node().map(|n| n.name.as_str()), Some("AI-1"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn visible_node_indices_keep_info_placeholders_unpinned_and_sorted_last() {
        use super::{NodeDelay, NodeItem};
        use std::sync::Arc;
        let (dir, mut app) = make_test_app();
        let mk = |name: &str, reg: &str| NodeItem {
            name: name.into(),
            protocol: "VLESS".into(),
            region_code: reg.into(),
            delay_ms: None,
            delay_error: None,
            is_info: false,
        };
        app.set_nodes(Arc::new(vec![
            mk("剩余流量：171 GB", "GLOBAL"),
            mk("HK-Slow", "HK"),
            mk("JP-Fav", "JP"),
            mk("SG-Fast", "SG"),
        ]));
        app.node_delays = Arc::new(vec![
            NodeDelay::from(Ok(1)),
            NodeDelay::from(Ok(120)),
            NodeDelay::from(Ok(90)),
            NodeDelay::from(Ok(30)),
        ]);
        app.settings.favorite_nodes = vec!["剩余流量：171 GB".into(), "JP-Fav".into()];

        // Unsorted with favorites: real favorites first, placeholder never pinned ahead of non-favorites' relative order.
        assert_eq!(app.visible_node_indices(), vec![2, 0, 1, 3]);

        // Delay sort: real favorites first, then fastest real nodes, info placeholder strictly last.
        app.sort_by_delay = true;
        assert_eq!(app.visible_node_indices(), vec![2, 3, 1, 0]);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn escape_pressed_dismisses_layers_in_priority_order() {
        use super::{ActivePane, Message};
        let (dir, mut app) = make_test_app();
        app.pane = ActivePane::Nodes;
        app.ai_picker_open = true;
        app.ai_node_query = "claude".into();
        app.node_query = "hk".into();
        app.region_filter = Some("HK".into());

        app.update(Message::EscapePressed);
        assert!(app.ai_picker_open);
        assert!(app.ai_node_query.is_empty());

        app.update(Message::EscapePressed);
        assert!(!app.ai_picker_open);
        assert_eq!(app.node_query, "hk");

        app.update(Message::EscapePressed);
        assert!(app.node_query.is_empty());
        assert_eq!(app.region_filter.as_deref(), Some("HK"));

        app.update(Message::EscapePressed);
        assert!(app.region_filter.is_none());

        app.pane = ActivePane::Diagnostics;
        app.diag_selected_id = Some("c1".into());
        app.user_rules_open = true;
        app.diag_query = "anthropic".into();

        app.update(Message::EscapePressed);
        assert!(app.diag_selected_id.is_none());
        assert!(app.user_rules_open);

        app.update(Message::EscapePressed);
        assert!(!app.user_rules_open);
        assert_eq!(app.diag_query, "anthropic");

        app.update(Message::EscapePressed);
        assert!(app.diag_query.is_empty());
        assert_eq!(app.pane, ActivePane::Diagnostics);

        app.update(Message::EscapePressed);
        assert_eq!(app.pane, ActivePane::Nodes);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn auto_failover_and_crash_restart_enforce_anti_storm_bounds_and_ai_region_priority() {
        use super::{
            allow_auto_failover_slot, allow_crash_restart_slot, select_ai_failover_candidates,
            NodeDelay,
        };
        use orbsi_core::config::{DelayError, NodeItem};
        use std::collections::VecDeque;
        use std::time::Instant;
        let t0 = Instant::now();
        let mut last = None;
        let mut window = VecDeque::new();
        // 1st automatic failover allowed
        assert!(allow_auto_failover_slot(&mut last, &mut window, t0));
        // Cooldown blocks <30s ping-pong
        assert!(!allow_auto_failover_slot(&mut last, &mut window, t0 + Duration::from_secs(10)));
        // 2nd & 3rd allowed after 30s spacing
        assert!(allow_auto_failover_slot(&mut last, &mut window, t0 + Duration::from_secs(30)));
        assert!(allow_auto_failover_slot(&mut last, &mut window, t0 + Duration::from_secs(60)));
        // 4th within 5 minutes blocked!
        assert!(!allow_auto_failover_slot(&mut last, &mut window, t0 + Duration::from_secs(120)));
        // After 5-minute rolling window expires, allowed again
        assert!(allow_auto_failover_slot(&mut last, &mut window, t0 + Duration::from_secs(301)));

        // Core crash auto-restart bounded to 2 restarts / 10 minutes
        let mut crashes = VecDeque::new();
        assert!(allow_crash_restart_slot(&mut crashes, t0));
        assert!(allow_crash_restart_slot(&mut crashes, t0 + Duration::from_secs(30)));
        assert!(!allow_crash_restart_slot(&mut crashes, t0 + Duration::from_secs(60)));
        assert!(allow_crash_restart_slot(&mut crashes, t0 + Duration::from_secs(601)));

        // AI failover candidates strictly prefer non-restricted regions (US/JP/SG) over HK/CN/RU
        let mk = |name: &str, region: &str| NodeItem {
            name: name.into(),
            protocol: "VLESS".into(),
            region_code: region.into(),
            delay_ms: None,
            delay_error: None,
            is_info: false,
        };
        let ai_nodes = vec![
            mk("HK-Fast", "HK"),
            mk("US-Active", "US"),
            mk("JP-Clean", "JP"),
            mk("SG-Fast", "SG"),
            mk("RU-Backup", "RU"),
        ];
        let ai_delays = vec![
            NodeDelay::from(Ok(15)),
            NodeDelay::from(Err(DelayError::TimedOut)),
            NodeDelay::from(Ok(70)),
            NodeDelay::from(Ok(45)),
            NodeDelay::from(Ok(25)),
        ];
        let cands = select_ai_failover_candidates(&ai_nodes, &ai_delays, "US-Active", false);
        let preferred = select_ai_failover_candidates(&ai_nodes, &ai_delays, "HK-Fast", true);
        assert_eq!(preferred[0], "US-Active");
        assert_eq!(cands[0], "SG-Fast");
        assert_eq!(cands[1], "JP-Clean");
        assert!(!cands.contains(&"US-Active".to_string()));
        assert!(cands.iter().position(|n| n == "JP-Clean").unwrap() < cands.iter().position(|n| n == "HK-Fast").unwrap());
    }

    #[test]
    fn engine_selection_is_manual_and_retains_guard() {
        use super::{ConnState, Message};
        let (dir, mut app) = make_test_app();
        assert!(!app.settings.use_mihomo);
        app.settings.claude_us_only = true;
        app.conn = ConnState::Connecting;
        app.update(Message::ToggleMihomo);
        assert!(!app.settings.use_mihomo);
        app.conn = ConnState::Disconnected;
        app.update(Message::ToggleMihomo);
        assert!(app.paths.load_settings().use_mihomo);
        app.update(Message::CoreLabelReady(false, "stale".into()));
        assert!(app.core_version_label.is_none());
        app.update(Message::ToggleMihomo);
        let prefs = app.paths.load_settings();
        assert!(prefs.claude_us_only && !prefs.use_mihomo);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn claude_protection_never_claims_a_pending_policy_is_live() {
        use super::{ConnState, Message};
        let (dir, mut app) = make_test_app();
        app.update(Message::ToggleClaudeProtection);
        assert!(app.settings.claude_us_only && app.paths.load_settings().claude_us_only);
        for state in [ConnState::Connecting, ConnState::Connected { core_version: "test".into() }] {
            app.conn = state;
            app.update(Message::ToggleClaudeProtection);
            assert!(app.settings.claude_us_only);
        }
        app.conn = ConnState::Disconnected;
        app.update(Message::ToggleClaudeProtection);
        assert!(!app.paths.load_settings().claude_us_only);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn deep_link_requires_explicit_confirmation_before_fetching_or_switching() {
        use super::{ActivePane, Message};
        let (dir, mut app) = make_test_app();
        app.settings.disclaimer_accepted = true;
        app.pane = ActivePane::Nodes;
        app.visible = false;

        let uri = "clash://install-config?url=https%3A%2F%2Fevil.example.com%2Fsub%3Ftoken%3D1&name=Untrusted";
        app.update(Message::OpenDeepLink(uri.to_string()));

        assert!(app.visible, "deep link should surface main window");
        assert_eq!(app.pane, ActivePane::Import, "deep link should navigate to Import pane");
        assert!(!app.importing_busy, "deep link must NEVER auto-fetch before confirmation");
        let pending = app
            .pending_deep_link
            .as_ref()
            .expect("pending_deep_link must be populated");
        assert_eq!(pending.scheme, "https");
        assert_eq!(pending.host, "evil.example.com");
        assert_eq!(pending.name.as_deref(), Some("Untrusted"));
        assert_eq!(app.url_draft, "https://evil.example.com/sub?token=1");

        app.update(Message::CancelDeepLinkImport);
        assert!(app.pending_deep_link.is_none());
        assert!(app.url_draft.is_empty());
        assert!(!app.importing_busy);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn step_node_respects_open_modals_and_background_failure_clears_busy_flags() {
        use super::{Message, NodeItem};
        use std::sync::Arc;
        let (dir, mut app) = make_test_app();
        app.settings.disclaimer_accepted = true;
        let mk = |name: &str| NodeItem {
            name: name.into(),
            protocol: "VLESS".into(),
            region_code: "US".into(),
            delay_ms: None,
            delay_error: None,
            is_info: false,
        };
        app.set_nodes(Arc::new(vec![mk("US-01"), mk("US-02")]));
        app.settings.selected_node = Some("US-01".into());

        // While AI picker drawer is open, Up/Down must NEVER change the daily node in the background!
        app.ai_picker_open = true;
        app.update(Message::StepNode(1));
        assert_eq!(app.settings.selected_node.as_deref(), Some("US-01"));

        app.ai_picker_open = false;
        app.update(Message::StepNode(1));
        assert_eq!(app.settings.selected_node.as_deref(), Some("US-02"));

        // Background task panic/abort must release all busy flags cleanly
        app.importing_busy = true;
        app.traffic_pending = true;
        app.failover_in_flight = true;
        app.ai_failover_in_flight = true;
        app.outlet_checking = true;
        app.update(Message::BackgroundTaskFailed("模拟异常".into()));
        assert!(!app.importing_busy);
        assert!(!app.traffic_pending);
        assert!(!app.failover_in_flight);
        assert!(!app.ai_failover_in_flight);
        assert!(!app.outlet_checking);
        assert!(app.banner_msg.is_some());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn batch6_rule_tester_user_rule_toggle_port_validation_ai_pick_and_banner_actions() {
        use super::{BannerAction, ConnState, Message, NodeDelay, NodeItem};
        use orbsi_core::config::{UserRule, UserRuleAction, UserRuleKind};
        use std::sync::Arc;

        let (dir, mut app) = make_test_app();

        // 1. ToggleUserRuleEnabled + RuleTester live sync
        let r = UserRule::new(UserRuleKind::DomainSuffix, "anthropic.com", UserRuleAction::Direct)
            .unwrap();
        app.settings.user_rules.push(r);
        app.rule_tester_open = true;
        app.update(Message::RuleTestQueryChanged("api.anthropic.com".into()));
        app.update(Message::RunRuleTest);
        assert!(app.rule_test_result.as_ref().unwrap().as_ref().unwrap().is_direct);

        app.update(Message::ToggleUserRuleEnabled(0));
        assert!(!app.settings.user_rules[0].enabled);
        assert!(!app.rule_test_result.as_ref().unwrap().as_ref().unwrap().is_direct);

        // 2. Local proxy port validation (reject < 1024, accept 1024..=65535)
        app.update(Message::LocalProxyPortDraftChanged("80".into()));
        app.update(Message::ApplyLocalProxyPort);
        assert_eq!(app.settings.local_proxy_port, None);
        app.update(Message::LocalProxyPortDraftChanged("17897abc".into()));
        assert_eq!(app.local_proxy_port_draft, "17897");
        app.update(Message::ApplyLocalProxyPort);
        assert_eq!(app.settings.local_proxy_port, Some(17897));

        // 3. SelectBestAiNode prefers fastest unrestricted region over faster restricted HK node
        let mk = |name: &str, reg: &str| NodeItem {
            name: name.into(),
            protocol: "VLESS".into(),
            region_code: reg.into(),
            delay_ms: None,
            delay_error: None,
            is_info: false,
        };
        app.settings.ai_profile_id = Some("ai-prof".into());
        app.set_ai_nodes(Arc::new(vec![
            mk("HK-10ms", "HK"),
            mk("JP-80ms", "JP"),
            mk("US-140ms", "US"),
        ]));
        app.ai_delays = Arc::new(vec![
            NodeDelay::from(Ok(10)),
            NodeDelay::from(Ok(80)),
            NodeDelay::from(Ok(140)),
        ]);
        app.settings.claude_us_only = true;
        app.update(Message::SelectBestAiNode);
        assert!(app.settings.ai_selected_node.is_none(), "cached delays do not verify a region");
        app.settings.claude_us_only = false;
        app.update(Message::SelectBestAiNode);
        assert_eq!(app.settings.ai_selected_node.as_deref(), Some("JP-80ms"));

        // 4. 1-click error banner suggestions + CopyDiagnosticSummary real delay propagation
        app.set_nodes(Arc::new(vec![mk("SG-01", "SG"), mk("JP-02", "JP")]));
        app.settings.selected_node = Some("SG-01".into());
        app.set_node_delay_by_name("SG-01", Ok(42));
        app.conn = ConnState::Connected {
            core_version: "v1.19.34".into(),
        };
        app.set_banner_err("探测的候选节点均不可达");
        assert_eq!(app.banner_action, Some(BannerAction::SelectFastestNode));
        app.set_banner_err("全局规则加载失败");
        assert_eq!(app.banner_action, Some(BannerAction::ResetGlobalRules));
        app.clear_banner();
        assert!(app.banner_action.is_none());

        let mut active_with_delay = app.active_node().cloned().unwrap();
        let d = app.active_node_delay();
        active_with_delay.delay_ms = d.ms;
        active_with_delay.delay_error = d.err;
        let summary = app.engine.build_diagnostic_summary(
            &app.settings,
            Some(&active_with_delay),
            Some("v1.19.34"),
            &app.diag_connections,
        );
        assert!(summary.contains("42ms"), "diagnostic summary must include measured delay: {summary}");
        assert!(!summary.contains("untested"), "diagnostic summary must not report untested when measured: {summary}");

        let _ = std::fs::remove_dir_all(dir);
    }
}
