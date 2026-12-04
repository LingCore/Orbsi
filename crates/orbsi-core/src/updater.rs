//! Win顺 (WinShun) compatible release checker, verified mirror downloader, safe PKZIP
//! extractor, and installer/portable update handoff for Orbsi.
//!
//! Protocol compatibility:
//! - Default feed: `https://lcstp.com/updates/orbsi/stable.json?platform=windows&arch=x64&osVersion=X.Y.Z`
//!   (plus `&package=portable` when running in portable mode).
//! - Override via `ORBSI_UPDATE_FEED` env var (allows loopback HTTP strictly for automated E2E tests).
//! - Supports both 拾穗发布服务's filtered single-asset JSON and standard GitHub Releases JSON.
//! - Every downloaded package is verified by byte length + SHA-256 before unpacking or running.

use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::config::{now_epoch_secs, AppPaths};

/// Fixed Inno Setup AppId GUID — MUST match `installer/Orbsi.iss` identically!
pub const ORBSI_APP_GUID: &str = "8F3C9A1E-6D4B-4E2A-9B7F-3C5E8A1D4B20";
pub const UNINSTALL_REG_SUBKEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{8F3C9A1E-6D4B-4E2A-9B7F-3C5E8A1D4B20}_is1";
pub const PROJECT_PAGE_URL: &str = "https://lcstp.com/projects/orbsi";
pub const DOWNLOADS_PAGE_URL: &str = "https://lcstp.com/projects/orbsi#downloads";
pub const DEFAULT_FEED_BASE: &str = "https://lcstp.com/updates/orbsi/stable.json";
pub const PROJECTS_API_URL: &str = "https://lcstp.com/api/v1/projects";
pub const ORBSI_INSTALL_PING_URL: &str = "https://lcstp.com/api/v1/projects/orbsi/installs";
pub const UPDATING_MUTEX_NAME: &str = "Local\\Orbsi.Updating";
pub const STAGE_FOLDER_NAME: &str = ".orbsi-update-new";
pub const BACKUP_FOLDER_NAME: &str = ".orbsi-update-old";

const MAX_PACKAGE_BYTES: u64 = 400 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 5000;
const MAX_ZIP_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallKind {
    Portable,
    AllUsers,
    CurrentUser,
    None,
}

impl InstallKind {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Portable => "绿色便携版",
            Self::AllUsers => "系统安装版",
            Self::CurrentUser => "用户安装版",
            Self::None => "独立运行版",
        }
    }

    pub fn can_self_update(self) -> bool {
        matches!(self, Self::Portable | Self::AllUsers | Self::CurrentUser)
    }

    pub fn is_portable(self) -> bool {
        self == Self::Portable
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    pub mirrors: Vec<String>,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub version: String,
    pub page_url: String,
    pub notes: String,
    pub published_at: String,
    pub urgent: bool,
    pub summary: String,
    pub highlights: Vec<String>,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    UpToDate { etag: Option<String> },
    NotModified,
    UpdateAvailable {
        release: ReleaseInfo,
        asset: Option<ReleaseAsset>,
        etag: Option<String>,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateState {
    #[serde(default)]
    pub last_checked_secs: u64,
    #[serde(default)]
    pub skipped_version: Option<String>,
    #[serde(default)]
    pub pending_version: Option<String>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub install_id: Option<String>,
    #[serde(default)]
    pub last_install_ping_secs: u64,
    #[serde(default)]
    pub cached_user_counts: HashMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostUpdateNotice {
    pub is_error: bool,
    pub message: String,
}

impl UpdateState {
    pub fn load(paths: &AppPaths) -> Self {
        let Ok(raw) = fs::read_to_string(&paths.update_state_file) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self, paths: &AppPaths) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("序列化更新状态失败: {e}"))?;
        if let Some(parent) = paths.update_state_file.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建更新目录失败: {e}"))?;
        }
        let tmp = paths.update_state_file.with_extension("tmp");
        fs::write(&tmp, json.as_bytes()).map_err(|e| format!("写入更新状态失败: {e}"))?;
        if paths.update_state_file.exists() {
            let _ = fs::remove_file(&paths.update_state_file);
        }
        fs::rename(&tmp, &paths.update_state_file)
            .map_err(|e| format!("保存更新状态失败: {e}"))?;
        Ok(())
    }

    /// Returns (or generates once) a random anonymous installation identifier matching Win顺's
    /// `/api/v1/projects/{slug}/installs` counting protocol.
    pub fn ensure_install_id(&mut self) -> String {
        if let Some(id) = self.install_id.as_deref() {
            if id.len() >= 16 {
                return id.to_string();
            }
        }
        let mut h = Sha256::new();
        h.update(now_epoch_secs().to_le_bytes());
        h.update(std::process::id().to_le_bytes());
        if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            h.update(d.as_nanos().to_le_bytes());
        }
        let ptr_addr = (self as *const Self as usize).to_le_bytes();
        h.update(ptr_addr);
        let digest = h.finalize();
        let hex: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
        let formatted = format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        );
        self.install_id = Some(formatted.clone());
        formatted
    }
}

#[derive(Debug, Deserialize)]
struct RawProjectsResponse {
    #[serde(default)]
    projects: Vec<RawProjectItem>,
}

#[derive(Debug, Deserialize)]
struct RawProjectItem {
    #[serde(default)]
    slug: String,
    #[serde(default)]
    stats: Option<RawProjectStats>,
}

#[derive(Debug, Deserialize)]
struct RawProjectStats {
    #[serde(default)]
    users: u64,
}

pub fn parse_projects_user_counts(raw: &str) -> Result<HashMap<String, u64>, String> {
    let parsed: RawProjectsResponse =
        serde_json::from_str(raw).map_err(|e| format!("解析项目用户量失败: {e}"))?;
    let mut map = HashMap::new();
    for item in parsed.projects {
        if !item.slug.is_empty() {
            let users = item.stats.map(|s| s.users).unwrap_or(0);
            map.insert(item.slug.to_ascii_lowercase(), users);
        }
    }
    Ok(map)
}

/// Fetches live per-project user counts from `https://lcstp.com/api/v1/projects`
/// (same source as Win顺's About / 拾穗计划 page).
pub async fn fetch_gleaning_user_counts(app_version: &str) -> Result<HashMap<String, u64>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent(format!("Orbsi/{app_version}"))
        .build()
        .map_err(|e| format!("创建网络客户端失败: {e}"))?;
    let resp = client
        .get(PROJECTS_API_URL)
        .send()
        .await
        .map_err(|e| format!("获取用户量失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("获取用户量返回状态 {}", resp.status()));
    }
    let body = resp
        .text()
        .await
        .map_err(|e| format!("读取用户量响应失败: {e}"))?;
    parse_projects_user_counts(&body)
}

/// Sends a one-shot anonymous install heartbeat to `lcstp.com` (rate-limited by caller to 24h),
/// matching Win顺's `/api/v1/projects/{slug}/installs` payload. Errors are ignored silently.
pub async fn report_anonymous_install(install_id: &str, app_version: &str) {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .user_agent(format!("Orbsi/{app_version}"))
        .build()
    else {
        return;
    };
    let payload = serde_json::json!({
        "installId": install_id,
        "version": app_version,
        "platform": "windows",
        "arch": "x64",
        "osVersion": windows_os_version_string(),
    });
    let _ = client.post(ORBSI_INSTALL_PING_URL).json(&payload).send().await;
}

/// Detects whether the current executable is running as Portable (`<exe_dir>\data`),
/// Inno Setup AllUsers / CurrentUser install, or an unmanaged standalone/dev copy.
pub fn detect_install_kind(paths: &AppPaths) -> InstallKind {
    if paths.is_portable {
        return InstallKind::Portable;
    }
    let Some(app_dir) = current_app_dir() else {
        return InstallKind::None;
    };
    detect_install_kind_for_dir(&app_dir, false)
}

pub fn detect_install_kind_for_dir(app_dir: &Path, is_portable: bool) -> InstallKind {
    if is_portable {
        return InstallKind::Portable;
    }
    #[cfg(windows)]
    {
        if same_folder(
            read_uninstall_install_location(true, true).as_deref(),
            app_dir,
        ) || same_folder(
            read_uninstall_install_location(true, false).as_deref(),
            app_dir,
        ) {
            return InstallKind::AllUsers;
        }
        if same_folder(
            read_uninstall_install_location(false, true).as_deref(),
            app_dir,
        ) {
            return InstallKind::CurrentUser;
        }
    }
    #[cfg(not(windows))]
    let _ = app_dir;
    InstallKind::None
}

pub fn current_app_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

pub fn normalized_version(tag: &str) -> String {
    let t = tag.trim();
    t.strip_prefix('v')
        .or_else(|| t.strip_prefix('V'))
        .unwrap_or(t)
        .to_string()
}

fn version_parts(ver: &str) -> Vec<u32> {
    let core = normalized_version(ver);
    let main = core.split('-').next().unwrap_or(&core);
    main.split('.')
        .map(|s| s.parse::<u32>().unwrap_or(0))
        .collect()
}

pub fn is_newer(candidate: &str, base: &str) -> bool {
    let a = version_parts(candidate);
    let b = version_parts(base);
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

pub fn same_version(a: &str, b: &str) -> bool {
    let a = a.trim();
    let b = b.trim();
    !a.is_empty() && !b.is_empty() && !is_newer(a, b) && !is_newer(b, a)
}

pub fn build_feed_url(kind: InstallKind) -> String {
    let mut url = std::env::var("ORBSI_UPDATE_FEED")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let os_ver = windows_os_version_string();
            format!("{DEFAULT_FEED_BASE}?platform=windows&arch=x64&osVersion={os_ver}")
        });
    if kind.is_portable() && !url.contains("package=") {
        let sep = if url.contains('?') { '&' } else { '?' };
        url.push_str(&format!("{sep}package=portable"));
    }
    url
}

pub fn loopback_http_allowed() -> bool {
    std::env::var("ORBSI_UPDATE_FEED")
        .ok()
        .map(|u| is_loopback_http_url(u.trim()))
        .unwrap_or(false)
}

pub fn is_loopback_http_url(raw: &str) -> bool {
    let Ok(u) = url::Url::parse(raw) else {
        return false;
    };
    if u.scheme() != "http" {
        return false;
    }
    matches!(
        u.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
        Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
    )
}

pub fn safe_release_page_url(page_url: &str) -> String {
    if let Ok(u) = url::Url::parse(page_url.trim()) {
        if u.scheme() == "https" && u.username().is_empty() && u.password().is_none() {
            if let Some(host) = u.host_str() {
                if host.eq_ignore_ascii_case("lcstp.com")
                    || host.eq_ignore_ascii_case("github.com")
                {
                    return u.to_string();
                }
            }
        }
    }
    PROJECT_PAGE_URL.to_string()
}

pub fn download_urls(asset: &ReleaseAsset, allow_loopback_http: bool) -> Vec<String> {
    let mut out = Vec::new();
    // Mirrors first (domestic CDN speed), official URL last as reliable fallback.
    let candidates = asset
        .mirrors
        .iter()
        .chain(std::iter::once(&asset.url));
    for raw in candidates {
        let trimmed = raw.trim();
        let Ok(u) = url::Url::parse(trimmed) else {
            continue;
        };
        let allowed = (u.scheme() == "https" && u.host_str().is_some())
            || (allow_loopback_http && is_loopback_http_url(trimmed));
        if allowed && !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

#[derive(Debug, Deserialize)]
struct RawRelease {
    tag_name: Option<String>,
    html_url: Option<String>,
    body: Option<String>,
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<RawAsset>,
}

#[derive(Debug, Deserialize)]
struct RawAsset {
    name: Option<String>,
    browser_download_url: Option<String>,
    #[serde(default)]
    mirrors: Vec<String>,
    size: Option<u64>,
    digest: Option<String>,
}

pub fn parse_release_json(raw: &str) -> Result<ReleaseInfo, String> {
    let parsed: RawRelease =
        serde_json::from_str(raw).map_err(|e| format!("解析更新响应失败: {e}"))?;
    let tag = parsed
        .tag_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "更新响应缺少 tag_name 字段".to_string())?;
    let version = normalized_version(tag);
    let notes = parsed.body.unwrap_or_default();
    let page_url = safe_release_page_url(parsed.html_url.as_deref().unwrap_or(""));
    let published_at = parsed.published_at.unwrap_or_default();
    let urgent = parse_urgent_flag(&notes);
    let summary = extract_zh_summary(&notes);
    let highlights = extract_zh_highlights(&notes);

    let mut assets = Vec::new();
    for a in parsed.assets {
        let Some(name) = a.name.filter(|s| !s.trim().is_empty()) else {
            continue;
        };
        let url = a.browser_download_url.unwrap_or_default();
        let size = a.size.unwrap_or(0);
        let sha256 = parse_sha256_digest(a.digest.as_deref().unwrap_or("")).unwrap_or_default();
        assets.push(ReleaseAsset {
            name,
            url,
            mirrors: a.mirrors,
            size,
            sha256,
        });
    }

    Ok(ReleaseInfo {
        version,
        page_url,
        notes,
        published_at,
        urgent,
        summary,
        highlights,
        assets,
    })
}

fn parse_sha256_digest(digest: &str) -> Option<String> {
    let hex = digest
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| digest.trim().strip_prefix("SHA256:"))?;
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

fn parse_urgent_flag(notes: &str) -> bool {
    notes.lines().any(|line| {
        let t = line.trim().to_ascii_lowercase();
        (t.starts_with("<!--") && t.ends_with("-->"))
            && (t.contains("orbsi-push now") || t.contains("winshun-push now"))
    })
}

fn contains_han(s: &str) -> bool {
    s.chars().any(|c| ('\u{3400}'..='\u{9FFF}').contains(&c))
}

fn split_bilingual_zh(text: &str) -> String {
    for (idx, ch) in text.char_indices() {
        if matches!(ch, '。' | '！' | '？') {
            let end = idx + ch.len_utf8();
            let rest = text[end..].trim();
            if !rest.is_empty() && !contains_han(rest) {
                return text[..end].trim().to_string();
            }
        }
    }
    text.trim().to_string()
}

fn extract_zh_summary(notes: &str) -> String {
    let lines: Vec<&str> = notes.lines().collect();
    let mut i = 0;
    while i < lines.len() && lines[i].trim().is_empty() {
        i += 1;
    }
    if i >= lines.len() || lines[i].trim_start().starts_with('#') || lines[i].trim_start().starts_with("<!--") {
        return String::new();
    }
    let mut parts = Vec::new();
    while i < lines.len() {
        let t = lines[i].trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("<!--") {
            break;
        }
        parts.push(t);
        i += 1;
    }
    split_bilingual_zh(&parts.join(" "))
}

fn extract_zh_highlights(notes: &str) -> Vec<String> {
    let lines: Vec<&str> = notes.lines().collect();
    let mut start = None;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("## ")
            && (t.to_ascii_lowercase().contains("what's new") || t.contains("新功能") || t.contains("更新内容"))
        {
            start = Some(i + 1);
            break;
        }
    }
    let Some(mut i) = start else {
        // Fallback: grab first up to 4 bullet items anywhere in notes
        return notes
            .lines()
            .filter_map(|l| l.trim().strip_prefix("- "))
            .map(|s| split_bilingual_zh(s.trim()))
            .filter(|s| !s.is_empty())
            .take(4)
            .collect();
    };
    let mut out = Vec::new();
    while i < lines.len() {
        let raw = lines[i];
        let t = raw.trim();
        if t.starts_with('#') {
            break;
        }
        if let Some(item) = t.strip_prefix("- ") {
            let cleaned = split_bilingual_zh(item.trim());
            if !cleaned.is_empty() {
                out.push(cleaned);
            }
            if out.len() >= 5 {
                break;
            }
        }
        i += 1;
    }
    out
}

/// Selects the right verified package asset for this installation kind (Setup or Portable ZIP).
pub fn select_asset(info: &ReleaseInfo, kind: InstallKind) -> Option<ReleaseAsset> {
    let suffix = if kind.is_portable() {
        "-x64-portable.zip"
    } else {
        "-x64-setup.exe"
    };
    info.assets
        .iter()
        .find(|a| {
            a.name.starts_with("Orbsi-")
                && a.name.ends_with(suffix)
                && a.size > 0
                && a.size <= MAX_PACKAGE_BYTES
                && a.sha256.len() == 64
        })
        .cloned()
}

/// Checks the update feed (ETag-aware, 204/304 aware) against `current_version`.
pub async fn check_for_update(
    current_version: &str,
    kind: InstallKind,
    etag: Option<&str>,
) -> Result<CheckOutcome, String> {
    let feed_url = build_feed_url(kind);
    let client = reqwest::Client::builder()
        .user_agent(format!("Orbsi/{current_version} (Windows; x64)"))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(18))
        .build()
        .map_err(|e| format!("初始化更新客户端失败: {e}"))?;

    let mut req = client.get(&feed_url).header("Accept", "application/json");
    if let Some(tag) = etag.filter(|s| !s.trim().is_empty()) {
        req = req.header("If-None-Match", tag);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("检查更新失败（网络不可达）: {e}"))?;
    let status = resp.status().as_u16();
    let new_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if status == 304 {
        return Ok(CheckOutcome::NotModified);
    }
    if status == 204 {
        return Ok(CheckOutcome::UpToDate { etag: new_etag });
    }
    if status != 200 {
        return Err(format!("更新服务返回异常状态 HTTP {status}"));
    }

    let body = resp
        .text()
        .await
        .map_err(|e| format!("读取更新响应失败: {e}"))?;
    let info = parse_release_json(&body)?;
    if !is_newer(&info.version, current_version) {
        return Ok(CheckOutcome::UpToDate { etag: new_etag });
    }
    let asset = select_asset(&info, kind);
    Ok(CheckOutcome::UpdateAvailable {
        release: info,
        asset,
        etag: new_etag,
    })
}

pub fn sanitize_version_for_filename(version: &str) -> String {
    version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect()
}

pub fn package_target_path(paths: &AppPaths, version: &str, kind: InstallKind) -> PathBuf {
    let safe_ver = sanitize_version_for_filename(version);
    let suffix = if kind.is_portable() {
        "portable.zip"
    } else {
        "setup.exe"
    };
    paths
        .updates_dir
        .join(format!("Orbsi-{safe_ver}-x64-{suffix}"))
}

/// Streams the update package from mirrors (then official URL) into `<target>.partial`,
/// computing SHA-256 on the fly, checking exact byte count and digest, and renaming cleanly.
pub async fn download_and_verify_asset<F>(
    asset: &ReleaseAsset,
    target_path: &Path,
    cancel: Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<PathBuf, String>
where
    F: FnMut(u64, u64),
{
    if asset.size == 0 || asset.size > MAX_PACKAGE_BYTES {
        return Err("更新包大小超出安全范围".to_string());
    }
    if asset.sha256.len() != 64 {
        return Err("更新清单缺少有效的 SHA-256 校验值".to_string());
    }
    let urls = download_urls(asset, loopback_http_allowed());
    if urls.is_empty() {
        return Err("更新清单缺少安全的 HTTPS 下载源".to_string());
    }
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建更新下载目录失败: {e}"))?;
    }

    // Reuse an already-downloaded file if its size & SHA-256 match exactly!
    if target_path.is_file() {
        if let Ok(meta) = fs::metadata(target_path) {
            if meta.len() == asset.size {
                if let Ok(existing_sha) = crate::core_binary::sha256_file(target_path) {
                    if existing_sha.eq_ignore_ascii_case(&asset.sha256) {
                        on_progress(asset.size, asset.size);
                        return Ok(target_path.to_path_buf());
                    }
                }
            }
        }
        let _ = fs::remove_file(target_path);
    }

    let client = reqwest::Client::builder()
        .user_agent("Orbsi-Updater/1.0")
        .connect_timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| format!("初始化下载客户端失败: {e}"))?;

    let partial = target_path.with_extension("partial");
    let mut last_err = String::from("所有下载源均失败");

    for url in &urls {
        if cancel.load(Ordering::Relaxed) {
            let _ = fs::remove_file(&partial);
            return Err("已取消更新下载".to_string());
        }
        let _ = fs::remove_file(&partial);
        on_progress(0, asset.size);

        let resp = match client.get(url).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                last_err = format!("下载源返回 HTTP {}", r.status().as_u16());
                continue;
            }
            Err(e) => {
                last_err = format!("连接下载源失败: {e}");
                continue;
            }
        };

        let mut file = match File::create(&partial) {
            Ok(f) => f,
            Err(e) => return Err(format!("无法创建临时下载文件: {e}")),
        };
        let mut hasher = Sha256::new();
        let mut received: u64 = 0;
        let mut resp = resp;
        let mut failed: Option<String> = None;

        loop {
            if cancel.load(Ordering::Relaxed) {
                failed = Some("已取消更新下载".to_string());
                break;
            }
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    received = received.saturating_add(chunk.len() as u64);
                    if received > asset.size {
                        failed = Some("下载字节数超出清单声明大小".to_string());
                        break;
                    }
                    if let Err(e) = file.write_all(&chunk) {
                        failed = Some(format!("写入更新包失败: {e}"));
                        break;
                    }
                    hasher.update(&chunk);
                    on_progress(received, asset.size);
                }
                Ok(None) => break,
                Err(e) => {
                    failed = Some(format!("下载中断: {e}"));
                    break;
                }
            }
        }
        let _ = file.flush();
        drop(file);

        if let Some(err) = failed {
            let _ = fs::remove_file(&partial);
            if cancel.load(Ordering::Relaxed) {
                return Err(err);
            }
            last_err = err;
            continue;
        }

        if received != asset.size {
            let _ = fs::remove_file(&partial);
            last_err = format!("下载不完整（期望 {} B，实际 {} B）", asset.size, received);
            continue;
        }

        let digest = hex_lower(&hasher.finalize());
        if !digest.eq_ignore_ascii_case(&asset.sha256) {
            let _ = fs::remove_file(&partial);
            last_err = "安装包 SHA-256 校验不匹配，已拒绝使用".to_string();
            continue;
        }

        // Move partial -> target with short retry for AV scanners inspecting the new file
        let mut renamed = false;
        for _ in 0..20 {
            if target_path.exists() {
                let _ = fs::remove_file(target_path);
            }
            if fs::rename(&partial, target_path).is_ok() {
                renamed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if !renamed {
            let _ = fs::remove_file(&partial);
            return Err("安全软件可能正在占用下载文件，请稍后重试".to_string());
        }

        return Ok(target_path.to_path_buf());
    }

    Err(last_err)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/* ============================================================================
   SAFE ZERO-NEW-DEPENDENCY PKZIP EXTRACTOR (STORED + DEFLATE)
   ============================================================================ */

struct ZipEntryMeta {
    name: String,
    compression: u16,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
    external_attrs: u32,
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, String> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| "ZIP 文件头损坏".to_string())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, String> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| "ZIP 文件头损坏".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn is_windows_reserved_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part).trim();
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    if upper.len() == 4
        && (upper.starts_with("COM") || upper.starts_with("LPT"))
        && upper.as_bytes()[3].is_ascii_digit()
    {
        return true;
    }
    false
}

fn parse_zip_central_directory(data: &[u8]) -> Result<Vec<ZipEntryMeta>, String> {
    if data.len() < 22 {
        return Err("无效的 ZIP 压缩包".to_string());
    }
    let search_start = data.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for i in (search_start..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let comment_len = read_u16_le(data, i + 20)? as usize;
            if i + 22 + comment_len == data.len() {
                eocd_pos = Some(i);
                break;
            }
        }
    }
    let eocd = eocd_pos.ok_or_else(|| "ZIP 缺少中央目录结束标记".to_string())?;
    let total_entries = read_u16_le(data, eocd + 10)? as usize;
    let cd_size = read_u32_le(data, eocd + 12)? as usize;
    let cd_offset = read_u32_le(data, eocd + 16)? as usize;

    if total_entries == 0 || total_entries > MAX_ZIP_ENTRIES {
        return Err(format!("ZIP 文件条目数异常（{total_entries}）"));
    }
    if cd_offset.saturating_add(cd_size) > data.len() {
        return Err("ZIP 中央目录越界".to_string());
    }

    let mut entries = Vec::with_capacity(total_entries);
    let mut pos = cd_offset;
    for _ in 0..total_entries {
        if pos + 46 > data.len() || &data[pos..pos + 4] != b"PK\x01\x02" {
            return Err("ZIP 中央目录条目损坏".to_string());
        }
        let compression = read_u16_le(data, pos + 10)?;
        let compressed_size = u64::from(read_u32_le(data, pos + 20)?);
        let uncompressed_size = u64::from(read_u32_le(data, pos + 24)?);
        let name_len = read_u16_le(data, pos + 28)? as usize;
        let extra_len = read_u16_le(data, pos + 30)? as usize;
        let comment_len = read_u16_le(data, pos + 32)? as usize;
        let external_attrs = read_u32_le(data, pos + 38)?;
        let local_header_offset = u64::from(read_u32_le(data, pos + 42)?);

        let name_end = pos + 46 + name_len;
        let name_bytes = data
            .get(pos + 46..name_end)
            .ok_or_else(|| "ZIP 条目文件名越界".to_string())?;
        let name = String::from_utf8_lossy(name_bytes).replace('\\', "/");

        entries.push(ZipEntryMeta {
            name,
            compression,
            compressed_size,
            uncompressed_size,
            local_header_offset,
            external_attrs,
        });
        pos = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
    }
    Ok(entries)
}

/// Safely unpacks a verified portable ZIP into `stage_dir`, stripping a single common top-level
/// directory (e.g. `Orbsi/`), never touching `data/`, and verifying `orbsi.exe` is present.
pub fn unpack_portable_zip(zip_path: &Path, stage_dir: &Path) -> Result<(), String> {
    let data = fs::read(zip_path).map_err(|e| format!("读取便携版更新包失败: {e}"))?;
    let entries = parse_zip_central_directory(&data)?;

    // Determine if all entries share a single non-empty root directory (e.g. "Orbsi/...")
    let mut top_dirs: HashSet<String> = HashSet::new();
    let mut has_root_file = false;
    for e in &entries {
        let trimmed = e.name.trim_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        if let Some((first, _)) = trimmed.split_once('/') {
            top_dirs.insert(first.to_string());
        } else if e.name.ends_with('/') {
            top_dirs.insert(trimmed.to_string());
        } else {
            has_root_file = true;
        }
    }
    let strip_prefix = if !has_root_file && top_dirs.len() == 1 {
        top_dirs.into_iter().next()
    } else {
        None
    };

    if stage_dir.exists() {
        let _ = fs::remove_dir_all(stage_dir);
    }
    fs::create_dir_all(stage_dir).map_err(|e| format!("创建临时解压目录失败: {e}"))?;

    let mut total_unpacked: u64 = 0;
    for e in &entries {
        // Reject POSIX symlinks (mode 0o120000 in upper 16 bits of external_attrs)
        if ((e.external_attrs >> 16) & 0o170000) == 0o120000 {
            return Err(format!("更新包包含不允许的符号链接: {}", e.name));
        }

        let rel_raw = if let Some(prefix) = &strip_prefix {
            let pfx = format!("{prefix}/");
            if let Some(rest) = e.name.strip_prefix(&pfx) {
                rest
            } else if e.name.trim_end_matches('/') == prefix {
                continue;
            } else {
                e.name.as_str()
            }
        } else {
            e.name.as_str()
        };

        let is_dir = rel_raw.ends_with('/');
        let rel_trimmed = rel_raw.trim_matches('/');
        if rel_trimmed.is_empty() {
            continue;
        }

        // Validate every path component strictly (zip-slip, drive letters, reserved device names)
        let mut rel_path = PathBuf::new();
        let mut first_comp: Option<&str> = None;
        for part in rel_trimmed.split('/') {
            if part.is_empty()
                || part == "."
                || part == ".."
                || part.contains(':')
                || part.contains('\0')
                || is_windows_reserved_name(part)
            {
                return Err(format!("更新包路径不安全: {}", e.name));
            }
            if first_comp.is_none() {
                first_comp = Some(part);
            }
            rel_path.push(part);
        }

        // Never stage `data/` — portable user data must always remain untouched!
        if first_comp
            .map(|c| c.eq_ignore_ascii_case("data"))
            .unwrap_or(false)
        {
            continue;
        }

        let dst = stage_dir.join(&rel_path);
        if is_dir {
            fs::create_dir_all(&dst).map_err(|err| format!("创建解压目录失败: {err}"))?;
            continue;
        }

        if e.uncompressed_size > MAX_ZIP_ENTRY_BYTES {
            return Err(format!("更新包内文件过大: {}", e.name));
        }
        total_unpacked = total_unpacked.saturating_add(e.uncompressed_size);
        if total_unpacked > MAX_ZIP_TOTAL_BYTES {
            return Err("更新包解压总大小超出安全限制".to_string());
        }

        let lh = e.local_header_offset as usize;
        if lh + 30 > data.len() || &data[lh..lh + 4] != b"PK\x03\x04" {
            return Err(format!("ZIP 本地文件头损坏: {}", e.name));
        }
        let lh_name_len = read_u16_le(&data, lh + 26)? as usize;
        let lh_extra_len = read_u16_le(&data, lh + 28)? as usize;
        let data_start = lh + 30 + lh_name_len + lh_extra_len;
        let data_end = data_start.saturating_add(e.compressed_size as usize);
        let payload = data
            .get(data_start..data_end)
            .ok_or_else(|| format!("ZIP 条目数据越界: {}", e.name))?;

        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|err| format!("创建解压目录失败: {err}"))?;
        }
        let mut out_file =
            File::create(&dst).map_err(|err| format!("写入解压文件失败 {}: {err}", dst.display()))?;

        let written = match e.compression {
            0 => {
                out_file
                    .write_all(payload)
                    .map_err(|err| format!("写入解压数据失败: {err}"))?;
                payload.len() as u64
            }
            8 => {
                let mut dec = DeflateDecoder::new(payload);
                io::copy(&mut dec, &mut out_file)
                    .map_err(|err| format!("解压 Deflate 流失败 ({}): {err}", e.name))?
            }
            other => {
                return Err(format!("不支持的 ZIP 压缩方式 ({other}): {}", e.name));
            }
        };
        if written != e.uncompressed_size {
            return Err(format!("解压文件大小校验失败: {}", e.name));
        }
    }

    if !stage_dir.join("orbsi.exe").is_file() {
        return Err("更新包中缺少 orbsi.exe，已中止更新".to_string());
    }
    Ok(())
}

/// Checks if a directory is writable (e.g. a portable copy placed inside Program Files is not).
pub fn folder_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".orbsi-write-test-{}", std::process::id()));
    match File::create(&probe) {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Inspects `update-state.json` on startup to report whether a pending update succeeded
/// and removes leftover downloaded installers / updater copies once `orbsi-updater` is idle.
pub fn startup_post_update_check(paths: &AppPaths, current_version: &str) -> Option<PostUpdateNotice> {
    let mut state = UpdateState::load(paths);
    let mut notice = None;

    if let Some(pending) = state.pending_version.take() {
        if same_version(current_version, &pending) || is_newer(current_version, &pending) {
            notice = Some(PostUpdateNotice {
                is_error: false,
                message: format!("已成功更新至 Orbsi v{current_version}"),
            });
        } else {
            notice = Some(PostUpdateNotice {
                is_error: true,
                message: format!(
                    "上次更新至 v{pending} 未完成（当前仍为 v{current_version}），可在「关于」重试或手动下载"
                ),
            });
        }
        let _ = state.save(paths);
    }

    // Clean up old downloaded artifacts if the swap helper is no longer running.
    if !is_updater_helper_running() {
        if let Ok(entries) = fs::read_dir(&paths.updates_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name.ends_with(".partial")
                        || name.ends_with("-setup.exe")
                        || name.ends_with("-portable.zip")
                        || name.eq_ignore_ascii_case("orbsi-updater.exe")
                    {
                        let _ = fs::remove_file(&p);
                    }
                }
            }
        }
    }

    notice
}

/// Launches the prepared update (either portable atomic swap via `orbsi-updater.exe` or silent
/// Inno Setup upgrade with `--watch-setup`). Call AFTER stopping Mihomo TUN cleanly, then exit!
#[cfg(windows)]
pub fn launch_prepared_update(
    paths: &AppPaths,
    kind: InstallKind,
    target_version: &str,
    package_path: &Path,
) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetProcessId, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
        SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let app_dir = current_app_dir().ok_or_else(|| "无法定位当前程序目录".to_string())?;
    let updater_src = app_dir.join("orbsi-updater.exe");
    let updater_copy = paths.updates_dir.join("orbsi-updater.exe");
    let log_file = paths.updates_dir.join("update.log");

    // Persist pending version so next startup confirms success or reports failure
    let mut state = UpdateState::load(paths);
    state.pending_version = Some(target_version.to_string());
    state.last_checked_secs = now_epoch_secs();
    let _ = state.save(paths);

    match kind {
        InstallKind::Portable => {
            if !folder_writable(&app_dir) {
                return Err("当前便携目录无写入权限，请移动到可写目录或手动更新".to_string());
            }
            if !updater_src.is_file() {
                return Err("缺少便携更新组件 orbsi-updater.exe，请手动解压覆盖更新".to_string());
            }

            let stage_dir = app_dir.join(STAGE_FOLDER_NAME);
            let backup_dir = app_dir.join(BACKUP_FOLDER_NAME);
            unpack_portable_zip(package_path, &stage_dir)?;

            fs::copy(&updater_src, &updater_copy)
                .map_err(|e| format!("复制更新辅助程序失败: {e}"))?;

            let pid = std::process::id();
            let ready_name = format!("Local\\OrbsiUpdaterReady-{pid}");
            let ready_w: Vec<u16> = ready_name.encode_utf16().chain(std::iter::once(0)).collect();
            let ready_ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, ready_w.as_ptr()) };
            if ready_ev.is_null() {
                return Err("创建更新同步事件失败".to_string());
            }

            let spawn_res = Command::new(&updater_copy)
                .args([
                    "--portable",
                    "--pid",
                    &pid.to_string(),
                    "--ready",
                    &ready_name,
                    "--app",
                    &app_dir.to_string_lossy(),
                    "--stage",
                    &stage_dir.to_string_lossy(),
                    "--backup",
                    &backup_dir.to_string_lossy(),
                    "--log",
                    &log_file.to_string_lossy(),
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();

            if let Err(e) = spawn_res {
                unsafe { CloseHandle(ready_ev) };
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(format!("启动便携更新器失败: {e}"));
            }

            let wait = unsafe { WaitForSingleObject(ready_ev, 8_000) };
            unsafe { CloseHandle(ready_ev) };
            if wait != WAIT_OBJECT_0 {
                return Err("便携更新器未就绪，已取消替换".to_string());
            }
            Ok(())
        }
        InstallKind::AllUsers | InstallKind::CurrentUser => {
            let mode_flag = if kind == InstallKind::AllUsers {
                "/ALLUSERS"
            } else {
                "/CURRENTUSER"
            };
            let setup_log = paths.updates_dir.join("setup.log");
            let params = format!(
                "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART {mode_flag} /LOG=\"{}\"",
                setup_log.display()
            );
            let file_w: Vec<u16> = package_path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();
            let dir_w: Vec<u16> = paths
                .updates_dir
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
            sei.lpFile = file_w.as_ptr();
            sei.lpParameters = params_w.as_ptr();
            sei.lpDirectory = dir_w.as_ptr();
            sei.nShow = SW_SHOWNORMAL;

            let ok = unsafe { ShellExecuteExW(&mut sei) };
            if ok == 0 {
                return Err("启动安装程序失败（用户取消 UAC 或被安全软件拦截）".to_string());
            }

            let setup_pid = if !sei.hProcess.is_null() {
                let p = unsafe { GetProcessId(sei.hProcess) };
                unsafe { CloseHandle(sei.hProcess) };
                p
            } else {
                0
            };

            // Start watcher so if silent Setup fails after closing Orbsi, the installed copy restarts
            if setup_pid != 0 && updater_src.is_file() && fs::copy(&updater_src, &updater_copy).is_ok() {
                let installed_exe = app_dir.join("orbsi.exe");
                let _ = Command::new(&updater_copy)
                    .args([
                        "--watch-setup",
                        "--pid",
                        &setup_pid.to_string(),
                        "--start",
                        &installed_exe.to_string_lossy(),
                        "--log",
                        &log_file.to_string_lossy(),
                    ])
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
            }
            Ok(())
        }
        InstallKind::None => {
            Err("当前为独立运行副本，请点击「官网下载」手动获取最新版".to_string())
        }
    }
}

#[cfg(not(windows))]
pub fn launch_prepared_update(
    _paths: &AppPaths,
    _kind: InstallKind,
    _target_version: &str,
    _package_path: &Path,
) -> Result<(), String> {
    Err("仅支持 Windows 平台自动更新".to_string())
}

#[cfg(windows)]
pub fn is_updater_helper_running() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Threading::OpenMutexW;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    let name: Vec<u16> = UPDATING_MUTEX_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let h = OpenMutexW(SYNCHRONIZE, 0, name.as_ptr());
        if !h.is_null() {
            CloseHandle(h);
            return true;
        }
        GetLastError() == ERROR_ACCESS_DENIED
    }
}

#[cfg(not(windows))]
pub fn is_updater_helper_running() -> bool {
    false
}

#[cfg(windows)]
fn read_uninstall_install_location(hklm: bool, wow64_64: bool) -> Option<String> {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ,
        RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY,
    };

    let root = if hklm {
        HKEY_LOCAL_MACHINE
    } else {
        HKEY_CURRENT_USER
    };
    let flags = RRF_RT_REG_SZ
        | if hklm {
            if wow64_64 {
                RRF_SUBKEY_WOW6464KEY
            } else {
                RRF_SUBKEY_WOW6432KEY
            }
        } else {
            0
        };
    let subkey: Vec<u16> = UNINSTALL_REG_SUBKEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val_name: Vec<u16> = "InstallLocation\0".encode_utf16().collect();
    let mut buf = vec![0u16; 520];
    let mut bytes = (buf.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            root,
            subkey.as_ptr(),
            val_name.as_ptr(),
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut _,
            &mut bytes,
        )
    };
    if status != 0 || bytes < 2 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let s = String::from_utf16_lossy(&buf[..len]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

#[cfg(windows)]
fn same_folder(reg_path: Option<&str>, app_dir: &Path) -> bool {
    let Some(reg) = reg_path else {
        return false;
    };
    let clean = |s: &str| {
        s.trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let a = clean(reg);
    let b = clean(&app_dir.to_string_lossy());
    !a.is_empty() && a == b
}

#[cfg(windows)]
fn windows_os_version_string() -> String {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ,
    };
    let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\0"
        .encode_utf16()
        .collect();
    let read_sz = |name: &str| -> Option<String> {
        let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = [0u16; 64];
        let mut bytes = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                name_w.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut _,
                &mut bytes,
            )
        };
        if rc != 0 {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..len]).trim().to_string())
    };
    let build = read_sz("CurrentBuildNumber").unwrap_or_else(|| "19045".to_string());
    format!("10.0.{build}")
}

#[cfg(not(windows))]
fn windows_os_version_string() -> String {
    "10.0.19045".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;

    fn build_test_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut cd = Vec::new();
        for &(name, content, deflate) in entries {
            let local_off = buf.len() as u32;
            let (method, payload) = if deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(content).unwrap();
                (8u16, enc.finish().unwrap())
            } else {
                (0u16, content.to_vec())
            };
            let name_b = name.as_bytes();
            // Local file header
            buf.extend_from_slice(b"PK\x03\x04");
            buf.extend_from_slice(&20u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&method.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes()); // crc ignored by reader
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(content.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(name_b);
            buf.extend_from_slice(&payload);

            // Central directory header
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(content.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name_b);
        }
        let cd_off = buf.len() as u32;
        let cd_sz = cd.len() as u32;
        buf.extend_from_slice(&cd);
        // EOCD
        buf.extend_from_slice(b"PK\x05\x06");
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        buf.extend_from_slice(&cd_sz.to_le_bytes());
        buf.extend_from_slice(&cd_off.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf
    }

    #[test]
    fn semver_and_release_json_parsing_matches_winshun_protocol() {
        assert!(is_newer("0.2.0", "0.1.0"));
        assert!(is_newer("v1.0.0", "0.9.9"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.1.1"));
        assert!(same_version("v0.1.0", "0.1.0"));

        let sample = r#"{
            "tag_name": "v0.2.0",
            "html_url": "https://lcstp.com/projects/orbsi/releases/v0.2.0",
            "published_at": "2026-12-05T08:00:00Z",
            "body": "体积减半，并带来原位静默更新。Half the size with in-place updates.\n\n## 新功能 · What's new\n- 支持绿色便携版与安装版自动更新。Portable & installer self-update.\n- 原生微软雅黑 UI 字体，零字库体积。\n<!-- orbsi-push now -->",
            "assets": [
                {
                    "name": "Orbsi-0.2.0-x64-portable.zip",
                    "browser_download_url": "https://github.com/LingCore/Orbsi/releases/download/v0.2.0/Orbsi-0.2.0-x64-portable.zip",
                    "mirrors": [
                        "https://mirror.lcstp.com/Orbsi-0.2.0-x64-portable.zip",
                        "http://insecure.example.com/bad.zip"
                    ],
                    "size": 22000000,
                    "digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                }
            ]
        }"#;
        let info = parse_release_json(sample).expect("parse release json");
        assert_eq!(info.version, "0.2.0");
        assert!(info.urgent);
        assert_eq!(info.summary, "体积减半，并带来原位静默更新。");
        assert_eq!(info.highlights.len(), 2);
        assert_eq!(info.highlights[0], "支持绿色便携版与安装版自动更新。");

        let asset = select_asset(&info, InstallKind::Portable).expect("select portable asset");
        let urls = download_urls(&asset, false);
        assert_eq!(urls.len(), 2);
        assert!(urls[0].starts_with("https://mirror.lcstp.com/"));
        assert!(urls[1].starts_with("https://github.com/"));
    }

    #[test]
    fn portable_zip_unpack_strips_root_skips_data_and_blocks_zip_slip() {
        let dir = tempfile::tempdir().unwrap();
        let zip_path = dir.path().join("good.zip");
        let zip_bytes = build_test_zip(&[
            ("Orbsi/orbsi.exe", b"NEW_EXE", true),
            ("Orbsi/core/mihomo.exe", b"MIHOMO_BIN", false),
            ("Orbsi/data/settings.json", b"MUST_BE_SKIPPED", true),
        ]);
        fs::write(&zip_path, zip_bytes).unwrap();

        let stage = dir.path().join("stage");
        unpack_portable_zip(&zip_path, &stage).expect("unpack valid zip");
        assert_eq!(fs::read(stage.join("orbsi.exe")).unwrap(), b"NEW_EXE");
        assert_eq!(fs::read(stage.join("core").join("mihomo.exe")).unwrap(), b"MIHOMO_BIN");
        assert!(!stage.join("data").exists(), "portable data/ must never be staged");

        // Zip-slip traversal must be rejected!
        let bad_zip = dir.path().join("evil.zip");
        fs::write(
            &bad_zip,
            build_test_zip(&[
                ("Orbsi/orbsi.exe", b"OK", false),
                ("Orbsi/../../evil.txt", b"PWN", false),
            ]),
        )
        .unwrap();
        assert!(unpack_portable_zip(&bad_zip, &dir.path().join("bad_stage")).is_err());

        // Windows reserved device name must be rejected!
        let res_zip = dir.path().join("reserved.zip");
        fs::write(
            &res_zip,
            build_test_zip(&[
                ("Orbsi/orbsi.exe", b"OK", false),
                ("Orbsi/CON.txt", b"BAD", false),
            ]),
        )
        .unwrap();
        assert!(unpack_portable_zip(&res_zip, &dir.path().join("res_stage")).is_err());
    }

    #[test]
    fn parses_lcstp_projects_user_counts() {
        let sample = r#"{
            "projects": [
                { "slug": "winshun", "stats": { "downloads": 4217, "users": 5302 } },
                { "slug": "macshun", "stats": { "downloads": 255, "users": 77 } },
                { "slug": "orbsi", "stats": { "downloads": 10, "users": 18 } }
            ]
        }"#;
        let counts = parse_projects_user_counts(sample).expect("parse counts");
        assert_eq!(counts.get("winshun"), Some(&5302));
        assert_eq!(counts.get("macshun"), Some(&77));
        assert_eq!(counts.get("orbsi"), Some(&18));
    }
}
