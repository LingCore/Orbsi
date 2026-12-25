use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use crate::config::AppPaths;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreManifest {
    pub version: String,
    pub asset_name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct LocatedCore {
    pub path: PathBuf,
    pub version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    mtime_nanos: u128,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileFingerprint {
    fn from_metadata(meta: &Metadata) -> Option<Self> {
        let mtime_nanos = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_nanos();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                len: meta.len(),
                mtime_nanos,
                ctime_sec: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
                dev: meta.dev(),
                ino: meta.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                len: meta.len(),
                mtime_nanos,
            })
        }
    }
}

fn sha256_cache() -> &'static Mutex<HashMap<PathBuf, (FileFingerprint, String)>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, (FileFingerprint, String)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Computes lowercase hex SHA-256 of an in-memory byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest_to_hex(&digest)
}

pub(crate) fn digest_to_hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub fn hash_open_file(file: &mut File) -> Result<String, String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("读取内核文件失败: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest_to_hex(&digest))
}

/// Computes lowercase hex SHA-256 of a file (always reads the full file).
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("无法打开内核文件 {}: {e}", path.display()))?;
    hash_open_file(&mut file)
}

/// Computes lowercase hex SHA-256 of a file with an in-process `(path, size, mtime, inode/ctime)`
/// cache so repeated core verification within the same app session avoids re-hashing ~56 MB.
pub fn sha256_file_cached(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("无法打开内核文件 {}: {e}", path.display()))?;
    let fp = file.metadata().ok().and_then(|m| FileFingerprint::from_metadata(&m));
    let key = path.to_path_buf();
    if let Some(ref fp) = fp
        && let Ok(guard) = sha256_cache().lock()
            && let Some((cached_fp, hex)) = guard.get(&key)
                && cached_fp == fp {
                    return Ok(hex.clone());
                }
    let hex = hash_open_file(&mut file)?;
    if let Some(fp) = fp
        && let Ok(mut guard) = sha256_cache().lock() {
            if guard.len() >= 16 && !guard.contains_key(&key) {
                guard.clear();
            }
            guard.insert(key, (fp, hex.clone()));
        }
    Ok(hex)
}

/// Baked into the UI and privileged helper at build time. Never read an
/// expected digest from a profile, installed manifest, or runtime environment.
pub fn rust_pin() -> Option<&'static str> {
    option_env!("ORBSI_ENGINE_SHA256")
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}
pub const ENGINE_FILE: &str = if cfg!(windows) {
    "orbsi-engine.exe"
} else if cfg!(target_os = "android") {
    "liborbsi_engine.so"
} else {
    "orbsi-engine"
};

pub fn locate_backend(paths: &AppPaths, use_mihomo: bool) -> Result<LocatedCore, String> {
    if use_mihomo {
        return locate_and_verify_core(paths);
    }
    let pin = rust_pin().ok_or("当前构建缺少 Orbsi Rust 内核校验信息")?;
    #[cfg(target_os = "android")]
    let path = crate::android::native_library_dir()?.join(ENGINE_FILE);
    #[cfg(not(target_os = "android"))]
    let path = {
        let exe = std::env::current_exe().map_err(|_| "无法定位应用")?;
        let dir = exe.parent().ok_or("无法定位应用目录")?;
        #[cfg(target_os = "macos")]
        let dir = dir.parent().ok_or("无法定位应用资源")?.join("Resources");
        dir.join("core").join(ENGINE_FILE)
    };
    let sha256 = sha256_file_cached(&path).map_err(|_|"未找到 Orbsi Rust 内核，请检查安装包")?;
    if !sha256.eq_ignore_ascii_case(pin) {
        return Err("Orbsi Rust 内核校验失败，已拒绝启动".into());
    }
    Ok(LocatedCore { path, sha256, version: format!("v{}", env!("CARGO_PKG_VERSION")) })
}

/// Pinned SHA-256 of the Orbsi-patched Mihomo v1.19.34 windows-amd64-compatible core binary.
pub const WINDOWS_MIHOMO_SHA256: &str =
    "8a9da3cf47ba6d30c1bc99a2e487a958e7064d97a69634454079a879fd2ab991";

/// Searches standard locations for `mihomo.exe` and validates unconditionally against
/// `WINDOWS_MIHOMO_SHA256` (and `core-manifest.json` when present).
#[cfg(not(any(target_os = "macos", target_os = "android")))]
pub fn locate_and_verify_core(paths: &AppPaths) -> Result<LocatedCore, String> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("core").join("mihomo.exe"));
        candidates.push(dir.join("mihomo.exe"));
        if let Some(parent) = dir.parent().and_then(|p| p.parent()) {
            candidates.push(parent.join("core").join("mihomo.exe"));
        }
    }
    candidates.push(paths.core_dir.join("mihomo.exe"));
    #[cfg(debug_assertions)]
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("core").join("mihomo.exe"));
    }

    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        let actual_sha = sha256_file_cached(&candidate)?;
        let manifest_path = candidate
            .parent()
            .map(|p| p.join("core-manifest.json"));
        let mut version = "v1.19.34".to_string();
        if let Some(mp) = manifest_path.filter(|p| p.is_file()) {
            let raw = std::fs::read_to_string(&mp)
                .map_err(|e| format!("读取内核校验清单失败: {e}"))?;
            let manifest: CoreManifest = serde_json::from_str(&raw)
                .map_err(|e| format!("内核校验清单格式无效: {e}"))?;
            if !manifest.sha256.eq_ignore_ascii_case(WINDOWS_MIHOMO_SHA256)
                || !manifest.sha256.eq_ignore_ascii_case(&actual_sha)
            {
                return Err(format!(
                    "Mihomo 内核校验失败（SHA-256 不匹配）：期望 {}，实际 {}",
                    WINDOWS_MIHOMO_SHA256, actual_sha
                ));
            }
            version = manifest.version;
        } else if !actual_sha.eq_ignore_ascii_case(WINDOWS_MIHOMO_SHA256) {
            return Err(format!(
                "Mihomo 内核校验失败（SHA-256 不匹配）：期望 {}，实际 {}",
                WINDOWS_MIHOMO_SHA256, actual_sha
            ));
        }
        return Ok(LocatedCore {
            path: candidate,
            version,
            sha256: actual_sha,
        });
    }

    Err("未找到 Mihomo 内核 (core/mihomo.exe)，请确认安装包完整".to_string())
}

/// Pinned SHA-256 of the Orbsi-patched Mihomo v1.19.34 darwin-arm64 core binary.
pub const MACOS_MIHOMO_SHA256: &str =
    "e857cbdb74f02008fd21c023a11460c12fce78088c492408d7c2474723fc0a90";

/// Locates the bundled privileged helper next to the running binary.
pub fn locate_helper_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    #[cfg(windows)]
    {
        let sibling = dir.join("orbsi-helper.exe");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(contents) = dir.parent() {
            let bundled = contents.join("Resources").join("core").join("orbsi-helper");
            if bundled.is_file() {
                return Some(bundled);
            }
        }
        let sibling = dir.join("orbsi-helper");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = dir;
    None
}

#[cfg(any(target_os = "macos", target_os = "android"))]
pub fn locate_and_verify_core(_: &AppPaths) -> Result<LocatedCore, String> {
    #[cfg(target_os = "macos")]
    let (path, checksum) = {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let contents = exe.parent().and_then(Path::parent).ok_or("无法定位应用资源")?;
        (contents.join("Resources/core/mihomo"), MACOS_MIHOMO_SHA256)
    };
    #[cfg(target_os = "android")]
    let (path, checksum) = (crate::android::native_library_dir()?.join("libmihomo.so"),
        include_str!("../../../core/android-arm64.sha256").trim());
    let sha256 = sha256_file_cached(&path)?;
    if sha256 != checksum { return Err("应用内的 Mihomo 内核校验失败".into()); }
    Ok(LocatedCore { path, sha256, version: "v1.19.34".into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_windows_sha256_matches_core_manifest() {
        let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../core/core-manifest.json");
        let raw = std::fs::read_to_string(&manifest_path).expect("read core/core-manifest.json");
        let manifest: CoreManifest = serde_json::from_str(&raw).expect("parse core-manifest.json");
        assert!(
            manifest.sha256.eq_ignore_ascii_case(WINDOWS_MIHOMO_SHA256),
            "WINDOWS_MIHOMO_SHA256 pin ({WINDOWS_MIHOMO_SHA256}) drifted from core-manifest.json ({})",
            manifest.sha256
        );
        assert_eq!(MACOS_MIHOMO_SHA256.len(), 64);
    }
}
