use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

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

/// Computes lowercase hex SHA-256 of a file.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("无法打开内核文件 {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("读取内核文件失败: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Searches standard locations for `mihomo.exe` and validates against `core-manifest.json` if present.
pub fn locate_and_verify_core(paths: &AppPaths) -> Result<LocatedCore, String> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("core").join("mihomo.exe"));
            candidates.push(dir.join("mihomo.exe"));
            if let Some(parent) = dir.parent().and_then(|p| p.parent()) {
                candidates.push(parent.join("core").join("mihomo.exe"));
            }
        }
    }
    candidates.push(paths.core_dir.join("mihomo.exe"));
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("core").join("mihomo.exe"));
    }

    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        let actual_sha = sha256_file(&candidate)?;
        let manifest_path = candidate
            .parent()
            .map(|p| p.join("core-manifest.json"));
        let mut version = "v1.19.34".to_string();
        if let Some(mp) = manifest_path.filter(|p| p.is_file()) {
            let raw = std::fs::read_to_string(&mp)
                .map_err(|e| format!("读取内核校验清单失败: {e}"))?;
            let manifest: CoreManifest = serde_json::from_str(&raw)
                .map_err(|e| format!("内核校验清单格式无效: {e}"))?;
            if !manifest.sha256.eq_ignore_ascii_case(&actual_sha) {
                return Err(format!(
                    "Mihomo 内核校验失败（SHA-256 不匹配）：期望 {}，实际 {}",
                    manifest.sha256, actual_sha
                ));
            }
            version = manifest.version;
        }
        return Ok(LocatedCore {
            path: candidate,
            version,
            sha256: actual_sha,
        });
    }

    Err("未找到 Mihomo 内核 (core/mihomo.exe)，请确认安装包完整".to_string())
}

/// Locates `orbsi-helper.exe` next to the running `orbsi.exe` or in workspace target.
pub fn locate_helper_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let sibling = dir.join("orbsi-helper.exe");
    if sibling.is_file() {
        return Some(sibling);
    }
    None
}
