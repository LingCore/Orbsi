use serde::{Deserialize, Serialize};

pub const HELPER_SERVICE_NAME: &str = "OrbsiTunHelper";
pub const HELPER_DISPLAY_NAME: &str = "Orbsi TUN Network Helper";
pub const HELPER_PROTOCOL_VERSION: u32 = 1;
pub const WINDOWS_HELPER_PIPE_NAME: &str = r"\\.\pipe\OrbsiTunHelper";
pub const HELPER_RUNTIME_REG_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\OrbsiTunHelper\Runtime";
pub const HELPER_PORT_REG_VALUE: &str = "Port";
pub const HELPER_INSTALL_DIR_REL: &str = r"Orbsi\Helper";

pub const MACOS_HELPER_LABEL: &str = "dev.lingcore.orbsi.helper";
pub const MACOS_HELPER_PLIST_PATH: &str = "/Library/LaunchDaemons/dev.lingcore.orbsi.helper.plist";
pub const MACOS_HELPER_INSTALL_DIR: &str = "/Library/Application Support/Orbsi";
pub const MACOS_HELPER_SOCKET_PATH: &str = "/var/run/orbsi-helper.sock";
pub const MACOS_LAUNCH_AGENT_LABEL: &str = "dev.lingcore.orbsi.agent";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperPingResponse {
    pub version: u32,
    pub service: String,
    pub core_running: bool,
    pub core_pid: Option<u32>,
    #[serde(default)]
    pub helper_version: Option<String>,
    #[serde(default)]
    pub core_sha256: Option<String>,
    #[serde(default)]
    pub rust_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperStartRequest {
    #[serde(default)]
    pub rust_engine: bool,
    pub home_dir: String,
    pub config_path: String,
    pub client_pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperStartResponse {
    pub ok: bool,
    pub core_pid: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperStopResponse {
    pub ok: bool,
    pub error: Option<String>,
}

/// Returns true when the installed helper's compiled-in Mihomo SHA-256 matches our expected pin.
pub fn helper_core_sha_matches(ping: &HelperPingResponse, expected_core_sha: &str) -> bool {
    ping.rust_sha256.as_deref() == crate::core_binary::rust_pin() && ping.core_sha256
        .as_deref()
        .is_some_and(|actual| actual.eq_ignore_ascii_case(expected_core_sha))
}

/// Returns true when the running privileged helper binary or its pinned Mihomo core has drifted
/// behind this version of Orbsi and should be upgraded in place.
pub fn helper_ping_needs_upgrade(ping: &HelperPingResponse, expected_core_sha: &str) -> bool {
    let version_ok = ping
        .helper_version
        .as_deref()
        .is_some_and(|v| v.trim() == env!("CARGO_PKG_VERSION"));
    !(version_ok && helper_core_sha_matches(ping, expected_core_sha))
}
