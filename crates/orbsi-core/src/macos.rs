use std::ffi::{c_char, c_void, CStr};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::core_binary::{sha256_file, sha256_hex, MACOS_MIHOMO_SHA256};
use crate::helper_proto::{
    HelperPingResponse, HelperStartRequest, HelperStartResponse, HelperStopResponse,
    HELPER_PROTOCOL_VERSION, MACOS_HELPER_INSTALL_DIR, MACOS_HELPER_LABEL,
    MACOS_HELPER_PLIST_PATH, MACOS_HELPER_SOCKET_PATH, MACOS_LAUNCH_AGENT_LABEL,
};
use crate::win_net::HelperServiceState;

fn quote_sh(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn send_unix_http(
    socket_path: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("连接 macOS TUN 服务失败: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload = body.unwrap_or(&[]);
    let header = if payload.is_empty() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
    };
    stream
        .write_all(header.as_bytes())
        .map_err(|e| format!("发送 TUN 服务请求头失败: {e}"))?;
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .map_err(|e| format!("发送 TUN 服务请求体失败: {e}"))?;
    }
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("读取 TUN 服务响应状态失败: {e}"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "TUN 服务返回无效 HTTP 响应".to_string())?;

    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("读取 TUN 服务响应头失败: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
    }

    let mut resp_body = Vec::new();
    if let Some(len) = content_len {
        let capped = len.min(256 * 1024);
        resp_body.resize(capped, 0);
        reader
            .read_exact(&mut resp_body)
            .map_err(|e| format!("读取 TUN 服务响应体失败: {e}"))?;
    } else {
        reader
            .take(256 * 1024)
            .read_to_end(&mut resp_body)
            .map_err(|e| format!("读取 TUN 服务响应失败: {e}"))?;
    }

    Ok((status, resp_body))
}

pub fn helper_ping_at(socket_path: &Path) -> Result<HelperPingResponse, String> {
    let (status, body) = send_unix_http(socket_path, "GET", "/ping", None, Duration::from_secs(2))?;
    if status != 200 {
        return Err(format!("TUN 服务拒绝访问 (HTTP {status})"));
    }
    let parsed: HelperPingResponse =
        serde_json::from_slice(&body).map_err(|e| format!("解析 TUN 服务状态失败: {e}"))?;
    if parsed.version != HELPER_PROTOCOL_VERSION {
        return Err("TUN 服务协议版本不匹配，需要重新安装".to_string());
    }
    Ok(parsed)
}

pub fn helper_ping() -> Result<HelperPingResponse, String> {
    helper_ping_at(Path::new(MACOS_HELPER_SOCKET_PATH))
}

pub fn helper_start_at(socket_path: &Path, req: &HelperStartRequest) -> Result<u32, String> {
    let payload =
        serde_json::to_vec(req).map_err(|e| format!("序列化 TUN 服务启动请求失败: {e}"))?;
    let (status, body) = send_unix_http(
        socket_path,
        "POST",
        "/start",
        Some(&payload),
        Duration::from_secs(6),
    )?;
    if status != 200 {
        return Err(format!("TUN 服务拒绝启动请求 (HTTP {status})"));
    }
    let parsed: HelperStartResponse =
        serde_json::from_slice(&body).map_err(|e| format!("解析 TUN 服务响应失败: {e}"))?;
    if parsed.ok {
        Ok(parsed.core_pid.unwrap_or(0))
    } else {
        Err(parsed
            .error
            .unwrap_or_else(|| "TUN 服务启动内核失败".to_string()))
    }
}

pub fn helper_start(home_dir: &Path, config_path: &Path, rust_engine: bool) -> Result<u32, String> {
    let req = HelperStartRequest {
        rust_engine,
        home_dir: home_dir.to_string_lossy().into_owned(),
        config_path: config_path.to_string_lossy().into_owned(),
        client_pid: std::process::id(),
    };
    helper_start_at(Path::new(MACOS_HELPER_SOCKET_PATH), &req)
}

pub fn helper_stop_at(socket_path: &Path) -> Result<(), String> {
    let (status, body) =
        send_unix_http(socket_path, "POST", "/stop", None, Duration::from_secs(4))?;
    if status != 200 {
        return Err(format!("停止 TUN 服务失败 (HTTP {status})"));
    }
    let _ = serde_json::from_slice::<HelperStopResponse>(&body);
    Ok(())
}

pub fn helper_stop() -> Result<(), String> {
    helper_stop_at(Path::new(MACOS_HELPER_SOCKET_PATH))
}

pub fn helper_flush_dns() -> Result<(), String> {
    let (status, _) = send_unix_http(
        Path::new(MACOS_HELPER_SOCKET_PATH),
        "POST",
        "/flush-dns",
        None,
        Duration::from_secs(3),
    )?;
    if status == 200 {
        Ok(())
    } else {
        Err(format!("刷新 DNS 失败 (HTTP {status})"))
    }
}

pub fn query_helper_state() -> HelperServiceState {
    if helper_ping().is_ok() {
        return HelperServiceState::Running { port: 0 };
    }
    if Path::new(MACOS_HELPER_PLIST_PATH).is_file() {
        HelperServiceState::InstalledStopped
    } else {
        HelperServiceState::NotInstalled
    }
}

pub fn is_process_elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Runs a one-time macOS administrator prompt to install `dev.lingcore.orbsi.helper` as a
/// persistent LaunchDaemon. Subsequent TUN connects and autostart require zero password prompts.
pub fn install_helper_via_prompt(helper_exe: &Path, core_exe: &Path) -> Result<(), String> {
    let core_sha = sha256_file(core_exe)?;
    if !core_sha.eq_ignore_ascii_case(MACOS_MIHOMO_SHA256) {
        return Err("应用内的 Mihomo 内核 SHA-256 校验失败".to_string());
    }
    let helper_bytes =
        fs::read(helper_exe).map_err(|e| format!("读取 macOS TUN 服务程序失败: {e}"))?;
    let helper_sha = sha256_hex(&helper_bytes);

    let base = dirs::data_local_dir().ok_or_else(|| "无法定位应用数据目录".to_string())?;
    let allowed_root = base.join("Orbsi");
    fs::create_dir_all(&allowed_root).map_err(|e| format!("创建应用数据目录失败: {e}"))?;

    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    let script = format!(
        r#"set -eu
d=$(/usr/bin/mktemp -d /private/tmp/orbsi-install.XXXXXXXX)
trap '/bin/rm -rf "$d"' EXIT
/usr/bin/install -m 0500 {helper_src} "$d/orbsi-helper"
cd "$d"
echo '{helper_sha}  orbsi-helper' | /usr/bin/shasum -a 256 -c - >/dev/null
./orbsi-helper --install --owner-uid {uid} --owner-gid {gid} --allowed-root {allowed_root} --core {core_src}"#,
        helper_src = quote_sh(&helper_exe.to_string_lossy()),
        allowed_root = quote_sh(&allowed_root.to_string_lossy()),
        core_src = quote_sh(&core_exe.to_string_lossy()),
    );

    run_osascript_admin(
        &script,
        "Orbsi 需要一次性安装本地 TUN 权限服务（安装后日常开关不再弹窗）。",
    )
}

/// Uninstalls the persistent macOS LaunchDaemon and cleans up `/Library/Application Support/Orbsi`.
pub fn uninstall_helper_via_prompt(helper_exe: Option<&Path>) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let installed_helper = Path::new(MACOS_HELPER_INSTALL_DIR).join("orbsi-helper");
    let trusted_installed = fs::symlink_metadata(&installed_helper)
        .ok()
        .is_some_and(|m| {
            !m.file_type().is_symlink() && m.is_file() && m.uid() == 0 && m.gid() == 0
        });
    let script = if trusted_installed {
        format!(
            "set -eu\n{} --uninstall",
            quote_sh(&installed_helper.to_string_lossy())
        )
    } else if let Some(exe) = helper_exe.filter(|p| p.is_file()) {
        let bytes = fs::read(exe).map_err(|e| format!("读取服务程序失败: {e}"))?;
        let sha = sha256_hex(&bytes);
        format!(
            r#"set -eu
d=$(/usr/bin/mktemp -d /private/tmp/orbsi-uninstall.XXXXXXXX)
trap '/bin/rm -rf "$d"' EXIT
/usr/bin/install -m 0500 {exe} "$d/orbsi-helper"
cd "$d"
echo '{sha}  orbsi-helper' | /usr/bin/shasum -a 256 -c - >/dev/null
./orbsi-helper --uninstall"#,
            exe = quote_sh(&exe.to_string_lossy()),
        )
    } else {
        format!(
            "set -eu\n/bin/launchctl bootout system/{label} 2>/dev/null || true\n/bin/rm -f {plist} {sock}\n/bin/rm -rf {dir}\n/usr/bin/dscacheutil -flushcache 2>/dev/null || true\n/usr/bin/killall -HUP mDNSResponder 2>/dev/null || true",
            label = MACOS_HELPER_LABEL,
            plist = quote_sh(MACOS_HELPER_PLIST_PATH),
            sock = quote_sh(MACOS_HELPER_SOCKET_PATH),
            dir = quote_sh(MACOS_HELPER_INSTALL_DIR),
        )
    };

    run_osascript_admin(
        &script,
        "Orbsi 需要管理员权限以卸载本地 TUN 权限服务。",
    )
}

fn run_osascript_admin(script: &str, prompt: &str) -> Result<(), String> {
    let prompt_escaped = prompt.replace('\\', "\\\\").replace('"', "\\\"");
    let osascript_line = format!(
        "do shell script (item 1 of argv) with administrator privileges with prompt \"{prompt_escaped}\""
    );
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", "on run argv", "-e", &osascript_line, "-e", "end run", "--"])
        .arg(script)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("调用 macOS 授权窗口失败: {e}"))?;

    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("canceled") || lower.contains("cancelled") || stderr.contains("(-128)") {
        return Err("已取消管理员授权，无法完成 Orbsi TUN 服务操作".to_string());
    }
    let detail = stderr.trim();
    if detail.is_empty() {
        Err("管理员授权执行失败，请重试".to_string())
    } else {
        Err(format!("管理员授权执行失败: {detail}"))
    }
}

/// Flushes macOS DNS cache via the privileged helper (both `dscacheutil` and `mDNSResponder`)
/// or falls back to unprivileged `dscacheutil -flushcache`.
pub fn flush_dns_cache() {
    if helper_flush_dns().is_ok() {
        return;
    }
    let _ = Command::new("/usr/bin/dscacheutil")
        .arg("-flushcache")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCopyProxies(store: *const c_void) -> *const c_void;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: *const c_void);
    fn CFGetTypeID(cf: *const c_void) -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFStringCreateWithBytes(
        alloc: *const c_void,
        bytes: *const u8,
        num_bytes: isize,
        encoding: u32,
        is_external_representation: u8,
    ) -> *const c_void;
    fn CFDictionaryGetValue(dict: *const c_void, key: *const c_void) -> *const c_void;
    fn CFNumberGetValue(number: *const c_void, the_type: isize, value_ptr: *mut c_void) -> u8;
    fn CFStringGetCString(
        the_string: *const c_void,
        buffer: *mut c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    fn CFStringGetLength(the_string: *const c_void) -> isize;
    fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
}

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_CF_NUMBER_SINT64_TYPE: isize = 4;

struct CfOwned(*const c_void);

impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}

fn cf_dict_value(dict: *const c_void, key: &str) -> Option<*const c_void> {
    let cf_key = CfOwned(unsafe {
        CFStringCreateWithBytes(
            std::ptr::null(),
            key.as_ptr(),
            key.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
            0,
        )
    });
    if cf_key.0.is_null() {
        return None;
    }
    let val = unsafe { CFDictionaryGetValue(dict, cf_key.0) };
    (!val.is_null()).then_some(val)
}

fn cf_dict_i64(dict: *const c_void, key: &str) -> Option<i64> {
    let val = cf_dict_value(dict, key)?;
    if unsafe { CFGetTypeID(val) != CFNumberGetTypeID() } {
        return None;
    }
    let mut out: i64 = 0;
    let ok = unsafe {
        CFNumberGetValue(
            val,
            K_CF_NUMBER_SINT64_TYPE,
            (&mut out as *mut i64).cast::<c_void>(),
        )
    };
    (ok != 0).then_some(out)
}

fn cf_dict_string(dict: *const c_void, key: &str) -> Option<String> {
    let val = cf_dict_value(dict, key)?;
    if unsafe { CFGetTypeID(val) != CFStringGetTypeID() } {
        return None;
    }
    let mut stack = [0 as c_char; 256];
    if unsafe {
        CFStringGetCString(
            val,
            stack.as_mut_ptr(),
            stack.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
        )
    } != 0
    {
        return Some(unsafe { CStr::from_ptr(stack.as_ptr()) }.to_string_lossy().into_owned());
    }
    let len = unsafe { CFStringGetLength(val) };
    let max = unsafe { CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) };
    if max <= 0 {
        return None;
    }
    let mut buf = vec![0 as c_char; (max as usize).saturating_add(1)];
    if unsafe {
        CFStringGetCString(
            val,
            buf.as_mut_ptr(),
            buf.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
        )
    } != 0
    {
        Some(unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned())
    } else {
        None
    }
}

fn cf_dict_port(dict: *const c_void, key: &str) -> String {
    if let Some(port) = cf_dict_i64(dict, key).filter(|&p| p > 0) {
        return port.to_string();
    }
    cf_dict_string(dict, key).unwrap_or_default()
}

/// READ-ONLY check of macOS system proxy settings via native `SCDynamicStoreCopyProxies`
/// (in-process SystemConfiguration framework call — avoids spawning `/usr/sbin/scutil`).
/// Helps catch leftover HTTP/HTTPS/SOCKS/PAC proxies from FlClash or other proxy apps.
pub fn detect_system_proxy_warning() -> Option<String> {
    let dict = CfOwned(unsafe { SCDynamicStoreCopyProxies(std::ptr::null()) });
    if dict.0.is_null() {
        return None;
    }
    let http_en = cf_dict_i64(dict.0, "HTTPEnable") == Some(1);
    let http_host = cf_dict_string(dict.0, "HTTPProxy").unwrap_or_default();
    let http_port = cf_dict_port(dict.0, "HTTPPort");
    let https_en = cf_dict_i64(dict.0, "HTTPSEnable") == Some(1);
    let https_host = cf_dict_string(dict.0, "HTTPSProxy").unwrap_or_default();
    let https_port = cf_dict_port(dict.0, "HTTPSPort");
    let socks_en = cf_dict_i64(dict.0, "SOCKSEnable") == Some(1);
    let socks_host = cf_dict_string(dict.0, "SOCKSProxy").unwrap_or_default();
    let socks_port = cf_dict_port(dict.0, "SOCKSPort");
    let pac_en = cf_dict_i64(dict.0, "ProxyAutoConfigEnable") == Some(1);

    format_system_proxy_warning(
        http_en,
        &http_host,
        &http_port,
        https_en,
        &https_host,
        &https_port,
        socks_en,
        &socks_host,
        &socks_port,
        pac_en,
    )
}

#[allow(clippy::too_many_arguments)]
fn format_system_proxy_warning(
    http_en: bool,
    http_host: &str,
    http_port: &str,
    https_en: bool,
    https_host: &str,
    https_port: &str,
    socks_en: bool,
    socks_host: &str,
    socks_port: &str,
    pac_en: bool,
) -> Option<String> {
    let mut active = Vec::new();
    if http_en {
        if !http_host.is_empty() && !http_port.is_empty() {
            active.push(format!("HTTP {http_host}:{http_port}"));
        } else {
            active.push("HTTP".to_string());
        }
    }
    if https_en {
        let same_as_http = http_en && https_host == http_host && https_port == http_port;
        if !same_as_http {
            if !https_host.is_empty() && !https_port.is_empty() {
                active.push(format!("HTTPS {https_host}:{https_port}"));
            } else {
                active.push("HTTPS".to_string());
            }
        }
    }
    if socks_en {
        if !socks_host.is_empty() && !socks_port.is_empty() {
            active.push(format!("SOCKS {socks_host}:{socks_port}"));
        } else {
            active.push("SOCKS".to_string());
        }
    }
    if pac_en {
        active.push("PAC".to_string());
    }

    if active.is_empty() {
        return None;
    }
    Some(format!(
        "检测到 macOS 系统代理已开启（{}），请关闭其他代理软件的系统代理以免冲突",
        active.join(" / ")
    ))
}

#[cfg(test)]
pub(crate) fn parse_scutil_proxy_output(raw: &str) -> Option<String> {
    let mut http_en = false;
    let mut http_host = String::new();
    let mut http_port = String::new();
    let mut https_en = false;
    let mut https_host = String::new();
    let mut https_port = String::new();
    let mut socks_en = false;
    let mut socks_host = String::new();
    let mut socks_port = String::new();
    let mut pac_en = false;

    for line in raw.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "HTTPEnable" => http_en = val == "1",
            "HTTPProxy" => http_host = val.to_string(),
            "HTTPPort" => http_port = val.to_string(),
            "HTTPSEnable" => https_en = val == "1",
            "HTTPSProxy" => https_host = val.to_string(),
            "HTTPSPort" => https_port = val.to_string(),
            "SOCKSEnable" => socks_en = val == "1",
            "SOCKSProxy" => socks_host = val.to_string(),
            "SOCKSPort" => socks_port = val.to_string(),
            "ProxyAutoConfigEnable" => pac_en = val == "1",
            _ => {}
        }
    }

    format_system_proxy_warning(
        http_en,
        &http_host,
        &http_port,
        https_en,
        &https_host,
        &https_port,
        socks_en,
        &socks_host,
        &socks_port,
        pac_en,
    )
}

/// Checks whether a live `utun*` interface with Orbsi's virtual TUN address (`198.18.0.1`)
/// is UP and RUNNING.
pub fn is_tun_adapter_up() -> bool {
    let target_ip = Ipv4Addr::new(198, 18, 0, 1);
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 || addrs.is_null() {
        return false;
    }
    let mut found = false;
    let mut cur = addrs;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let flags = ifa.ifa_flags as i32;
        let up = (flags & libc::IFF_UP) != 0 && (flags & libc::IFF_RUNNING) != 0;
        if up && !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
            if name.starts_with("utun") {
                let sa = unsafe { &*ifa.ifa_addr };
                if sa.sa_family as i32 == libc::AF_INET {
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if ip == target_ip {
                        found = true;
                        break;
                    }
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(addrs) };
    found
}

/// Extracts the active physical `PrimaryInterface` from `scutil` `State:/Network/Global/IPv4`
/// or `IPv6` output, skipping virtual tunnel/loopback interfaces (`utun*`, `lo*`, `ipsec*`).
pub fn parse_scutil_primary_interface(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        if key.trim() == "PrimaryInterface" {
            let iface = val.trim();
            if !iface.is_empty()
                && iface
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                && !iface.starts_with("utun")
                && !iface.starts_with("lo")
                && !iface.starts_with("ipsec")
                && !iface.starts_with("gif")
                && !iface.starts_with("stf")
            {
                return Some(iface.to_owned());
            }
        }
    }
    None
}

fn scutil_primary_physical_interface() -> Option<String> {
    use std::io::Write;
    let mut child = Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"show State:/Network/Global/IPv4\nshow State:/Network/Global/IPv6\n");
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    parse_scutil_primary_interface(&String::from_utf8_lossy(&out.stdout))
}

/// Returns the active primary physical interface (via `scutil` `State:/Network/Global/IPv4|IPv6`,
/// falling back to `getifaddrs` across `en*`/`bridge*`/`ppp*`/`pdp_ip*`) so macOS LAN DNS tracks
/// Ethernet docks, USB hotspots, and Wi-Fi switches accurately instead of hardcoding `en0`.
pub fn primary_physical_interface() -> Option<String> {
    if let Some(primary) = scutil_primary_physical_interface() {
        return Some(primary);
    }
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 || addrs.is_null() {
        return None;
    }
    let mut found: Option<String> = None;
    let mut cur = addrs;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let flags = ifa.ifa_flags as i32;
        let up = (flags & libc::IFF_UP) != 0
            && (flags & libc::IFF_RUNNING) != 0
            && (flags & libc::IFF_LOOPBACK) == 0;
        if up && !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
            if name.starts_with("en")
                || name.starts_with("bridge")
                || name.starts_with("ppp")
                || name.starts_with("pdp_ip")
            {
                let sa = unsafe { &*ifa.ifa_addr };
                match sa.sa_family as i32 {
                    libc::AF_INET => {
                        let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                            found = Some(name.into_owned());
                            break;
                        }
                    }
                    libc::AF_INET6 => {
                        let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        let seg0 = ip.segments()[0];
                        let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                        if !ip.is_loopback() && !is_link_local && !ip.is_unspecified() {
                            found = Some(name.into_owned());
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(addrs) };
    found
}

/// Spawns a zero-CPU background watcher on macOS BSD `PF_ROUTE` socket that invokes `on_change`
/// (debounced) whenever IP addresses, interface link states, or default routes change.
pub fn spawn_network_change_watcher(on_change: impl Fn() + Send + 'static) {
    let _ = std::thread::Builder::new()
        .name("orbsi-mac-netwatch".into())
        .spawn(move || {
            let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
            if fd < 0 {
                return;
            }
            let mut buf = [0u8; 4096];
            let mut last_notify: Option<std::time::Instant> = None;
            loop {
                let n = unsafe {
                    libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error().raw_os_error();
                    if err == Some(libc::EINTR) {
                        continue;
                    }
                    break;
                }
                if n < 4 {
                    continue;
                }
                // `rt_msghdr.rtm_type` is byte offset 3 on macOS BSD routing messages:
                // RTM_NEWADDR=0x0c, RTM_DELADDR=0x0d, RTM_IFINFO=0x0e, RTM_ADD=0x01, RTM_DELETE=0x02
                let rtm_type = buf[3];
                if !matches!(rtm_type, 0x0c..=0x0e) {
                    continue;
                }
                let now = std::time::Instant::now();
                if last_notify
                    .is_some_and(|prev| now.duration_since(prev) < Duration::from_millis(1500))
                {
                    continue;
                }
                last_notify = Some(now);
                on_change();
            }
            unsafe { libc::close(fd) };
        });
}

/// Checks whether at least one physical Ethernet / Wi-Fi interface (`en*`) is UP, RUNNING,
/// and holds a usable non-link-local IP address.
pub fn has_operational_physical_nic() -> bool {
    primary_physical_interface().is_some()
}

fn is_virtual_macos_iface(name: &str) -> bool {
    name.starts_with("utun")
        || name.starts_with("bridge")
        || name.starts_with("vmnet")
        || name.starts_with("vmenet")
        || name.starts_with("awdl")
        || name.starts_with("llw")
        || name.starts_with("anpi")
        || name.starts_with("gif")
        || name.starts_with("stf")
        || name.starts_with("lo")
        || name.starts_with("ap")
}

fn select_best_lan_ipv4(
    primary_iface: Option<&str>,
    candidates: &[(String, Ipv4Addr)],
) -> Option<Ipv4Addr> {
    candidates
        .iter()
        .filter(|(name, ip)| {
            !name.starts_with("utun")
                && !name.starts_with("lo")
                && crate::win_net::is_usable_lan_ipv4(*ip)
        })
        .min_by_key(|(name, ip)| {
            let is_primary = primary_iface.is_some_and(|p| p == name.as_str());
            let is_en = name.starts_with("en");
            let is_virt = is_virtual_macos_iface(name);
            let is_priv = ip.is_private();
            let tier: u8 = if is_primary && is_priv {
                0
            } else if is_primary {
                1
            } else if is_en && is_priv {
                2
            } else if is_en {
                3
            } else if !is_virt && is_priv {
                4
            } else if is_priv {
                5
            } else {
                6
            };
            (tier, name.as_str())
        })
        .map(|(_, ip)| *ip)
}

/// Resolves the active physical LAN IPv4 address directly via `getifaddrs` + `scutil` primary
/// interface lookup so active TUN interfaces (`utun*` with `198.18.0.0/15` split default routes)
/// and VM bridges (`bridge100`) never mask the real Wi-Fi/Ethernet LAN IP.
pub fn primary_lan_ipv4() -> Option<String> {
    let primary = primary_physical_interface();
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 || addrs.is_null() {
        return None;
    }
    let mut candidates: Vec<(String, Ipv4Addr)> = Vec::new();
    let mut cur = addrs;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let flags = ifa.ifa_flags as i32;
        let usable_iface = (flags & libc::IFF_UP) != 0
            && (flags & libc::IFF_RUNNING) != 0
            && (flags & libc::IFF_LOOPBACK) == 0
            && (flags & libc::IFF_POINTOPOINT) == 0;
        if usable_iface && !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let sa = unsafe { &*ifa.ifa_addr };
            if sa.sa_family as i32 == libc::AF_INET {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if crate::win_net::is_usable_lan_ipv4(ip) {
                    let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                        .to_string_lossy()
                        .into_owned();
                    candidates.push((name, ip));
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(addrs) };
    select_best_lan_ipv4(primary.as_deref(), &candidates).map(|ip| ip.to_string())
}

#[derive(Default)]
struct NicMonotonicAccum {
    per_iface: std::collections::HashMap<String, (u32, u64, u32, u64)>,
}

impl NicMonotonicAccum {
    fn update<'a>(&mut self, samples: impl IntoIterator<Item = (&'a str, u32, u32)>) -> Option<(u64, u64)> {
        let mut rx_total: u64 = 0;
        let mut tx_total: u64 = 0;
        let mut saw_any = false;
        for (name, rx32, tx32) in samples {
            saw_any = true;
            let entry = self
                .per_iface
                .entry(name.to_string())
                .or_insert((rx32, u64::from(rx32), tx32, u64::from(tx32)));
            let drx = rx32.wrapping_sub(entry.0);
            let dtx = tx32.wrapping_sub(entry.2);
            entry.0 = rx32;
            entry.1 = entry.1.saturating_add(u64::from(drx));
            entry.2 = tx32;
            entry.3 = entry.3.saturating_add(u64::from(dtx));
            rx_total = rx_total.saturating_add(entry.1);
            tx_total = tx_total.saturating_add(entry.3);
        }
        saw_any.then_some((rx_total, tx_total))
    }
}

/// Sums received and transmitted bytes across operational physical interfaces (`en*`)
/// so the floating speed bar can display live throughput even while disconnected.
/// Tracks per-interface 32-bit `if_data.ifi_ibytes`/`ifi_obytes` wraps into monotonic `u64`
/// totals so crossing 4 GiB never produces a `0 B/s` drop spike.
pub fn read_system_nic_totals() -> Option<(u64, u64)> {
    use std::sync::{Mutex, OnceLock};
    static ACCUM: OnceLock<Mutex<NicMonotonicAccum>> = OnceLock::new();

    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 || addrs.is_null() {
        return None;
    }
    let mut samples: Vec<(String, u32, u32)> = Vec::new();
    let mut cur = addrs;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let flags = ifa.ifa_flags as i32;
        let up = (flags & libc::IFF_UP) != 0
            && (flags & libc::IFF_RUNNING) != 0
            && (flags & libc::IFF_LOOPBACK) == 0;
        if up && !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() && !ifa.ifa_data.is_null() {
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
            let sa = unsafe { &*ifa.ifa_addr };
            if name.starts_with("en") && sa.sa_family as i32 == libc::AF_LINK {
                let data = unsafe { &*(ifa.ifa_data as *const libc::if_data) };
                samples.push((name.into_owned(), data.ifi_ibytes, data.ifi_obytes));
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(addrs) };
    if samples.is_empty() {
        return None;
    }
    let lock = ACCUM.get_or_init(|| Mutex::new(NicMonotonicAccum::default()));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    guard.update(samples.iter().map(|(n, r, t)| (n.as_str(), *r, *t)))
}

fn launch_agent_plist_path() -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    Some(
        home.join("Library")
            .join("LaunchAgents")
            .join(format!("{MACOS_LAUNCH_AGENT_LABEL}.plist")),
    )
}

pub fn is_autostart_enabled() -> bool {
    launch_agent_plist_path().is_some_and(|p| p.is_file())
}

pub fn set_autostart_enabled(enabled: bool) -> Result<(), String> {
    let path = launch_agent_plist_path()
        .ok_or_else(|| "无法定位用户 LaunchAgents 目录".to_string())?;
    if !enabled {
        if path.exists() {
            fs::remove_file(&path).map_err(|e| format!("关闭开机自启失败: {e}"))?;
        }
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| format!("无法定位当前程序路径: {e}"))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建 LaunchAgents 目录失败: {e}"))?;
    }
    let escaped_exe = exe
        .to_string_lossy()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;");
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{MACOS_LAUNCH_AGENT_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped_exe}</string>
        <string>--autostart</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
</dict>
</plist>
"#
    );
    let tmp = path.with_extension("plist.tmp");
    fs::write(&tmp, plist.as_bytes()).map_err(|e| format!("写入开机自启配置失败: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("保存开机自启配置失败: {e}"))?;
    Ok(())
}

/// Holds an exclusive `flock` on `<runtime_dir>/instance.lock` for the lifetime of the app.
/// Explicitly unlocks via `LOCK_UN` on drop so an in-flight `fork()`/`posix_spawn()` from a
/// sibling thread cannot momentarily keep the kernel lock alive past drop.
pub struct InstanceLockGuard(fs::File);

impl Drop for InstanceLockGuard {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Acquires an exclusive, non-inheritable (`O_CLOEXEC`), symlink-safe (`O_NOFOLLOW`) advisory
/// lock scoped to `runtime_dir` so launching a second `Orbsi.app` copy (e.g. from Downloads or
/// AppTranslocation) never boots a duplicate tray/UI or tears down an active TUN session, while
/// isolated `ORBSI_DATA_DIR` instances each own an independent lock.
pub fn acquire_data_dir_instance_lock(runtime_dir: &Path) -> Option<InstanceLockGuard> {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let _ = fs::create_dir_all(runtime_dir);
    let lock_path = runtime_dir.join("instance.lock");
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)
        .ok()?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return None;
    }
    let _ = file.set_len(0);
    let _ = file.seek(SeekFrom::Start(0));
    let _ = writeln!(file, "{}", std::process::id());
    Some(InstanceLockGuard(file))
}

/// Brings an already-running `dev.lingcore.orbsi` bundle forward when a duplicate copy is opened.
pub fn activate_running_bundle() {
    let _ = Command::new("/usr/bin/osascript")
        .args(["-e", "tell application id \"dev.lingcore.orbsi\" to activate"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_instance_lock_blocks_same_dir_duplicate_and_allows_isolated_dir() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let guard_a = acquire_data_dir_instance_lock(dir_a.path()).expect("first lock succeeds");
        assert!(
            acquire_data_dir_instance_lock(dir_a.path()).is_none(),
            "second lock on same runtime dir must fail closed"
        );
        let guard_b =
            acquire_data_dir_instance_lock(dir_b.path()).expect("isolated data dir lock succeeds");
        drop(guard_b);
        drop(guard_a);
        assert!(
            acquire_data_dir_instance_lock(dir_a.path()).is_some(),
            "lock releases cleanly when owning process handle drops"
        );
    }

    #[test]
    fn parses_scutil_proxy_states_accurately() {
        let off = r#"<dictionary> {
  FTPPassive : 1
  HTTPEnable : 0
  HTTPSEnable : 0
  ProxyAutoConfigEnable : 0
  SOCKSEnable : 0
}"#;
        assert_eq!(parse_scutil_proxy_output(off), None);

        let flclash = r#"<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7890
  SOCKSProxy : 127.0.0.1
}"#;
        let msg = parse_scutil_proxy_output(flclash).expect("should detect active proxy");
        assert!(msg.contains("HTTP 127.0.0.1:7890"));
        assert!(msg.contains("SOCKS 127.0.0.1:7890"));
        assert!(!msg.contains("HTTPS 127.0.0.1:7890"), "deduplicates identical HTTPS endpoint");

        let pac = r#"<dictionary> {
  HTTPEnable : 0
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://127.0.0.1:8080/proxy.pac
}"#;
        let pac_msg = parse_scutil_proxy_output(pac).expect("should detect PAC");
        assert!(pac_msg.contains("PAC"));
    }

    #[test]
    fn native_system_configuration_matches_scutil_proxy() {
        let out = Command::new("/usr/sbin/scutil")
            .arg("--proxy")
            .stdin(Stdio::null())
            .output()
            .expect("scutil --proxy runs on macOS");
        assert!(out.status.success());
        let expected = parse_scutil_proxy_output(&String::from_utf8_lossy(&out.stdout));
        assert_eq!(detect_system_proxy_warning(), expected);
    }

    #[test]
    fn parses_scutil_primary_physical_interface_and_skips_virtual_tunnels() {
        let dock = r#"<dictionary> {
  PrimaryInterface : en5
  PrimaryService : AAA
  Router : 192.168.1.1
}"#;
        assert_eq!(parse_scutil_primary_interface(dock).as_deref(), Some("en5"));

        let tun_then_ipv6 = r#"<dictionary> {
  PrimaryInterface : utun4
}
<dictionary> {
  PrimaryInterface : en1
}"#;
        assert_eq!(
            parse_scutil_primary_interface(tun_then_ipv6).as_deref(),
            Some("en1")
        );

        assert_eq!(parse_scutil_primary_interface("  No such key\n"), None);
    }

    #[test]
    fn nic_monotonic_accumulator_handles_32bit_counter_wrap_cleanly() {
        let mut accum = NicMonotonicAccum::default();
        let near_max = u32::MAX - 100;
        let (rx1, tx1) = accum.update([("en0", near_max, 500)]).unwrap();
        // Wrap past 4 GiB by 250 bytes (100 to MAX + 1 wrap + 149)
        let (rx2, tx2) = accum.update([("en0", 149, 900)]).unwrap();
        assert_eq!(rx2 - rx1, 250, "32-bit wrap must preserve exact 250-byte delta");
        assert_eq!(tx2 - tx1, 400);
    }

    #[test]
    fn select_best_lan_ipv4_prefers_physical_en_over_vm_bridges_and_skips_tun_or_tailscale() {
        let candidates = vec![
            ("utun4".to_string(), Ipv4Addr::new(198, 18, 0, 1)),
            ("utun5".to_string(), Ipv4Addr::new(100, 64, 0, 12)),
            ("bridge100".to_string(), Ipv4Addr::new(10, 211, 55, 2)),
            ("en1".to_string(), Ipv4Addr::new(192, 168, 50, 4)),
            ("en0".to_string(), Ipv4Addr::new(169, 254, 10, 2)),
        ];
        assert_eq!(
            select_best_lan_ipv4(Some("en1"), &candidates),
            Some(Ipv4Addr::new(192, 168, 50, 4))
        );
        // Even without scutil primary hint, physical en* beats VM bridge100.
        assert_eq!(
            select_best_lan_ipv4(None, &candidates),
            Some(Ipv4Addr::new(192, 168, 50, 4))
        );
        // Fake-IP and Tailscale CGNAT must never be returned as LAN IP.
        let only_tunnels = vec![
            ("utun4".to_string(), Ipv4Addr::new(198, 18, 0, 1)),
            ("en9".to_string(), Ipv4Addr::new(100, 100, 100, 100)),
        ];
        assert_eq!(select_best_lan_ipv4(None, &only_tunnels), None);
    }
}
