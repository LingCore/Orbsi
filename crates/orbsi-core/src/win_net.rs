#[cfg(windows)]
use std::path::Path;

#[cfg(windows)]
use crate::helper_proto::{
    HELPER_PORT_REG_VALUE, HELPER_RUNTIME_REG_SUBKEY, HELPER_SERVICE_NAME,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperServiceState {
    Running { port: u16 },
    InstalledStopped,
    NotInstalled,
}

#[cfg(windows)]
pub fn is_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            size,
            &mut size,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(target_os = "macos")]
pub fn is_process_elevated() -> bool {
    crate::macos::is_process_elevated()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn is_process_elevated() -> bool {
    false
}

/// Reads the current user's Windows SID string (e.g. `S-1-5-21-...`).
#[cfg(windows)]
pub fn current_user_sid() -> Result<String, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err("无法打开当前进程令牌".to_string());
        }
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return Err("无法读取当前用户 SID 长度".to_string());
        }
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        ) == 0
        {
            CloseHandle(token);
            return Err("读取当前用户令牌信息失败".to_string());
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_ptr: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) == 0 || sid_ptr.is_null() {
            CloseHandle(token);
            return Err("转换当前用户 SID 失败".to_string());
        }
        let mut len = 0usize;
        while *sid_ptr.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len));
        LocalFree(sid_ptr as *mut _);
        CloseHandle(token);
        Ok(sid)
    }
}

#[cfg(not(windows))]
pub fn current_user_sid() -> Result<String, String> {
    Err("仅支持 Windows".to_string())
}

/// Reads the volatile registry port published by `OrbsiTunHelper` and checks SCM state.
/// Verifies SCM actually reports `SERVICE_RUNNING` before trusting the volatile registry port
/// so a crashed helper can never be impersonated on a stale port.
#[cfg(windows)]
pub fn query_helper_state() -> HelperServiceState {
    match query_helper_scm_status() {
        Some(true) => {
            if let Some(port) = read_helper_runtime_port() {
                HelperServiceState::Running { port }
            } else {
                HelperServiceState::InstalledStopped
            }
        }
        Some(false) => HelperServiceState::InstalledStopped,
        None => HelperServiceState::NotInstalled,
    }
}

#[cfg(target_os = "macos")]
pub fn query_helper_state() -> HelperServiceState {
    crate::macos::query_helper_state()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn query_helper_state() -> HelperServiceState {
    HelperServiceState::NotInstalled
}

#[cfg(windows)]
pub fn read_helper_runtime_port() -> Option<u16> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_DWORD,
    };

    let subkey = to_wide(HELPER_RUNTIME_REG_SUBKEY);
    let valname = to_wide(HELPER_PORT_REG_VALUE);
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut dtype: u32 = 0;
        let mut data: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            valname.as_ptr(),
            std::ptr::null_mut(),
            &mut dtype,
            &mut data as *mut u32 as *mut u8,
            &mut size,
        );
        RegCloseKey(hkey);
        if rc == 0 && dtype == REG_DWORD && data > 0 && data <= u16::MAX as u32 {
            Some(data as u16)
        } else {
            None
        }
    }
}

/// Returns `None` if service is not installed, `Some(true)` if `SERVICE_RUNNING`,
/// or `Some(false)` if installed in another state.
#[cfg(windows)]
fn query_helper_scm_status() -> Option<bool> {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };

    let svc_name = to_wide(HELPER_SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return None;
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let running = QueryServiceStatus(svc, &mut status) != 0
            && status.dwCurrentState == SERVICE_RUNNING;
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        Some(running)
    }
}

/// Runs `orbsi-helper.exe --install --owner-sid <SID> --core <mihomo_path>` via Windows UAC once.
#[cfg(windows)]
pub fn install_helper_via_uac(helper_exe: &Path, core_exe: &Path) -> Result<(), String> {
    let sid = current_user_sid()?;
    let args = format!(
        "--install --owner-sid \"{}\" --core \"{}\"",
        sid,
        core_exe.display()
    );
    run_elevated_and_wait(helper_exe, &args)
}

/// Runs `orbsi-helper.exe --uninstall` via Windows UAC.
#[cfg(windows)]
pub fn uninstall_helper_via_uac(helper_exe: &Path) -> Result<(), String> {
    run_elevated_and_wait(helper_exe, "--uninstall")
}

#[cfg(windows)]
fn run_elevated_and_wait(exe: &Path, args: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params = to_wide(args);

    unsafe {
        let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb.as_ptr();
        sei.lpFile = file.as_ptr();
        sei.lpParameters = params.as_ptr();
        sei.nShow = SW_HIDE;

        if ShellExecuteExW(&mut sei) == 0 {
            let err = GetLastError();
            if err == ERROR_CANCELLED {
                return Err("已取消管理员授权，无法安装 Orbsi TUN 虚拟网卡服务".to_string());
            }
            return Err(format!("请求管理员授权失败 (Win32 error {err})"));
        }

        if sei.hProcess.is_null() {
            return Err("无法跟踪提权安装进程".to_string());
        }
        let wait_rc = WaitForSingleObject(sei.hProcess, 180_000);
        if wait_rc == WAIT_TIMEOUT {
            CloseHandle(sei.hProcess);
            return Err("TUN 权限服务安装超时，请重试".to_string());
        }
        let mut exit_code: u32 = 1;
        GetExitCodeProcess(sei.hProcess, &mut exit_code);
        CloseHandle(sei.hProcess);
        if exit_code != 0 {
            return Err(format!("TUN 权限服务安装进程返回错误码 {exit_code}"));
        }
    }
    Ok(())
}

/// READ-ONLY check of Windows Internet Settings to warn if another app left a system proxy enabled.
/// Orbsi NEVER writes to or modifies system proxy settings!
#[cfg(windows)]
pub fn detect_system_proxy_warning() -> Option<String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_DWORD, REG_SZ,
    };

    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let enable_name = to_wide("ProxyEnable");
    let server_name = to_wide("ProxyServer");

    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut dtype: u32 = 0;
        let mut enabled: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            enable_name.as_ptr(),
            std::ptr::null_mut(),
            &mut dtype,
            &mut enabled as *mut u32 as *mut u8,
            &mut size,
        );
        if rc != 0 || dtype != REG_DWORD || enabled == 0 {
            RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u16; 256];
        let mut bsize = (buf.len() * 2) as u32;
        let mut stype: u32 = 0;
        let srv_rc = RegQueryValueExW(
            hkey,
            server_name.as_ptr(),
            std::ptr::null_mut(),
            &mut stype,
            buf.as_mut_ptr() as *mut u8,
            &mut bsize,
        );
        RegCloseKey(hkey);
        if srv_rc == 0 && stype == REG_SZ && bsize >= 2 {
            let len = (bsize as usize / 2).saturating_sub(1);
            let server = String::from_utf16_lossy(&buf[..len])
                .trim_end_matches('\0')
                .to_string();
            if !server.is_empty() {
                return Some(format!("检测到其他程序开启了系统代理 ({server})，可能绕过 TUN"));
            }
        }
        Some("检测到系统代理已开启，建议关闭其他代理软件以避免冲突".to_string())
    }
}

#[cfg(target_os = "macos")]
pub fn detect_system_proxy_warning() -> Option<String> {
    crate::macos::detect_system_proxy_warning()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn detect_system_proxy_warning() -> Option<String> {
    None
}

/// Flushes Windows' OS-level DNS client resolver cache (`DnsFlushResolverCache` in `dnsapi.dll`)
/// in <1ms with zero subprocess spawn, preventing stale pre-TUN or post-TUN DNS records.
#[cfg(windows)]
pub fn flush_windows_dns_cache() {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    type DnsFlushFn = unsafe extern "system" fn() -> i32;
    let dll = to_wide("dnsapi.dll");
    unsafe {
        let module = LoadLibraryExW(dll.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() {
            return;
        }
        if let Some(proc_fn) = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) {
            let flush: DnsFlushFn = std::mem::transmute(proc_fn);
            let _ = flush();
        }
        FreeLibrary(module);
    }
}

#[cfg(target_os = "macos")]
pub fn flush_windows_dns_cache() {
    crate::macos::flush_dns_cache();
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn flush_windows_dns_cache() {}

/// Checks whether the named Windows TUN network interface (e.g. `"Orbsi"`) is currently
/// registered and operationally UP (`IfOperStatusUp`), so `start_tun` can wait until Windows
/// has actually brought up the Wintun adapter before flushing DNS and declaring Ready.
#[cfg(windows)]
pub fn is_tun_adapter_up(alias: &str) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr) != 0 || table_ptr.is_null() {
            return false;
        }
        let num = (*table_ptr).NumEntries as usize;
        let rows = std::slice::from_raw_parts(
            (*table_ptr).Table.as_ptr() as *const MIB_IF_ROW2,
            num,
        );
        let found = rows.iter().any(|row| {
            if row.OperStatus != IfOperStatusUp {
                return false;
            }
            let len = row
                .Alias
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Alias.len());
            let name = String::from_utf16_lossy(&row.Alias[..len]);
            name.eq_ignore_ascii_case(alias)
        });
        FreeMibTable(table_ptr as *const _);
        found
    }
}

#[cfg(target_os = "macos")]
pub fn is_tun_adapter_up(_alias: &str) -> bool {
    crate::macos::is_tun_adapter_up()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn is_tun_adapter_up(_alias: &str) -> bool {
    true
}

/// Checks whether at least one hardware Ethernet or Wi-Fi adapter is operationally UP
/// (`IfOperStatusUp`), so `--autostart` boot reconnection can wait cleanly for Windows DHCP/Wi-Fi
/// before bringing up TUN.
#[cfg(windows)]
pub fn has_operational_physical_nic() -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr) != 0 || table_ptr.is_null() {
            return true;
        }
        let num = (*table_ptr).NumEntries as usize;
        let rows = std::slice::from_raw_parts(
            (*table_ptr).Table.as_ptr() as *const MIB_IF_ROW2,
            num,
        );
        let found = rows.iter().any(|row| {
            if row.OperStatus != IfOperStatusUp {
                return false;
            }
            // MIB_IF_TYPE_ETHERNET_CSMACD = 6, IF_TYPE_IEEE80211 = 71
            if row.Type != 6 && row.Type != 71 {
                return false;
            }
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let is_hardware = (flags & 0x01) != 0;
            let is_filter = (flags & 0x02) != 0;
            if !is_hardware || is_filter {
                return false;
            }
            let len = row
                .Alias
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Alias.len());
            let name = String::from_utf16_lossy(&row.Alias[..len]);
            !name.eq_ignore_ascii_case("Orbsi")
        });
        FreeMibTable(table_ptr as *const _);
        found
    }
}

#[cfg(target_os = "macos")]
pub fn has_operational_physical_nic() -> bool {
    crate::macos::has_operational_physical_nic()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn has_operational_physical_nic() -> bool {
    true
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
