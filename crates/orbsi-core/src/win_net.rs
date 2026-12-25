#[cfg(windows)]
use std::io::{self, BufRead, BufReader, Read, Write};
#[cfg(windows)]
use std::path::Path;
#[cfg(windows)]
use std::time::{Duration, Instant};

#[cfg(windows)]
use crate::helper_proto::{
    HelperPingResponse, HelperStartRequest, HelperStartResponse, HelperStopResponse,
    HELPER_PROTOCOL_VERSION, HELPER_SERVICE_NAME, WINDOWS_HELPER_PIPE_NAME,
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

/// Checks SCM state and the Windows Named Pipe (`\\.\pipe\OrbsiTunHelper`) exposed by
/// `OrbsiTunHelper`. Only the kernel-ACL Named Pipe channel is accepted (legacy loopback HTTP
/// helper fallback has been retired).
#[cfg(windows)]
pub fn query_helper_state() -> HelperServiceState {
    match query_helper_scm_status() {
        Some(true) => {
            if helper_pipe_exists(WINDOWS_HELPER_PIPE_NAME) {
                HelperServiceState::Running { port: 0 }
            } else {
                HelperServiceState::InstalledStopped
            }
        }
        Some(false) => HelperServiceState::InstalledStopped,
        None => HelperServiceState::NotInstalled,
    }
}

/// Checks whether a Named Pipe server is currently listening at `pipe_name`.
#[cfg(windows)]
pub fn helper_pipe_exists(pipe_name: &str) -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_SEM_TIMEOUT};
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    let pipe_w = to_wide(pipe_name);
    let ok = unsafe { WaitNamedPipeW(pipe_w.as_ptr(), 1) };
    if ok != 0 {
        return true;
    }
    unsafe { GetLastError() == ERROR_SEM_TIMEOUT }
}

#[cfg(windows)]
struct PipeEvent(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl PipeEvent {
    fn new_manual_reset() -> io::Result<Self> {
        use windows_sys::Win32::System::Threading::CreateEventW;
        let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(h))
    }
}

#[cfg(windows)]
impl Drop for PipeEvent {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
struct ClientPipe {
    handle: windows_sys::Win32::Foundation::HANDLE,
    deadline: Instant,
}

#[cfg(windows)]
impl Drop for ClientPipe {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
impl ClientPipe {
    fn connect(pipe_name: &str, timeout: Duration) -> Result<Self, String> {
        use windows_sys::Win32::Foundation::{
            GetLastError, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT,
        };
        use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

        let pipe_w = to_wide(pipe_name);
        let deadline = Instant::now() + timeout;
        loop {
            let handle = unsafe {
                CreateFileW(
                    pipe_w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    std::ptr::null_mut(),
                )
            };
            if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                return Ok(Self { handle, deadline });
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_BUSY {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err("连接 TUN Named Pipe 服务超时".to_string());
                }
                let wait_ms = remaining.as_millis().clamp(1, 500) as u32;
                let _ = unsafe { WaitNamedPipeW(pipe_w.as_ptr(), wait_ms) };
                continue;
            }
            return Err(format!("连接 TUN Named Pipe 服务失败 (Win32 error {err})"));
        }
    }

    fn remaining_ms(&self) -> io::Result<u32> {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TUN Named Pipe 请求超时",
            ));
        }
        Ok(rem.as_millis().min(u32::MAX as u128) as u32)
    }
}

#[cfg(windows)]
impl Read for &ClientPipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use windows_sys::Win32::Foundation::{
            GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, WAIT_OBJECT_0,
        };
        use windows_sys::Win32::Storage::FileSystem::ReadFile;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

        if buf.is_empty() {
            return Ok(0);
        }
        let wait_ms = self.remaining_ms()?;
        let ev = PipeEvent::new_manual_reset()?;
        let mut ov = OVERLAPPED {
            hEvent: ev.0,
            ..Default::default()
        };
        let to_read = buf.len().min(u32::MAX as usize) as u32;
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr(),
                to_read,
                &mut read_bytes,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(read_bytes as usize);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_BROKEN_PIPE {
            return Ok(0);
        }
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let wait = unsafe { WaitForSingleObject(ev.0, wait_ms) };
        if wait == WAIT_OBJECT_0 {
            if unsafe { GetOverlappedResult(self.handle, &ov, &mut read_bytes, 0) } != 0 {
                return Ok(read_bytes as usize);
            }
            let rerr = unsafe { GetLastError() };
            if rerr == ERROR_BROKEN_PIPE {
                return Ok(0);
            }
            return Err(io::Error::from_raw_os_error(rerr as i32));
        }
        unsafe {
            CancelIoEx(self.handle, &ov);
            let mut dummy: u32 = 0;
            GetOverlappedResult(self.handle, &ov, &mut dummy, 1);
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "读取 TUN Named Pipe 响应超时",
        ))
    }
}

#[cfg(windows)]
impl Write for &ClientPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_IO_PENDING, WAIT_OBJECT_0};
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

        if buf.is_empty() {
            return Ok(0);
        }
        let wait_ms = self.remaining_ms()?;
        let ev = PipeEvent::new_manual_reset()?;
        let mut ov = OVERLAPPED {
            hEvent: ev.0,
            ..Default::default()
        };
        let to_write = buf.len().min(u32::MAX as usize) as u32;
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                self.handle,
                buf.as_ptr(),
                to_write,
                &mut written,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(written as usize);
        }
        let err = unsafe { GetLastError() };
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let wait = unsafe { WaitForSingleObject(ev.0, wait_ms) };
        if wait == WAIT_OBJECT_0 {
            if unsafe { GetOverlappedResult(self.handle, &ov, &mut written, 0) } != 0 {
                return Ok(written as usize);
            }
            return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
        }
        unsafe {
            CancelIoEx(self.handle, &ov);
            let mut dummy: u32 = 0;
            GetOverlappedResult(self.handle, &ov, &mut dummy, 1);
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "发送 TUN Named Pipe 请求超时",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
pub fn send_pipe_http_raw(
    pipe_name: &str,
    raw_request: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let pipe = ClientPipe::connect(pipe_name, timeout)?;
    let mut writer = &pipe;
    writer
        .write_all(raw_request)
        .map_err(|e| format!("发送 TUN 服务请求失败: {e}"))?;
    let _ = writer.flush();

    let mut reader = BufReader::new(&pipe);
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
            && k.trim().eq_ignore_ascii_case("content-length")
        {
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

#[cfg(windows)]
fn send_pipe_http(
    pipe_name: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let payload = body.unwrap_or(&[]);
    let header = if payload.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
    };
    let mut raw = Vec::with_capacity(header.len() + payload.len());
    raw.extend_from_slice(header.as_bytes());
    raw.extend_from_slice(payload);
    send_pipe_http_raw(pipe_name, &raw, timeout)
}

#[cfg(windows)]
pub fn helper_ping_at(pipe_name: &str) -> Result<HelperPingResponse, String> {
    let (status, body) = send_pipe_http(pipe_name, "GET", "/ping", None, Duration::from_secs(2))?;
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

#[cfg(windows)]
pub fn helper_ping() -> Result<HelperPingResponse, String> {
    helper_ping_at(WINDOWS_HELPER_PIPE_NAME)
}

#[cfg(windows)]
pub fn helper_start_at(pipe_name: &str, req: &HelperStartRequest) -> Result<u32, String> {
    let payload =
        serde_json::to_vec(req).map_err(|e| format!("序列化 TUN 服务启动请求失败: {e}"))?;
    let (status, body) = send_pipe_http(
        pipe_name,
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

#[cfg(windows)]
pub fn helper_start(home_dir: &Path, config_path: &Path, rust_engine: bool) -> Result<u32, String> {
    let req = HelperStartRequest {
        rust_engine,
        home_dir: home_dir.to_string_lossy().into_owned(),
        config_path: config_path.to_string_lossy().into_owned(),
        client_pid: std::process::id(),
    };
    helper_start_at(WINDOWS_HELPER_PIPE_NAME, &req)
}

#[cfg(windows)]
pub fn helper_stop_at(pipe_name: &str) -> Result<(), String> {
    let (status, body) = send_pipe_http(pipe_name, "POST", "/stop", None, Duration::from_secs(4))?;
    if status != 200 {
        return Err(format!("停止 TUN 服务失败 (HTTP {status})"));
    }
    let _ = serde_json::from_slice::<HelperStopResponse>(&body);
    Ok(())
}

#[cfg(windows)]
pub fn helper_stop() -> Result<(), String> {
    helper_stop_at(WINDOWS_HELPER_PIPE_NAME)
}

#[cfg(target_os = "macos")]
pub fn query_helper_state() -> HelperServiceState {
    crate::macos::query_helper_state()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn query_helper_state() -> HelperServiceState {
    HelperServiceState::NotInstalled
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
    let pac_name = to_wide("AutoConfigURL");
    let auto_detect_name = to_wide("AutoDetect");

    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let read_reg_dword = |name: &[u16]| -> Option<u32> {
            let mut dtype: u32 = 0;
            let mut val: u32 = 0;
            let mut size: u32 = std::mem::size_of::<u32>() as u32;
            let rc = RegQueryValueExW(
                hkey,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut dtype,
                &mut val as *mut u32 as *mut u8,
                &mut size,
            );
            (rc == 0 && dtype == REG_DWORD).then_some(val)
        };
        let read_reg_string = |name: &[u16]| -> Option<String> {
            let mut buf = vec![0u16; 256];
            let mut bsize = (buf.len() * 2) as u32;
            let mut stype: u32 = 0;
            let rc = RegQueryValueExW(
                hkey,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut stype,
                buf.as_mut_ptr() as *mut u8,
                &mut bsize,
            );
            if rc == 0 && stype == REG_SZ && bsize >= 2 {
                let len = (bsize as usize / 2).saturating_sub(1);
                let s = String::from_utf16_lossy(&buf[..len])
                    .trim_end_matches('\0')
                    .trim()
                    .to_string();
                return (!s.is_empty()).then_some(s);
            }
            None
        };

        let proxy_enabled = read_reg_dword(&enable_name).unwrap_or(0) != 0;
        let proxy_server = if proxy_enabled {
            read_reg_string(&server_name)
        } else {
            None
        };
        let pac_url = read_reg_string(&pac_name);
        let wpad_enabled = read_reg_dword(&auto_detect_name).unwrap_or(0) != 0;
        RegCloseKey(hkey);

        if proxy_enabled {
            if let Some(server) = proxy_server {
                return Some(format!("检测到其他程序开启了系统代理 ({server})，可能绕过 TUN"));
            }
            return Some("检测到系统代理已开启，建议关闭其他代理软件以避免冲突".to_string());
        }
        if pac_url.is_some() {
            return Some("检测到系统已配置自动代理脚本 (PAC)，可能绕过或干扰 TUN 分流".to_string());
        }
        if wpad_enabled {
            return Some("检测到系统开启了自动检测代理 (WPAD)，如遇网页异常建议在系统代理设置中关闭".to_string());
        }
        None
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

/// Checks whether at least one operational physical/cellular/PPPoE uplink adapter is UP
/// (`IfOperStatusUp`), including Ethernet (6), Wi-Fi (71), PPPoE/PPP (23), and 4G/5G WWAN
/// (243/244), with a `GetBestRoute2` fallback for exotic USB tethering / NDIS uplinks.
#[cfg(windows)]
pub fn has_operational_physical_nic() -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetBestRoute2, GetIfTable2, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
        IF_TYPE_PPP, IF_TYPE_WWANPP, IF_TYPE_WWANPP2, MIB_IF_ROW2, MIB_IF_TABLE2,
        MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};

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
            let is_eth_or_wifi =
                row.Type == IF_TYPE_ETHERNET_CSMACD || row.Type == IF_TYPE_IEEE80211;
            let is_ppp_or_wwan = row.Type == IF_TYPE_PPP
                || row.Type == IF_TYPE_WWANPP
                || row.Type == IF_TYPE_WWANPP2;
            if !is_eth_or_wifi && !is_ppp_or_wwan {
                return false;
            }
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let is_hardware = (flags & 0x01) != 0;
            let is_filter = (flags & 0x02) != 0;
            if is_filter || (is_eth_or_wifi && !is_hardware) {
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
        if found {
            return true;
        }
        // Fallback for non-standard USB tethering / virtual bridge uplinks: verify a non-loopback
        // default IPv4 route exists via `GetBestRoute2`.
        let mut dest: SOCKADDR_INET = std::mem::zeroed();
        dest.Ipv4.sin_family = AF_INET;
        dest.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([1, 1, 1, 1]);
        let mut route: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        let mut src: SOCKADDR_INET = std::mem::zeroed();
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &dest,
            0,
            &mut route,
            &mut src,
        ) == 0
            && !route.Loopback
    }
}

/// Registers a native Windows `NotifyIpInterfaceChange` callback (debounced) so Wi-Fi/Ethernet/
/// hotspot switches trigger prompt connection/DNS refresh without waiting for polling intervals.
#[cfg(windows)]
pub fn spawn_network_change_watcher(on_change: impl Fn() + Send + Sync + 'static) {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MibInitialNotification,
        NotifyIpInterfaceChange,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    struct Ctx {
        cb: Box<dyn Fn() + Send + Sync>,
        last: Mutex<Option<Instant>>,
    }

    unsafe extern "system" fn handler(
        caller_ctx: *const core::ffi::c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if caller_ctx.is_null() || notification_type == MibInitialNotification {
            return;
        }
        let ctx = unsafe { &*(caller_ctx as *const Ctx) };
        let now = Instant::now();
        if let Ok(mut last) = ctx.last.lock() {
            if last.is_some_and(|prev| now.duration_since(prev) < Duration::from_millis(1500)) {
                return;
            }
            *last = Some(now);
        }
        (ctx.cb)();
    }

    let boxed = Box::new(Ctx {
        cb: Box::new(on_change),
        last: Mutex::new(None),
    });
    let ptr = Box::into_raw(boxed);
    let mut handle: HANDLE = std::ptr::null_mut();
    let rc = unsafe {
        NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(handler),
            ptr as *const core::ffi::c_void,
            false,
            &mut handle,
        )
    };
    if rc != 0 {
        unsafe {
            drop(Box::from_raw(ptr));
        }
    }
}

#[cfg(target_os = "macos")]
pub fn spawn_network_change_watcher(on_change: impl Fn() + Send + Sync + 'static) {
    crate::macos::spawn_network_change_watcher(on_change);
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn spawn_network_change_watcher(_on_change: impl Fn() + Send + Sync + 'static) {}

#[cfg(target_os = "macos")]
pub fn has_operational_physical_nic() -> bool {
    crate::macos::has_operational_physical_nic()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn has_operational_physical_nic() -> bool {
    true
}

pub(crate) fn is_usable_lan_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let oct = ip.octets();
    let is_fake_ip = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
    let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64;
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !is_fake_ip
        && !is_cgnat
}

#[cfg(windows)]
fn is_virtual_windows_adapter(name_lower: &str) -> bool {
    [
        "orbsi",
        "wintun",
        "wireguard",
        "tailscale",
        "zerotier",
        "hyper-v",
        "vethernet",
        "wsl",
        "docker",
        "vmware",
        "virtualbox",
        "loopback",
        "teredo",
        "isatap",
    ]
    .iter()
    .any(|kw| name_lower.contains(kw))
}

/// Enumerates active Windows IPv4 unicast addresses on physical Ethernet/Wi-Fi adapters via
/// `GetIfTable2` + `GetUnicastIpAddressTable` so an active Wintun default route never masks
/// the real LAN IP with `198.18.0.1` or `0.0.0.0`.
#[cfg(windows)]
fn primary_lan_ipv4_from_adapters() -> Option<String> {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, GetUnicastIpAddressTable, IF_TYPE_ETHERNET_CSMACD,
        IF_TYPE_IEEE80211, MIB_IF_ROW2, MIB_IF_TABLE2, MIB_UNICASTIPADDRESS_ROW,
        MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, IpDadStatePreferred};

    unsafe {
        let mut if_table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut if_table) != 0 || if_table.is_null() {
            return None;
        }
        let if_rows = std::slice::from_raw_parts(
            (*if_table).Table.as_ptr() as *const MIB_IF_ROW2,
            (*if_table).NumEntries as usize,
        );
        // Map InterfaceIndex -> adapter tier (0 = physical eth/wifi, 1 = other non-virtual UP NIC)
        let mut iface_tier: HashMap<u32, u8> = HashMap::new();
        for row in if_rows {
            if row.OperStatus != IfOperStatusUp {
                continue;
            }
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let is_hardware = (flags & 0x01) != 0;
            let is_filter = (flags & 0x02) != 0;
            if is_filter {
                continue;
            }
            let alias_len = row
                .Alias
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Alias.len());
            let desc_len = row
                .Description
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Description.len());
            let alias = String::from_utf16_lossy(&row.Alias[..alias_len]).to_ascii_lowercase();
            let desc =
                String::from_utf16_lossy(&row.Description[..desc_len]).to_ascii_lowercase();
            if is_virtual_windows_adapter(&alias) || is_virtual_windows_adapter(&desc) {
                continue;
            }
            let is_eth_or_wifi =
                row.Type == IF_TYPE_ETHERNET_CSMACD || row.Type == IF_TYPE_IEEE80211;
            let tier = if is_eth_or_wifi && is_hardware {
                0
            } else if is_eth_or_wifi {
                1
            } else {
                continue;
            };
            iface_tier.insert(row.InterfaceIndex, tier);
        }
        FreeMibTable(if_table as *const _);

        let mut addr_table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        if GetUnicastIpAddressTable(AF_INET, &mut addr_table) != 0 || addr_table.is_null() {
            return None;
        }
        let addr_rows = std::slice::from_raw_parts(
            (*addr_table).Table.as_ptr() as *const MIB_UNICASTIPADDRESS_ROW,
            (*addr_table).NumEntries as usize,
        );
        let mut best: Option<(u8, Ipv4Addr)> = None;
        for row in addr_rows {
            let Some(&nic_tier) = iface_tier.get(&row.InterfaceIndex) else {
                continue;
            };
            let ip = Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            if !is_usable_lan_ipv4(ip) {
                continue;
            }
            let pref_penalty: u8 = if row.DadState == IpDadStatePreferred { 0 } else { 4 };
            let priv_penalty: u8 = if ip.is_private() { 0 } else { 2 };
            let score = nic_tier + priv_penalty + pref_penalty;
            if best.is_none_or(|(best_score, _)| score < best_score) {
                best = Some((score, ip));
            }
        }
        FreeMibTable(addr_table as *const _);
        best.map(|(_, ip)| ip.to_string())
    }
}

/// Detects the machine's primary non-TUN LAN IPv4 address (e.g. `192.168.1.42`) for displaying
/// actionable LAN-sharing endpoints instead of `0.0.0.0`.
/// Prefers OS-native physical interface enumeration (`getifaddrs` on macOS, `GetIfTable2` +
/// `GetUnicastIpAddressTable` on Windows) so an active TUN default route (`198.18.0.0/15`) never
/// masks the real LAN IP, falling back to an unconnected RFC1918 UDP route probe.
pub fn primary_lan_ipv4() -> Option<String> {
    #[cfg(target_os = "macos")]
    if let Some(ip) = crate::macos::primary_lan_ipv4() {
        return Some(ip);
    }
    #[cfg(windows)]
    if let Some(ip) = primary_lan_ipv4_from_adapters() {
        return Some(ip);
    }
    use std::net::{IpAddr, UdpSocket};
    for target in ["192.168.255.254:53", "10.255.255.254:53", "172.31.255.254:53"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
            && sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr()
            && let IpAddr::V4(ip) = local.ip()
            && is_usable_lan_ipv4(ip)
        {
            return Some(ip.to_string());
        }
    }
    None
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
