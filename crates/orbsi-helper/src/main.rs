#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(windows)]
mod win_service {
    use orbsi_core::helper_proto::{
        HelperPingResponse, HelperStartRequest, HelperStartResponse, HelperStopResponse,
        HELPER_DISPLAY_NAME, HELPER_INSTALL_DIR_REL, HELPER_PORT_REG_VALUE,
        HELPER_PROTOCOL_VERSION, HELPER_RUNTIME_REG_SUBKEY, HELPER_SERVICE_NAME,
    };
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD,
        REG_EXPAND_SZ, REG_OPTION_VOLATILE, REG_SZ,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
        OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SetServiceStatus,
        StartServiceCtrlDispatcherW, StartServiceW, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS,
        SERVICE_AUTO_START, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    struct JobGuard(HANDLE);
    unsafe impl Send for JobGuard {}
    impl Drop for JobGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct ManagedCore {
        child: Child,
        _job: Option<JobGuard>,
        generation: u64,
    }

    struct ServiceState {
        owner_sid: String,
        owner_profile_root: Option<PathBuf>,
        core_exe: PathBuf,
        listen_port: u16,
        managed: Mutex<Option<ManagedCore>>,
        generation: Mutex<u64>,
        shutdown: AtomicBool,
    }

    impl ServiceState {
        fn stop_core(&self) {
            let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut mc) = guard.take() {
                let _ = mc.child.kill();
                let _ = mc.child.wait();
            }
        }

        fn stop_core_if_generation(&self, gen_id: u64) {
            let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
            if guard.as_ref().is_some_and(|mc| mc.generation == gen_id) {
                if let Some(mut mc) = guard.take() {
                    let _ = mc.child.kill();
                    let _ = mc.child.wait();
                }
            }
        }

        fn start_core(
            self: &Arc<Self>,
            req: &HelperStartRequest,
        ) -> Result<u32, String> {
            let home_path = PathBuf::from(&req.home_dir);
            let cfg_path = PathBuf::from(&req.config_path);

            // Validate paths live strictly inside owner's AppData\Local\Orbsi (component-wise)
            if let Some(profile_root) = &self.owner_profile_root {
                let allowed = profile_root.join("AppData").join("Local").join("Orbsi");
                let allowed_norm = normalize_path_buf(&allowed);
                let home_norm = normalize_path_buf(&home_path);
                let cfg_norm = normalize_path_buf(&cfg_path);
                if !home_norm.starts_with(&allowed_norm) || !cfg_norm.starts_with(&allowed_norm) {
                    return Err("配置路径不在允许的 Orbsi 用户数据目录内".to_string());
                }
            }
            if !self.core_exe.is_file() {
                return Err(format!("内核文件缺失: {}", self.core_exe.display()));
            }
            if !cfg_path.is_file() {
                return Err(format!("运行配置文件不存在: {}", cfg_path.display()));
            }

            self.stop_core();

            let log_path = home_path.join("mihomo.log");
            let log_file = OpenOptions::new()
                // The unprivileged app creates, truncates and maintains the session log.
                .create(true)
                .append(true)
                .open(&log_path)
                .map_err(|e| format!("无法打开日志文件: {e}"))?;
            let log_err = log_file
                .try_clone()
                .map_err(|e| format!("复制日志句柄失败: {e}"))?;

            let child = Command::new(&self.core_exe)
                .arg("-d")
                .arg(&home_path)
                .arg("-f")
                .arg(&cfg_path)
                // Cap Go GC heap so mihomo.exe stays ~35-70 MB even with 140k+ rulesets
                .env("GOMEMLIMIT", "96MiB")
                .env("GOGC", "40")
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err))
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|e| format!("启动 Mihomo 失败: {e}"))?;

            let pid = child.id();
            let job = create_kill_on_close_job(&child);

            let gen_id = {
                let mut g = self.generation.lock().unwrap_or_else(|e| e.into_inner());
                *g += 1;
                *g
            };

            {
                let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
                *guard = Some(ManagedCore {
                    child,
                    _job: job,
                    generation: gen_id,
                });
            }

            // Watch caller client_pid: if Orbsi crashes or exits, immediately stop Mihomo so TUN vanishes!
            if req.client_pid > 0 {
                let st = Arc::clone(self);
                let client_pid = req.client_pid;
                thread::spawn(move || {
                    unsafe {
                        let h = OpenProcess(SYNCHRONIZE, 0, client_pid);
                        if !h.is_null() {
                            WaitForSingleObject(h, INFINITE);
                            CloseHandle(h);
                            st.stop_core_if_generation(gen_id);
                        }
                    }
                });
            }

            Ok(pid)
        }
    }

    static GLOBAL_OWNER_SID: OnceLock<String> = OnceLock::new();
    static GLOBAL_STATE: OnceLock<Arc<ServiceState>> = OnceLock::new();
    static SERVICE_STATUS_HANDLE_CELL: Mutex<isize> = Mutex::new(0);

    pub fn entry() -> i32 {
        let args: Vec<String> = std::env::args().collect();
        if args.iter().any(|a| a == "--install") {
            let sid = flag_value(&args, "--owner-sid").unwrap_or_default();
            let core = flag_value(&args, "--core").unwrap_or_default();
            if sid.is_empty() || core.is_empty() {
                eprintln!("Usage: orbsi-helper --install --owner-sid <SID> --core <mihomo.exe>");
                return 2;
            }
            match install_service(&sid, Path::new(&core)) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("Install failed: {e}");
                    1
                }
            }
        } else if args.iter().any(|a| a == "--uninstall") {
            match uninstall_service() {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("Uninstall failed: {e}");
                    1
                }
            }
        } else if args.iter().any(|a| a == "--console") {
            let sid = flag_value(&args, "--owner-sid").unwrap_or_default();
            let core = flag_value(&args, "--core")
                .map(PathBuf::from)
                .unwrap_or_else(default_installed_core_path);
            run_server_loop(sid, core);
            0
        } else if args.iter().any(|a| a == "--service") {
            let sid = flag_value(&args, "--owner-sid").unwrap_or_default();
            let _ = GLOBAL_OWNER_SID.set(sid);
            let svc_name = to_wide(HELPER_SERVICE_NAME);
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: svc_name.as_ptr() as *mut u16,
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: std::ptr::null_mut(),
                    lpServiceProc: None,
                },
            ];
            unsafe {
                if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
                    return 1;
                }
            }
            0
        } else {
            eprintln!("Orbsi TUN Helper Service");
            0
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let svc_name = to_wide(HELPER_SERVICE_NAME);
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                svc_name.as_ptr(),
                Some(service_ctrl_handler),
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() {
            return;
        }
        {
            let mut guard = SERVICE_STATUS_HANDLE_CELL.lock().unwrap();
            *guard = handle as isize;
        }
        report_status(handle, SERVICE_START_PENDING, 0, 2000);

        let owner_sid = GLOBAL_OWNER_SID.get().cloned().unwrap_or_default();
        let core_exe = default_installed_core_path();

        report_status(handle, SERVICE_RUNNING, 0, 0);
        run_server_loop(owner_sid, core_exe);
        report_status(handle, SERVICE_STOPPED, 0, 0);
    }

    unsafe extern "system" fn service_ctrl_handler(
        ctrl: u32,
        _event_type: u32,
        _event_data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        let handle = {
            let guard = SERVICE_STATUS_HANDLE_CELL.lock().unwrap();
            *guard as SERVICE_STATUS_HANDLE
        };
        match ctrl {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                report_status(handle, SERVICE_STOP_PENDING, 0, 3000);
                if let Some(st) = GLOBAL_STATE.get() {
                    st.shutdown.store(true, Ordering::SeqCst);
                    st.stop_core();
                    // Wake blocking TcpListener::accept() immediately
                    let _ = TcpStream::connect_timeout(
                        &SocketAddr::from(([127, 0, 0, 1], st.listen_port)),
                        Duration::from_millis(250),
                    );
                }
                clear_runtime_port_reg();
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => NO_ERROR,
        }
    }

    fn report_status(handle: SERVICE_STATUS_HANDLE, state: u32, exit_code: u32, wait_hint: u32) {
        if handle.is_null() {
            return;
        }
        let controls = if state == SERVICE_RUNNING {
            windows_sys::Win32::System::Services::SERVICE_ACCEPT_STOP
                | windows_sys::Win32::System::Services::SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        unsafe {
            SetServiceStatus(handle, &status);
        }
    }

    fn run_server_loop(owner_sid: String, core_exe: PathBuf) {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(_) => return,
        };
        let port = match listener.local_addr() {
            Ok(a) => a.port(),
            Err(_) => return,
        };
        let _ = publish_runtime_port_reg(port);

        let owner_profile_root = lookup_profile_root_for_sid(&owner_sid);
        let state = Arc::new(ServiceState {
            owner_sid,
            owner_profile_root,
            core_exe,
            listen_port: port,
            managed: Mutex::new(None),
            generation: Mutex::new(0),
            shutdown: AtomicBool::new(false),
        });
        let _ = GLOBAL_STATE.set(Arc::clone(&state));

        // Blocking kernel accept: 0 wakeups/sec at idle, woken instantly via loopback poke on stop.
        while !state.shutdown.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, peer_addr)) => {
                    if state.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let st = Arc::clone(&state);
                    thread::spawn(move || handle_client(st, stream, peer_addr));
                }
                Err(_) => {
                    if state.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(120));
                }
            }
        }

        state.stop_core();
        clear_runtime_port_reg();
    }

    fn handle_client(state: Arc<ServiceState>, mut stream: TcpStream, peer_addr: SocketAddr) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        // Strict SID verification against local TCP table
        if !state.owner_sid.is_empty() {
            match peer_sid_for_loopback_port(peer_addr.port()) {
                Some(ref sid) if sid.eq_ignore_ascii_case(&state.owner_sid) => {}
                _ => {
                    write_json_response(
                        &mut stream,
                        "403 Forbidden",
                        r#"{"ok":false,"error":"forbidden: peer SID mismatch"}"#,
                    );
                    return;
                }
            }
        }

        let mut reader = BufReader::new(match stream.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        });

        let mut req_line = String::new();
        if reader.read_line(&mut req_line).is_err() {
            return;
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");

        let mut content_len: usize = 0;
        loop {
            let mut h = String::new();
            match reader.read_line(&mut h) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if h == "\r\n" || h == "\n" {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0).min(128 * 1024);
                        }
                    }
                }
            }
        }

        let mut body = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body).is_err() {
            write_json_response(&mut stream, "400 Bad Request", r#"{"ok":false}"#);
            return;
        }

        match (method, path) {
            ("GET", "/ping") => {
                let (running, pid) = {
                    let mut guard = state.managed.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(mc) = guard.as_mut() {
                        if mc.child.try_wait().ok().flatten().is_none() {
                            (true, Some(mc.child.id()))
                        } else {
                            *guard = None;
                            (false, None)
                        }
                    } else {
                        (false, None)
                    }
                };
                let resp = HelperPingResponse {
                    version: HELPER_PROTOCOL_VERSION,
                    service: HELPER_SERVICE_NAME.to_string(),
                    core_running: running,
                    core_pid: pid,
                };
                let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                write_json_response(&mut stream, "200 OK", &json);
            }
            ("POST", "/start") => {
                let parsed: Result<HelperStartRequest, _> = serde_json::from_slice(&body);
                match parsed {
                    Ok(req) => match state.start_core(&req) {
                        Ok(pid) => {
                            let resp = HelperStartResponse {
                                ok: true,
                                core_pid: Some(pid),
                                error: None,
                            };
                            let json = serde_json::to_string(&resp).unwrap_or_default();
                            write_json_response(&mut stream, "200 OK", &json);
                        }
                        Err(err) => {
                            let resp = HelperStartResponse {
                                ok: false,
                                core_pid: None,
                                error: Some(err),
                            };
                            let json = serde_json::to_string(&resp).unwrap_or_default();
                            write_json_response(&mut stream, "200 OK", &json);
                        }
                    },
                    Err(e) => {
                        let resp = HelperStartResponse {
                            ok: false,
                            core_pid: None,
                            error: Some(format!("无效请求体: {e}")),
                        };
                        let json = serde_json::to_string(&resp).unwrap_or_default();
                        write_json_response(&mut stream, "400 Bad Request", &json);
                    }
                }
            }
            ("POST", "/stop") => {
                state.stop_core();
                let resp = HelperStopResponse {
                    ok: true,
                    error: None,
                };
                let json = serde_json::to_string(&resp).unwrap_or_default();
                write_json_response(&mut stream, "200 OK", &json);
            }
            _ => {
                write_json_response(&mut stream, "404 Not Found", r#"{"ok":false}"#);
            }
        }
    }

    fn write_json_response(stream: &mut TcpStream, status: &str, json: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }

    fn install_service(owner_sid: &str, core_src: &Path) -> Result<(), String> {
        let install_dir = install_root_dir();
        fs::create_dir_all(&install_dir)
            .map_err(|e| format!("创建安装目录 {} 失败: {e}", install_dir.display()))?;

        // Stop & remove existing service before replacing binaries
        let _ = stop_and_delete_service();
        thread::sleep(Duration::from_millis(350));

        let self_exe = std::env::current_exe().map_err(|e| format!("定位当前程序失败: {e}"))?;
        let dst_helper = install_dir.join("orbsi-helper.exe");
        let dst_core = install_dir.join("mihomo.exe");

        if normalize_path(&self_exe) != normalize_path(&dst_helper) {
            fs::copy(&self_exe, &dst_helper)
                .map_err(|e| format!("复制服务程序失败: {e}"))?;
        }
        if normalize_path(core_src) != normalize_path(&dst_core) {
            fs::copy(core_src, &dst_core)
                .map_err(|e| format!("复制 Mihomo 内核失败: {e}"))?;
        }

        let bin_cmd = format!(
            "\"{}\" --service --owner-sid \"{}\"",
            dst_helper.display(),
            owner_sid
        );
        let svc_name = to_wide(HELPER_SERVICE_NAME);
        let disp_name = to_wide(HELPER_DISPLAY_NAME);
        let bin_w = to_wide(&bin_cmd);

        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm.is_null() {
                return Err("打开 Windows 服务管理器失败（需要管理员权限）".to_string());
            }
            let svc = CreateServiceW(
                scm,
                svc_name.as_ptr(),
                disp_name.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
            if svc.is_null() {
                CloseServiceHandle(scm);
                return Err("注册 OrbsiTunHelper 系统服务失败".to_string());
            }
            let started = StartServiceW(svc, 0, std::ptr::null());
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if started == 0 {
                return Err("启动 OrbsiTunHelper 系统服务失败".to_string());
            }
        }
        Ok(())
    }

    fn uninstall_service() -> Result<(), String> {
        let _ = stop_and_delete_service();
        clear_runtime_port_reg();
        thread::sleep(Duration::from_millis(350));
        let dir = install_root_dir();
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        Ok(())
    }

    fn stop_and_delete_service() -> Result<(), String> {
        let svc_name = to_wide(HELPER_SERVICE_NAME);
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm.is_null() {
                return Err("无法打开服务管理器".to_string());
            }
            let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_ALL_ACCESS);
            if !svc.is_null() {
                let mut status: SERVICE_STATUS = std::mem::zeroed();
                let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
                for _ in 0..30 {
                    if status.dwCurrentState == SERVICE_STOPPED {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                    if QueryServiceStatus(svc, &mut status) == 0 {
                        break;
                    }
                }
                DeleteService(svc);
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
        }
        Ok(())
    }

    fn publish_runtime_port_reg(port: u16) -> Result<(), String> {
        let subkey = to_wide(HELPER_RUNTIME_REG_SUBKEY);
        let valname = to_wide(HELPER_PORT_REG_VALUE);
        let val: u32 = u32::from(port);
        unsafe {
            let mut hkey: HKEY = std::ptr::null_mut();
            let rc = RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            );
            if rc != 0 {
                return Err(format!("写入运行端口注册表失败 ({rc})"));
            }
            RegSetValueExW(
                hkey,
                valname.as_ptr(),
                0,
                REG_DWORD,
                &val as *const u32 as *const u8,
                std::mem::size_of::<u32>() as u32,
            );
            RegCloseKey(hkey);
        }
        Ok(())
    }

    fn clear_runtime_port_reg() {
        let subkey = to_wide(HELPER_RUNTIME_REG_SUBKEY);
        unsafe {
            RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey.as_ptr());
        }
    }

    fn peer_sid_for_loopback_port(client_port: u16) -> Option<String> {
        let pid = find_loopback_peer_pid(client_port)?;
        unsafe {
            let proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if proc_h.is_null() {
                return None;
            }
            let mut token: HANDLE = std::ptr::null_mut();
            let ok = OpenProcessToken(proc_h, TOKEN_QUERY, &mut token);
            CloseHandle(proc_h);
            if ok == 0 {
                return None;
            }
            let mut needed: u32 = 0;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                CloseHandle(token);
                return None;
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
                return None;
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut sid_ptr: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) == 0 || sid_ptr.is_null() {
                CloseHandle(token);
                return None;
            }
            let mut len = 0usize;
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len));
            windows_sys::Win32::Foundation::LocalFree(sid_ptr as *mut _);
            CloseHandle(token);
            Some(sid)
        }
    }

    fn find_loopback_peer_pid(client_port: u16) -> Option<u32> {
        let loopback_net = u32::from_ne_bytes([127, 0, 0, 1]);
        let port_net = u32::from(client_port.to_be());
        unsafe {
            let mut size: u32 = 0;
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize + 4096];
            size = buf.len() as u32;
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc != 0 {
                return None;
            }
            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(
                table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
                table.dwNumEntries as usize,
            );
            for row in rows {
                if row.dwLocalAddr == loopback_net
                    && row.dwRemoteAddr == loopback_net
                    && (row.dwLocalPort & 0xFFFF) == port_net
                {
                    return Some(row.dwOwningPid);
                }
            }
        }
        None
    }

    fn lookup_profile_root_for_sid(sid: &str) -> Option<PathBuf> {
        if sid.is_empty() {
            return None;
        }
        let subkey = to_wide(&format!(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
        ));
        let val = to_wide("ProfileImagePath");
        unsafe {
            let mut hkey: HKEY = std::ptr::null_mut();
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                return None;
            }
            let mut buf = vec![0u16; 512];
            let mut size = (buf.len() * 2) as u32;
            let mut dtype: u32 = 0;
            let rc = RegQueryValueExW(
                hkey,
                val.as_ptr(),
                std::ptr::null_mut(),
                &mut dtype,
                buf.as_mut_ptr() as *mut u8,
                &mut size,
            );
            RegCloseKey(hkey);
            if rc == 0 && (dtype == REG_SZ || dtype == REG_EXPAND_SZ) && size >= 2 {
                let len = (size as usize / 2).saturating_sub(1);
                let raw_s = String::from_utf16_lossy(&buf[..len])
                    .trim_end_matches('\0')
                    .to_string();
                let expanded = if dtype == REG_EXPAND_SZ && raw_s.contains('%') {
                    expand_env_vars(&raw_s).unwrap_or(raw_s)
                } else {
                    raw_s
                };
                return Some(PathBuf::from(expanded));
            }
        }
        None
    }

    fn expand_env_vars(input: &str) -> Option<String> {
        let wide = to_wide(input);
        unsafe {
            let needed = ExpandEnvironmentStringsW(wide.as_ptr(), std::ptr::null_mut(), 0);
            if needed == 0 {
                return None;
            }
            let mut out = vec![0u16; needed as usize];
            let written = ExpandEnvironmentStringsW(wide.as_ptr(), out.as_mut_ptr(), needed);
            if written == 0 {
                return None;
            }
            let end = out.iter().position(|&c| c == 0).unwrap_or(out.len());
            Some(String::from_utf16_lossy(&out[..end]))
        }
    }

    fn create_kill_on_close_job(child: &Child) -> Option<JobGuard> {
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
            Some(JobGuard(job))
        }
    }

    fn install_root_dir() -> PathBuf {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        PathBuf::from(pf).join(HELPER_INSTALL_DIR_REL)
    }

    fn default_installed_core_path() -> PathBuf {
        install_root_dir().join("mihomo.exe")
    }

    fn normalize_path(p: &Path) -> String {
        fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .to_lowercase()
            .trim_start_matches(r"\\?\")
            .to_string()
    }

    fn normalize_path_buf(p: &Path) -> PathBuf {
        PathBuf::from(normalize_path(p))
    }

    fn flag_value(args: &[String], flag: &str) -> Option<String> {
        args.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(target_os = "macos")]
mod mac_service {
    use orbsi_core::core_binary::{sha256_file, MACOS_MIHOMO_SHA256};
    use orbsi_core::helper_proto::{
        HelperPingResponse, HelperStartRequest, HelperStartResponse, HelperStopResponse,
        HELPER_PROTOCOL_VERSION, MACOS_HELPER_INSTALL_DIR, MACOS_HELPER_LABEL,
        MACOS_HELPER_PLIST_PATH, MACOS_HELPER_SOCKET_PATH,
    };
    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
    static SHUTDOWN_WAKE_FD: AtomicI32 = AtomicI32::new(-1);

    extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
        let fd = SHUTDOWN_WAKE_FD.load(Ordering::Acquire);
        if fd >= 0 {
            let byte: u8 = 1;
            unsafe {
                let _ = libc::write(fd, &byte as *const u8 as *const libc::c_void, 1);
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct CoreMetaStamp {
        len: u64,
        mtime_secs: i64,
        mtime_nanos: i64,
        ino: u64,
    }

    fn core_meta_stamp(path: &Path) -> Option<CoreMetaStamp> {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(path).ok()?;
        Some(CoreMetaStamp {
            len: meta.len(),
            mtime_secs: meta.mtime(),
            mtime_nanos: meta.mtime_nsec(),
            ino: meta.ino(),
        })
    }

    struct ManagedCore {
        child: Child,
        generation: u64,
        home_dir: PathBuf,
    }

    struct ServiceState {
        owner_uid: u32,
        owner_gid: u32,
        allowed_root: PathBuf,
        core_exe: PathBuf,
        verified_core: Mutex<Option<CoreMetaStamp>>,
        managed: Mutex<Option<ManagedCore>>,
        generation: AtomicU64,
        is_root: bool,
    }

    impl ServiceState {
        fn current_generation(&self) -> u64 {
            self.generation.load(Ordering::Acquire)
        }

        fn stop_core(&self) {
            let taken = {
                let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            if let Some(mc) = taken {
                terminate_child_gracefully(mc.child);
                if self.is_root {
                    flush_macos_dns_cache();
                    restore_runtime_ownership(&mc.home_dir, self.owner_uid, self.owner_gid);
                }
            }
        }

        fn stop_core_if_generation(&self, gen_id: u64) {
            let taken = {
                let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
                if guard.as_ref().is_some_and(|mc| mc.generation == gen_id) {
                    guard.take()
                } else {
                    None
                }
            };
            if let Some(mc) = taken {
                terminate_child_gracefully(mc.child);
                if self.is_root {
                    flush_macos_dns_cache();
                    restore_runtime_ownership(&mc.home_dir, self.owner_uid, self.owner_gid);
                }
            }
        }

        fn start_core(
            self: &Arc<Self>,
            req: &HelperStartRequest,
            peer_pid: u32,
        ) -> Result<u32, String> {
            if req.client_pid == 0 || req.client_pid != peer_pid {
                return Err("调用方进程身份校验失败".to_string());
            }

            let allowed_canon = fs::canonicalize(&self.allowed_root)
                .map_err(|e| format!("无法解析允许的数据目录: {e}"))?;
            let home_raw = PathBuf::from(&req.home_dir);
            let cfg_raw = PathBuf::from(&req.config_path);

            let cfg_meta = fs::symlink_metadata(&cfg_raw)
                .map_err(|_| format!("运行配置文件不存在: {}", cfg_raw.display()))?;
            if cfg_meta.file_type().is_symlink() || !cfg_meta.is_file() {
                return Err("运行配置文件必须是普通文件".to_string());
            }
            let home_meta = fs::symlink_metadata(&home_raw)
                .map_err(|_| format!("运行目录不存在: {}", home_raw.display()))?;
            if home_meta.file_type().is_symlink() || !home_meta.is_dir() {
                return Err("运行目录必须是普通目录".to_string());
            }

            let home_canon = fs::canonicalize(&home_raw)
                .map_err(|e| format!("无法解析运行目录: {e}"))?;
            let cfg_canon = fs::canonicalize(&cfg_raw)
                .map_err(|e| format!("无法解析运行配置路径: {e}"))?;

            if !home_canon.starts_with(&allowed_canon) || !cfg_canon.starts_with(&allowed_canon) {
                return Err("配置路径不在允许的 Orbsi 用户数据目录内".to_string());
            }
            if !self.core_exe.is_file() {
                return Err(format!("内核文件缺失: {}", self.core_exe.display()));
            }
            let stamp = core_meta_stamp(&self.core_exe);
            let already_verified = stamp.is_some()
                && self
                    .verified_core
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    == stamp.as_ref();
            if !already_verified {
                let actual_sha = sha256_file(&self.core_exe)?;
                if !actual_sha.eq_ignore_ascii_case(MACOS_MIHOMO_SHA256) {
                    return Err("Mihomo 内核 SHA-256 校验不匹配，拒绝启动".to_string());
                }
                if let Some(s) = stamp {
                    *self.verified_core.lock().unwrap_or_else(|e| e.into_inner()) = Some(s);
                }
            }

            self.stop_core();

            let log_path = home_canon.join("mihomo.log");
            let log_file = OpenOptions::new()
                .create(true)
                .write(true)
                .append(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&log_path)
                .map_err(|e| format!("无法打开内核日志文件: {e}"))?;
            let log_err = log_file
                .try_clone()
                .map_err(|e| format!("复制内核日志句柄失败: {e}"))?;

            let mut cmd = Command::new(&self.core_exe);
            cmd.arg("-d")
                .arg(&home_canon)
                .arg("-f")
                .arg(&cfg_canon)
                .env("GOMEMLIMIT", "96MiB")
                .env("GOGC", "40")
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err));

            unsafe {
                cmd.pre_exec(|| {
                    raise_nofile_limit(65536);
                    Ok(())
                });
            }

            let child = cmd
                .spawn()
                .map_err(|e| format!("启动 Mihomo 失败: {e}"))?;
            let pid = child.id();
            let gen_id = self.generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);

            {
                let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
                *guard = Some(ManagedCore {
                    child,
                    generation: gen_id,
                    home_dir: home_canon,
                });
            }

            // Watch caller PID via kqueue EVFILT_PROC NOTE_EXIT (0% idle CPU, instant teardown on GUI crash).
            let st = Arc::clone(self);
            thread::spawn(move || watch_client_exit(st, peer_pid, gen_id));

            Ok(pid)
        }
    }

    pub fn entry() -> i32 {
        let args: Vec<String> = std::env::args().collect();
        if args.iter().any(|a| a == "--install") {
            let owner_uid = flag_value(&args, "--owner-uid")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let owner_gid = flag_value(&args, "--owner-gid")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let allowed_root = flag_value(&args, "--allowed-root").unwrap_or_default();
            let core = flag_value(&args, "--core").unwrap_or_default();
            if owner_uid == 0 || allowed_root.is_empty() || core.is_empty() {
                eprintln!(
                    "Usage: orbsi-helper --install --owner-uid <UID> --owner-gid <GID> --allowed-root <DIR> --core <mihomo>"
                );
                return 2;
            }
            match install_service(owner_uid, owner_gid, Path::new(&allowed_root), Path::new(&core)) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("Install failed: {e}");
                    1
                }
            }
        } else if args.iter().any(|a| a == "--uninstall") {
            match uninstall_service() {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("Uninstall failed: {e}");
                    1
                }
            }
        } else if args.iter().any(|a| a == "--service" || a == "--console") {
            let owner_uid = flag_value(&args, "--owner-uid")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or_else(|| unsafe { libc::getuid() });
            let owner_gid = flag_value(&args, "--owner-gid")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or_else(|| unsafe { libc::getgid() });
            let allowed_root = flag_value(&args, "--allowed-root")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/tmp"));
            let core = flag_value(&args, "--core")
                .map(PathBuf::from)
                .unwrap_or_else(|| Path::new(MACOS_HELPER_INSTALL_DIR).join("mihomo"));
            let socket = flag_value(&args, "--socket")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(MACOS_HELPER_SOCKET_PATH));
            match run_server_loop(owner_uid, owner_gid, allowed_root, core, socket) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("Service exited with error: {e}");
                    1
                }
            }
        } else {
            eprintln!("Orbsi macOS TUN Helper Service");
            0
        }
    }

    fn run_server_loop(
        owner_uid: u32,
        owner_gid: u32,
        allowed_root: PathBuf,
        core_exe: PathBuf,
        socket_path: PathBuf,
    ) -> Result<(), String> {
        raise_nofile_limit(65536);
        unsafe {
            libc::signal(libc::SIGTERM, handle_shutdown_signal as *const () as libc::sighandler_t);
            libc::signal(libc::SIGINT, handle_shutdown_signal as *const () as libc::sighandler_t);
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }

        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建 socket 目录失败: {e}"))?;
        }
        if let Ok(meta) = fs::symlink_metadata(&socket_path) {
            if !meta.is_dir() {
                let _ = fs::remove_file(&socket_path);
            }
        }

        let listener =
            UnixListener::bind(&socket_path).map_err(|e| format!("绑定 Unix socket 失败: {e}"))?;
        let is_root = unsafe { libc::geteuid() == 0 };
        if is_root {
            let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660));
            lchown_path(&socket_path, 0, owner_gid);
        } else {
            let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
        }
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("设置 socket 非阻塞模式失败: {e}"))?;

        let mut wake_fds = [-1i32; 2];
        if unsafe { libc::pipe(wake_fds.as_mut_ptr()) } == 0 {
            unsafe {
                let _ = libc::fcntl(wake_fds[0], libc::F_SETFL, libc::O_NONBLOCK);
                let _ = libc::fcntl(wake_fds[1], libc::F_SETFL, libc::O_NONBLOCK);
                let _ = libc::fcntl(wake_fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
                let _ = libc::fcntl(wake_fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
            }
            SHUTDOWN_WAKE_FD.store(wake_fds[1], Ordering::Release);
        }

        let state = Arc::new(ServiceState {
            owner_uid,
            owner_gid,
            allowed_root,
            core_exe,
            verified_core: Mutex::new(None),
            managed: Mutex::new(None),
            generation: AtomicU64::new(0),
            is_root,
        });

        let mut pfds = [
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_fds[0],
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds = if wake_fds[0] >= 0 { 2 } else { 1 };
        let poll_timeout = if wake_fds[0] >= 0 { -1 } else { 200 };

        while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
            pfds[0].revents = 0;
            pfds[1].revents = 0;
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, poll_timeout) };
            if rc <= 0 {
                continue;
            }
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) || (pfds[1].revents & libc::POLLIN) != 0 {
                break;
            }
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state);
                        thread::spawn(move || handle_client(st, stream));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }

        SHUTDOWN_WAKE_FD.store(-1, Ordering::Release);
        for fd in wake_fds {
            if fd >= 0 {
                unsafe {
                    libc::close(fd);
                }
            }
        }
        state.stop_core();
        let _ = fs::remove_file(&socket_path);
        Ok(())
    }

    fn handle_client(state: Arc<ServiceState>, mut stream: UnixStream) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let Some((peer_uid, peer_pid)) = verify_peer(&stream) else {
            write_json_response(
                &mut stream,
                "403 Forbidden",
                r#"{"ok":false,"error":"forbidden: unable to verify peer credentials"}"#,
            );
            return;
        };
        if peer_uid != state.owner_uid && peer_uid != 0 {
            write_json_response(
                &mut stream,
                "403 Forbidden",
                r#"{"ok":false,"error":"forbidden: peer UID mismatch"}"#,
            );
            return;
        }

        let mut reader = BufReader::new(match stream.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        });

        let mut req_line = String::new();
        if reader.read_line(&mut req_line).is_err() {
            return;
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");

        let mut content_len: usize = 0;
        loop {
            let mut h = String::new();
            match reader.read_line(&mut h) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if h == "\r\n" || h == "\n" {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0).min(128 * 1024);
                        }
                    }
                }
            }
        }

        let mut body = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body).is_err() {
            write_json_response(&mut stream, "400 Bad Request", r#"{"ok":false}"#);
            return;
        }

        match (method, path) {
            ("GET", "/ping") => {
                let (running, pid) = {
                    let mut guard = state.managed.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(mc) = guard.as_mut() {
                        if mc.child.try_wait().ok().flatten().is_none() {
                            (true, Some(mc.child.id()))
                        } else {
                            *guard = None;
                            (false, None)
                        }
                    } else {
                        (false, None)
                    }
                };
                let resp = HelperPingResponse {
                    version: HELPER_PROTOCOL_VERSION,
                    service: MACOS_HELPER_LABEL.to_string(),
                    core_running: running,
                    core_pid: pid,
                };
                let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                write_json_response(&mut stream, "200 OK", &json);
            }
            ("POST", "/start") => {
                let parsed: Result<HelperStartRequest, _> = serde_json::from_slice(&body);
                match parsed {
                    Ok(req) => match state.start_core(&req, peer_pid) {
                        Ok(pid) => {
                            let resp = HelperStartResponse {
                                ok: true,
                                core_pid: Some(pid),
                                error: None,
                            };
                            let json = serde_json::to_string(&resp).unwrap_or_default();
                            write_json_response(&mut stream, "200 OK", &json);
                        }
                        Err(err) => {
                            let resp = HelperStartResponse {
                                ok: false,
                                core_pid: None,
                                error: Some(err),
                            };
                            let json = serde_json::to_string(&resp).unwrap_or_default();
                            write_json_response(&mut stream, "200 OK", &json);
                        }
                    },
                    Err(e) => {
                        let resp = HelperStartResponse {
                            ok: false,
                            core_pid: None,
                            error: Some(format!("无效请求体: {e}")),
                        };
                        let json = serde_json::to_string(&resp).unwrap_or_default();
                        write_json_response(&mut stream, "400 Bad Request", &json);
                    }
                }
            }
            ("POST", "/stop") => {
                state.stop_core();
                let resp = HelperStopResponse {
                    ok: true,
                    error: None,
                };
                let json = serde_json::to_string(&resp).unwrap_or_default();
                write_json_response(&mut stream, "200 OK", &json);
            }
            ("POST", "/flush-dns") => {
                if state.is_root {
                    flush_macos_dns_cache();
                }
                let resp = HelperStopResponse {
                    ok: true,
                    error: None,
                };
                let json = serde_json::to_string(&resp).unwrap_or_default();
                write_json_response(&mut stream, "200 OK", &json);
            }
            _ => {
                write_json_response(&mut stream, "404 Not Found", r#"{"ok":false}"#);
            }
        }
    }

    fn verify_peer(stream: &UnixStream) -> Option<(u32, u32)> {
        let fd = stream.as_raw_fd();
        let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return None;
        }
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                &mut pid as *mut _ as *mut libc::c_void,
                &mut len,
            )
        } != 0
            || pid <= 0
        {
            return None;
        }
        Some((uid, pid as u32))
    }

    fn watch_client_exit(state: Arc<ServiceState>, client_pid: u32, gen_id: u64) {
        let kq = unsafe { libc::kqueue() };
        if kq < 0 {
            // Fallback polling if kqueue fails
            while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
                && state.current_generation() == gen_id
            {
                if unsafe { libc::kill(client_pid as libc::pid_t, 0) } != 0 {
                    state.stop_core_if_generation(gen_id);
                    return;
                }
                thread::sleep(Duration::from_millis(500));
            }
            return;
        }

        let change = libc::kevent {
            ident: client_pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let reg = unsafe {
            libc::kevent(
                kq,
                &change,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if reg < 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            unsafe { libc::close(kq) };
            if err == Some(libc::ESRCH) {
                state.stop_core_if_generation(gen_id);
            }
            return;
        }

        let mut event: libc::kevent = unsafe { std::mem::zeroed() };
        let timeout = libc::timespec {
            tv_sec: 2,
            tv_nsec: 0,
        };
        loop {
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) || state.current_generation() != gen_id {
                break;
            }
            let n = unsafe { libc::kevent(kq, std::ptr::null(), 0, &mut event, 1, &timeout) };
            if n > 0 {
                state.stop_core_if_generation(gen_id);
                break;
            }
            if n < 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
        }
        unsafe { libc::close(kq) };
    }

    fn terminate_child_gracefully(mut child: Child) {
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + Duration::from_millis(1600);
        while Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    fn flush_macos_dns_cache() {
        let _ = Command::new("/usr/bin/dscacheutil")
            .arg("-flushcache")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = Command::new("/usr/bin/killall")
            .args(["-HUP", "mDNSResponder"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn restore_runtime_ownership(home_dir: &Path, uid: u32, gid: u32) {
        let ruleset = home_dir.join("ruleset");
        if let Ok(meta) = fs::symlink_metadata(&ruleset) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                lchown_path(&ruleset, uid, gid);
                if let Ok(entries) = fs::read_dir(&ruleset) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if let Ok(em) = fs::symlink_metadata(&p) {
                            if !em.file_type().is_symlink() {
                                lchown_path(&p, uid, gid);
                            }
                        }
                    }
                }
            }
        }
        for name in ["mihomo.log", "cache.db"] {
            let p = home_dir.join(name);
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if !meta.file_type().is_symlink() {
                    lchown_path(&p, uid, gid);
                }
            }
        }
    }

    fn lchown_path(path: &Path, uid: u32, gid: u32) {
        if let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) {
            unsafe {
                libc::lchown(cpath.as_ptr(), uid, gid);
            }
        }
    }

    fn raise_nofile_limit(desired: u64) {
        unsafe {
            let mut rl: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
                let target = if rl.rlim_max == libc::RLIM_INFINITY {
                    desired
                } else {
                    desired.min(rl.rlim_max)
                };
                if rl.rlim_cur < target {
                    rl.rlim_cur = target;
                    libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
                }
            }
        }
    }

    fn install_service(
        owner_uid: u32,
        owner_gid: u32,
        allowed_root: &Path,
        core_src: &Path,
    ) -> Result<(), String> {
        if unsafe { libc::geteuid() } != 0 {
            return Err("安装 macOS TUN 服务需要 root 权限".to_string());
        }
        if !allowed_root.is_absolute() {
            return Err("允许的数据目录必须是绝对路径".to_string());
        }
        let allowed_canon = fs::canonicalize(allowed_root)
            .map_err(|e| format!("无法解析用户数据目录: {e}"))?;
        let actual_sha = sha256_file(core_src)?;
        if !actual_sha.eq_ignore_ascii_case(MACOS_MIHOMO_SHA256) {
            return Err("Mihomo 内核 SHA-256 校验失败，拒绝安装".to_string());
        }

        let install_dir = Path::new(MACOS_HELPER_INSTALL_DIR);
        fs::create_dir_all(install_dir).map_err(|e| format!("创建服务目录失败: {e}"))?;
        let _ = fs::set_permissions(install_dir, fs::Permissions::from_mode(0o755));
        lchown_path(install_dir, 0, 0);

        let dst_helper = install_dir.join("orbsi-helper");
        let dst_core = install_dir.join("mihomo");

        // Stop any existing daemon cleanly before replacing binaries
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &format!("system/{MACOS_HELPER_LABEL}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let self_exe = std::env::current_exe().map_err(|e| format!("定位服务程序失败: {e}"))?;
        atomic_install_binary(&self_exe, &dst_helper)?;
        atomic_install_binary(core_src, &dst_core)?;

        let plist = render_launchd_plist(
            &dst_helper,
            owner_uid,
            owner_gid,
            &allowed_canon,
            &dst_core,
        );
        let plist_path = Path::new(MACOS_HELPER_PLIST_PATH);
        let plist_tmp = plist_path.with_extension("plist.tmp");
        fs::write(&plist_tmp, plist.as_bytes()).map_err(|e| format!("写入 LaunchDaemon 配置失败: {e}"))?;
        let _ = fs::set_permissions(&plist_tmp, fs::Permissions::from_mode(0o644));
        lchown_path(&plist_tmp, 0, 0);
        fs::rename(&plist_tmp, plist_path).map_err(|e| format!("部署 LaunchDaemon 配置失败: {e}"))?;

        let _ = Command::new("/bin/launchctl")
            .args(["enable", &format!("system/{MACOS_HELPER_LABEL}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let boot = Command::new("/bin/launchctl")
            .args(["bootstrap", "system", MACOS_HELPER_PLIST_PATH])
            .output()
            .map_err(|e| format!("调用 launchctl bootstrap 失败: {e}"))?;
        if !boot.status.success() {
            let err = String::from_utf8_lossy(&boot.stderr);
            return Err(format!("启动 Orbsi TUN 服务失败: {}", err.trim()));
        }
        let _ = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", &format!("system/{MACOS_HELPER_LABEL}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        Ok(())
    }

    fn uninstall_service() -> Result<(), String> {
        if unsafe { libc::geteuid() } != 0 {
            return Err("卸载 macOS TUN 服务需要 root 权限".to_string());
        }
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &format!("system/{MACOS_HELPER_LABEL}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_file(MACOS_HELPER_PLIST_PATH);
        let _ = fs::remove_file(MACOS_HELPER_SOCKET_PATH);
        let _ = fs::remove_dir_all(MACOS_HELPER_INSTALL_DIR);
        flush_macos_dns_cache();
        Ok(())
    }

    fn atomic_install_binary(src: &Path, dst: &Path) -> Result<(), String> {
        if fs::canonicalize(src).ok() == fs::canonicalize(dst).ok() {
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o755));
            lchown_path(dst, 0, 0);
            return Ok(());
        }
        let tmp = dst.with_extension("next");
        fs::copy(src, &tmp).map_err(|e| format!("复制 {} 失败: {e}", dst.display()))?;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
        lchown_path(&tmp, 0, 0);
        fs::rename(&tmp, dst).map_err(|e| format!("安装 {} 失败: {e}", dst.display()))?;
        Ok(())
    }

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    fn render_launchd_plist(
        helper: &Path,
        owner_uid: u32,
        owner_gid: u32,
        allowed_root: &Path,
        core: &Path,
    ) -> String {
        let log_path = Path::new(MACOS_HELPER_INSTALL_DIR).join("helper.log");
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{helper}</string>
        <string>--service</string>
        <string>--owner-uid</string>
        <string>{owner_uid}</string>
        <string>--owner-gid</string>
        <string>{owner_gid}</string>
        <string>--allowed-root</string>
        <string>{allowed}</string>
        <string>--core</string>
        <string>{core}</string>
        <string>--socket</string>
        <string>{socket}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
    <key>HardResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
            label = xml_escape(MACOS_HELPER_LABEL),
            helper = xml_escape(&helper.to_string_lossy()),
            allowed = xml_escape(&allowed_root.to_string_lossy()),
            core = xml_escape(&core.to_string_lossy()),
            socket = xml_escape(MACOS_HELPER_SOCKET_PATH),
            log = xml_escape(&log_path.to_string_lossy()),
        )
    }

    fn write_json_response(stream: &mut UnixStream, status: &str, json: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }

    fn flag_value(args: &[String], flag: &str) -> Option<String> {
        args.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
    }
}

fn main() {
    #[cfg(windows)]
    std::process::exit(win_service::entry());
    #[cfg(target_os = "macos")]
    std::process::exit(mac_service::entry());
}
