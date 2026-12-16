#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod security;

#[cfg(windows)]
mod win_service {
    use crate::security::{
        self, ClientSlotGuard, MAX_CONCURRENT_CLIENTS,
    };
    use orbsi_core::core_binary::{sha256_file, WINDOWS_MIHOMO_SHA256};
    use orbsi_core::helper_proto::{
        HelperPingResponse, HelperStartRequest, HelperStartResponse, HelperStopResponse,
        HELPER_DISPLAY_NAME, HELPER_INSTALL_DIR_REL, HELPER_PORT_REG_VALUE,
        HELPER_PROTOCOL_VERSION, HELPER_RUNTIME_REG_SUBKEY, HELPER_SERVICE_NAME,
    };
    use std::fs::{self, File, OpenOptions};
    use std::io::{BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread;
    use std::time::{Duration, UNIX_EPOCH};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_ESTAB,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED,
    };
    use windows_sys::Win32::System::Com::CoTaskMemFree;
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
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};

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

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct CoreMetaStamp {
        len: u64,
        mtime_nanos: u128,
    }

    fn core_meta_stamp(path: &Path) -> Option<CoreMetaStamp> {
        let meta = fs::metadata(path).ok()?;
        let mtime_nanos = meta
            .modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_nanos();
        Some(CoreMetaStamp {
            len: meta.len(),
            mtime_nanos,
        })
    }

    fn is_reparse_point(path: &Path) -> Result<bool, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("无法检查路径元数据 {}: {e}", path.display()))?;
        Ok((meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    }

    fn verify_opened_log_handle(file: &File, allowed_norm: &Path) -> Result<(), String> {
        let handle = file.as_raw_handle() as HANDLE;
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err("无法校验日志文件句柄信息".to_string());
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err("日志文件不允许为符号链接或重解析点".to_string());
        }
        if info.nNumberOfLinks > 1 {
            return Err("日志文件不允许为硬链接".to_string());
        }
        let mut buf = vec![0u16; 1024];
        let len = unsafe {
            GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED)
        };
        if len == 0 || (len as usize) >= buf.len() {
            return Err("无法解析日志文件最终路径".to_string());
        }
        let raw = String::from_utf16_lossy(&buf[..len as usize]);
        let final_norm = PathBuf::from(
            raw.to_lowercase()
                .trim_start_matches(r"\\?\")
                .to_string(),
        );
        if !final_norm.starts_with(allowed_norm) {
            return Err("日志文件最终路径不在允许的 Orbsi 用户数据目录内".to_string());
        }
        Ok(())
    }

    struct ManagedCore {
        child: Child,
        _job: JobGuard,
        generation: u64,
    }

    struct ServiceState {
        owner_sid: String,
        owner_profile_root: Option<PathBuf>,
        core_exe: PathBuf,
        listen_port: u16,
        lifecycle: Mutex<()>,
        verified_core: Mutex<Option<CoreMetaStamp>>,
        managed: Mutex<Option<ManagedCore>>,
        generation: Mutex<u64>,
        active_clients: Arc<AtomicUsize>,
        shutdown: AtomicBool,
    }

    impl ServiceState {
        fn stop_core_locked(&self) {
            let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut mc) = guard.take() {
                let _ = mc.child.kill();
                let _ = mc.child.wait();
                orbsi_core::win_net::flush_windows_dns_cache();
            }
        }

        fn stop_core(&self) {
            let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
            self.stop_core_locked();
        }

        fn stop_core_if_generation(&self, gen_id: u64) {
            let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
            let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
            if guard.as_ref().is_some_and(|mc| mc.generation == gen_id) {
                if let Some(mut mc) = guard.take() {
                    let _ = mc.child.kill();
                    let _ = mc.child.wait();
                    orbsi_core::win_net::flush_windows_dns_cache();
                }
            }
        }

        fn start_core(
            self: &Arc<Self>,
            req: &HelperStartRequest,
            peer_pid: u32,
        ) -> Result<u32, String> {
            let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
            if req.client_pid == 0 || req.client_pid != peer_pid {
                return Err("调用方进程身份校验失败".to_string());
            }
            if !security::is_valid_windows_sid(&self.owner_sid) {
                return Err("服务所有者 SID 未配置或无效".to_string());
            }
            let profile_root = self
                .owner_profile_root
                .as_ref()
                .ok_or_else(|| "无法解析服务所有者的用户目录，拒绝启动".to_string())?;

            // Stop any prior instance before validating paths to avoid TOCTOU windows.
            self.stop_core_locked();

            let allowed = profile_root.join("AppData").join("Local").join("Orbsi");
            let allowed_canon = strict_canonical_lower(&allowed)
                .map_err(|e| format!("无法解析允许的 Orbsi 数据目录: {e}"))?;

            let home_raw = PathBuf::from(&req.home_dir);
            let cfg_raw = PathBuf::from(&req.config_path);
            if is_reparse_point(&home_raw)? || is_reparse_point(&cfg_raw)? {
                return Err("运行目录或配置文件不允许为符号链接或挂载点".to_string());
            }
            let home_canon_real = fs::canonicalize(&home_raw)
                .map_err(|e| format!("无法解析运行目录: {e}"))?;
            let cfg_canon_real = fs::canonicalize(&cfg_raw)
                .map_err(|e| format!("无法解析运行配置文件: {e}"))?;
            if !home_canon_real.is_dir() {
                return Err("运行目录必须是普通目录".to_string());
            }
            if !cfg_canon_real.is_file() {
                return Err("运行配置文件必须是普通文件".to_string());
            }

            let home_norm = canonical_lower_from(&home_canon_real);
            let cfg_norm = canonical_lower_from(&cfg_canon_real);
            security::validate_contained_paths(&allowed_canon, &home_norm, &cfg_norm)?;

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
                if !actual_sha.eq_ignore_ascii_case(WINDOWS_MIHOMO_SHA256) {
                    return Err("Mihomo 内核 SHA-256 校验不匹配，拒绝启动".to_string());
                }
                if let Some(s) = stamp {
                    *self.verified_core.lock().unwrap_or_else(|e| e.into_inner()) = Some(s);
                }
            }

            let log_path = home_canon_real.join("mihomo.log");
            let log_file = OpenOptions::new()
                .create(true)
                .append(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&log_path)
                .map_err(|e| format!("无法打开日志文件: {e}"))?;
            verify_opened_log_handle(&log_file, &allowed_canon)?;
            let log_err = log_file
                .try_clone()
                .map_err(|e| format!("复制日志句柄失败: {e}"))?;

            let mut child = Command::new(&self.core_exe)
                .arg("-d")
                .arg(&home_canon_real)
                .arg("-f")
                .arg(&cfg_canon_real)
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
            let job = match create_kill_on_close_job(&child) {
                Some(j) => j,
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("无法绑定 Mihomo 进程到 Job Object".to_string());
                }
            };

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

            // Watch caller client_pid: if Orbsi crashes or already exited, immediately stop Mihomo!
            let st = Arc::clone(self);
            let client_pid = req.client_pid;
            thread::spawn(move || {
                unsafe {
                    let h = OpenProcess(SYNCHRONIZE, 0, client_pid);
                    if !h.is_null() {
                        WaitForSingleObject(h, INFINITE);
                        CloseHandle(h);
                    }
                    st.stop_core_if_generation(gen_id);
                }
            });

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
            run_server_loop(sid, core, None);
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

        run_server_loop(owner_sid, core_exe, Some(handle));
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
                    // Wake blocking TcpListener::accept() immediately; main loop stops core cleanly.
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

    fn run_server_loop(
        owner_sid: String,
        core_exe: PathBuf,
        status_handle: Option<SERVICE_STATUS_HANDLE>,
    ) {
        if !security::is_valid_windows_sid(&owner_sid) {
            return;
        }
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(_) => return,
        };
        let port = match listener.local_addr() {
            Ok(a) => a.port(),
            Err(_) => return,
        };
        if publish_runtime_port_reg(port).is_err() {
            return;
        }

        let owner_profile_root = lookup_profile_root_for_sid(&owner_sid);
        let state = Arc::new(ServiceState {
            owner_sid,
            owner_profile_root,
            core_exe,
            listen_port: port,
            lifecycle: Mutex::new(()),
            verified_core: Mutex::new(None),
            managed: Mutex::new(None),
            generation: Mutex::new(0),
            active_clients: Arc::new(AtomicUsize::new(0)),
            shutdown: AtomicBool::new(false),
        });
        let _ = GLOBAL_STATE.set(Arc::clone(&state));
        if let Some(handle) = status_handle {
            report_status(handle, SERVICE_RUNNING, 0, 0);
        }

        // Blocking kernel accept: 0 wakeups/sec at idle, woken instantly via loopback poke on stop.
        while !state.shutdown.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, peer_addr)) => {
                    if state.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let Some(slot) =
                        ClientSlotGuard::try_acquire(&state.active_clients, MAX_CONCURRENT_CLIENTS)
                    else {
                        write_json_response(
                            &mut stream,
                            "503 Service Unavailable",
                            r#"{"ok":false,"error":"too many concurrent requests"}"#,
                        );
                        continue;
                    };
                    let st = Arc::clone(&state);
                    thread::spawn(move || {
                        let _slot = slot;
                        handle_client(st, stream, peer_addr);
                    });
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

        // Fail-closed SID + PID verification against local TCP table
        let Some((peer_sid, peer_pid)) =
            peer_sid_and_pid_for_loopback_port(peer_addr.port(), state.listen_port)
        else {
            write_json_response(
                &mut stream,
                "403 Forbidden",
                r#"{"ok":false,"error":"forbidden: unable to verify peer credentials"}"#,
            );
            return;
        };
        if !security::is_valid_windows_sid(&state.owner_sid)
            || !peer_sid.eq_ignore_ascii_case(&state.owner_sid)
        {
            write_json_response(
                &mut stream,
                "403 Forbidden",
                r#"{"ok":false,"error":"forbidden: peer SID mismatch"}"#,
            );
            return;
        }

        let mut reader = BufReader::new(match stream.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        });

        let head = match security::parse_http_request_head(&mut reader) {
            Ok(h) => h,
            Err(e) => {
                let err_json = format!(r#"{{"ok":false,"error":"{}"}}"#, e.message());
                write_json_response(&mut stream, e.status(), &err_json);
                return;
            }
        };

        let mut body = vec![0u8; head.content_length];
        if head.content_length > 0 && reader.read_exact(&mut body).is_err() {
            write_json_response(&mut stream, "400 Bad Request", r#"{"ok":false}"#);
            return;
        }

        match (head.method.as_str(), head.path.as_str()) {
            ("GET", "/ping") => {
                let (running, pid, reaped) = {
                    let mut guard = state.managed.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(mc) = guard.as_mut() {
                        if mc.child.try_wait().ok().flatten().is_none() {
                            (true, Some(mc.child.id()), false)
                        } else {
                            *guard = None;
                            (false, None, true)
                        }
                    } else {
                        (false, None, false)
                    }
                };
                if reaped {
                    orbsi_core::win_net::flush_windows_dns_cache();
                }
                let resp = HelperPingResponse {
                    version: HELPER_PROTOCOL_VERSION,
                    service: HELPER_SERVICE_NAME.to_string(),
                    core_running: running,
                    core_pid: pid,
                    helper_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    core_sha256: Some(WINDOWS_MIHOMO_SHA256.to_string()),
                };
                let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                write_json_response(&mut stream, "200 OK", &json);
            }
            ("POST", "/start") => {
                if !security::is_json_content_type(head.content_type.as_deref()) {
                    write_json_response(
                        &mut stream,
                        "415 Unsupported Media Type",
                        r#"{"ok":false,"error":"expected application/json"}"#,
                    );
                    return;
                }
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
        if !security::is_valid_windows_sid(owner_sid) {
            return Err("无效的用户 SID 参数".to_string());
        }
        let install_dir = install_root_dir();
        fs::create_dir_all(&install_dir)
            .map_err(|e| format!("创建安装目录 {} 失败: {e}", install_dir.display()))?;

        // Copy core into trusted admin-owned install_dir first, then verify SHA-256 against
        // compiled-in pin before replacing `mihomo.exe` (eliminates TOCTOU on `core_src`).
        let dst_helper = install_dir.join("orbsi-helper.exe");
        let dst_core = install_dir.join("mihomo.exe");
        let tmp_core = install_dir.join(format!("mihomo.exe.next.{}", std::process::id()));
        let _ = fs::remove_file(&tmp_core);
        fs::copy(core_src, &tmp_core)
            .map_err(|e| format!("复制待校验 Mihomo 内核失败: {e}"))?;
        let core_sha = sha256_file(&tmp_core);
        match core_sha {
            Ok(hex) if hex.eq_ignore_ascii_case(WINDOWS_MIHOMO_SHA256) => {}
            Ok(_) => {
                let _ = fs::remove_file(&tmp_core);
                return Err("Mihomo 内核 SHA-256 校验失败，拒绝安装".to_string());
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_core);
                return Err(e);
            }
        }

        // Stop & remove existing service before replacing binaries
        let _ = stop_and_delete_service();
        thread::sleep(Duration::from_millis(350));

        let self_exe = std::env::current_exe().map_err(|e| format!("定位当前程序失败: {e}"))?;
        if normalize_path(&self_exe) != normalize_path(&dst_helper) {
            fs::copy(&self_exe, &dst_helper)
                .map_err(|e| format!("复制服务程序失败: {e}"))?;
        }
        let _ = fs::remove_file(&dst_core);
        fs::rename(&tmp_core, &dst_core).map_err(|e| {
            let _ = fs::remove_file(&tmp_core);
            format!("部署 Mihomo 内核失败: {e}")
        })?;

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

    fn peer_sid_and_pid_for_loopback_port(client_port: u16, listen_port: u16) -> Option<(String, u32)> {
        let pid = find_loopback_peer_pid(client_port, listen_port)?;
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
            Some((sid, pid))
        }
    }

    fn find_loopback_peer_pid(client_port: u16, listen_port: u16) -> Option<u32> {
        let loopback_net = u32::from_ne_bytes([127, 0, 0, 1]);
        let client_port_net = u32::from(client_port.to_be());
        let listen_port_net = u32::from(listen_port.to_be());
        unsafe {
            let mut size: u32 = 0;
            for _ in 0..4 {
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
                if rc == ERROR_INSUFFICIENT_BUFFER {
                    continue;
                }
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
                        && (row.dwLocalPort & 0xFFFF) == client_port_net
                        && (row.dwRemotePort & 0xFFFF) == listen_port_net
                        && row.dwState == MIB_TCP_STATE_ESTAB as u32
                    {
                        return Some(row.dwOwningPid);
                    }
                }
                return None;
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
            let guard = JobGuard(job);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                return None;
            }
            if AssignProcessToJobObject(job, child.as_raw_handle() as _) == 0 {
                return None;
            }
            Some(guard)
        }
    }

    fn install_root_dir() -> PathBuf {
        let mut ptr: *mut u16 = std::ptr::null_mut();
        let pf = unsafe {
            if SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, std::ptr::null_mut(), &mut ptr) == 0
                && !ptr.is_null()
            {
                let mut len = 0usize;
                while *ptr.add(len) != 0 {
                    len += 1;
                }
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
                CoTaskMemFree(ptr as *const _);
                s
            } else {
                r"C:\Program Files".to_string()
            }
        };
        PathBuf::from(pf).join(HELPER_INSTALL_DIR_REL)
    }

    fn default_installed_core_path() -> PathBuf {
        install_root_dir().join("mihomo.exe")
    }

    fn canonical_lower_from(canon: &Path) -> PathBuf {
        PathBuf::from(
            canon
                .to_string_lossy()
                .to_lowercase()
                .trim_start_matches(r"\\?\")
                .to_string(),
        )
    }

    fn strict_canonical_lower(p: &Path) -> Result<PathBuf, std::io::Error> {
        let c = fs::canonicalize(p)?;
        Ok(canonical_lower_from(&c))
    }

    fn normalize_path(p: &Path) -> String {
        fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .to_lowercase()
            .trim_start_matches(r"\\?\")
            .to_string()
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
    use crate::security::{self, ClientSlotGuard, MAX_CONCURRENT_CLIENTS};
    use orbsi_core::core_binary::{sha256_file, MACOS_MIHOMO_SHA256};
    use orbsi_core::helper_proto::{
        HelperPingResponse, HelperStartRequest, HelperStartResponse, HelperStopResponse,
        HELPER_PROTOCOL_VERSION, MACOS_HELPER_INSTALL_DIR, MACOS_HELPER_LABEL,
        MACOS_HELPER_PLIST_PATH, MACOS_HELPER_SOCKET_PATH,
    };
    use std::ffi::{CStr, CString};
    use std::fs::{self, File};
    use std::io::{BufReader, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::CommandExt;
    use std::path::{Component, Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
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
        lifecycle: Mutex<()>,
        verified_core: Mutex<Option<CoreMetaStamp>>,
        managed: Mutex<Option<ManagedCore>>,
        generation: AtomicU64,
        active_clients: Arc<AtomicUsize>,
        is_root: bool,
    }

    impl ServiceState {
        fn current_generation(&self) -> u64 {
            self.generation.load(Ordering::Acquire)
        }

        fn cleanup_stopped_home(&self, home_dir: &Path) {
            if self.is_root {
                flush_macos_dns_cache();
                if let Ok(allowed_canon) = fs::canonicalize(&self.allowed_root) {
                    restore_runtime_ownership(
                        &allowed_canon,
                        home_dir,
                        self.owner_uid,
                        self.owner_gid,
                    );
                }
            }
        }

        fn stop_core_locked(&self) {
            let taken = {
                let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            if let Some(mc) = taken {
                terminate_child_gracefully(mc.child);
                self.cleanup_stopped_home(&mc.home_dir);
            }
        }

        fn stop_core(&self) {
            let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
            self.stop_core_locked();
        }

        fn stop_core_if_generation(&self, gen_id: u64) {
            let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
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
                self.cleanup_stopped_home(&mc.home_dir);
            }
        }

        fn start_core(
            self: &Arc<Self>,
            req: &HelperStartRequest,
            peer_pid: u32,
        ) -> Result<u32, String> {
            let _op = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
            if req.client_pid == 0 || req.client_pid != peer_pid {
                return Err("调用方进程身份校验失败".to_string());
            }

            // Stop any prior instance BEFORE validating paths to eliminate the multi-second TOCTOU window.
            self.stop_core_locked();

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

            security::validate_contained_paths(&allowed_canon, &home_canon, &cfg_canon)?;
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

            // Walk every directory segment under `allowed_canon` with O_NOFOLLOW, then open `mihomo.log`
            // via openat(O_NOFOLLOW) and reject hardlinks (`st_nlink > 1`).
            let home_dirfd = open_dir_nofollow_within(&allowed_canon, &home_canon)?;
            let log_file = open_safe_log_in_dir(home_dirfd.as_raw_fd())?;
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
            if owner_uid == 0 || owner_gid == 0 || allowed_root.is_empty() || core.is_empty() {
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
            let Some(allowed_root) = flag_value(&args, "--allowed-root")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
            else {
                eprintln!("Missing required --allowed-root argument");
                return 2;
            };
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

        let is_root = unsafe { libc::geteuid() == 0 };
        if is_root {
            security::validate_macos_install_params(owner_uid, owner_gid, &allowed_root)?;
        }

        // Restrict umask around bind so the Unix socket is never briefly world-accessible.
        let old_umask = unsafe { libc::umask(0o177) };
        let bind_res = UnixListener::bind(&socket_path);
        unsafe { libc::umask(old_umask) };
        let listener = bind_res.map_err(|e| format!("绑定 Unix socket 失败: {e}"))?;
        if is_root {
            let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660));
            lchown_path(&socket_path, 0, owner_gid);
        } else {
            let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
        }
        let bound_sock_id = fs::symlink_metadata(&socket_path)
            .ok()
            .map(|m| (m.dev(), m.ino()));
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
            lifecycle: Mutex::new(()),
            verified_core: Mutex::new(None),
            managed: Mutex::new(None),
            generation: AtomicU64::new(0),
            active_clients: Arc::new(AtomicUsize::new(0)),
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
                    Ok((mut stream, _)) => {
                        let Some(slot) = ClientSlotGuard::try_acquire(
                            &state.active_clients,
                            MAX_CONCURRENT_CLIENTS,
                        ) else {
                            write_json_response(
                                &mut stream,
                                "503 Service Unavailable",
                                r#"{"ok":false,"error":"too many concurrent requests"}"#,
                            );
                            continue;
                        };
                        let st = Arc::clone(&state);
                        thread::spawn(move || {
                            let _slot = slot;
                            handle_client(st, stream);
                        });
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
        if let Some((dev, ino)) = bound_sock_id {
            if let Ok(cur) = fs::symlink_metadata(&socket_path) {
                if cur.dev() == dev && cur.ino() == ino {
                    let _ = fs::remove_file(&socket_path);
                }
            }
        }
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

        let head = match security::parse_http_request_head(&mut reader) {
            Ok(h) => h,
            Err(e) => {
                let err_json = format!(r#"{{"ok":false,"error":"{}"}}"#, e.message());
                write_json_response(&mut stream, e.status(), &err_json);
                return;
            }
        };

        let mut body = vec![0u8; head.content_length];
        if head.content_length > 0 && reader.read_exact(&mut body).is_err() {
            write_json_response(&mut stream, "400 Bad Request", r#"{"ok":false}"#);
            return;
        }

        match (head.method.as_str(), head.path.as_str()) {
            ("GET", "/ping") => {
                let (running, pid, reaped_home) = {
                    let mut guard = state.managed.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(mc) = guard.as_mut() {
                        if mc.child.try_wait().ok().flatten().is_none() {
                            (true, Some(mc.child.id()), None)
                        } else {
                            let dead = guard.take();
                            (false, None, dead.map(|d| d.home_dir))
                        }
                    } else {
                        (false, None, None)
                    }
                };
                if let Some(home) = reaped_home {
                    let _op = state.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
                    state.cleanup_stopped_home(&home);
                }
                let resp = HelperPingResponse {
                    version: HELPER_PROTOCOL_VERSION,
                    service: MACOS_HELPER_LABEL.to_string(),
                    core_running: running,
                    core_pid: pid,
                    helper_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    core_sha256: Some(MACOS_MIHOMO_SHA256.to_string()),
                };
                let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                write_json_response(&mut stream, "200 OK", &json);
            }
            ("POST", "/start") => {
                if !security::is_json_content_type(head.content_type.as_deref()) {
                    write_json_response(
                        &mut stream,
                        "415 Unsupported Media Type",
                        r#"{"ok":false,"error":"expected application/json"}"#,
                    );
                    return;
                }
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

    fn open_dir_nofollow_within(allowed_canon: &Path, target: &Path) -> Result<OwnedFd, String> {
        let rel = target
            .strip_prefix(allowed_canon)
            .map_err(|_| "配置路径不在允许的 Orbsi 用户数据目录内".to_string())?;
        let root_c = CString::new(allowed_canon.as_os_str().as_bytes())
            .map_err(|_| "无效的允许目录路径".to_string())?;
        let mut dir_fd = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dir_fd < 0 {
            return Err(format!(
                "无法打开允许的数据目录: {}",
                std::io::Error::last_os_error()
            ));
        }
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                unsafe { libc::close(dir_fd) };
                return Err("运行目录路径包含非法组件".to_string());
            };
            let Ok(seg_c) = CString::new(seg.as_bytes()) else {
                unsafe { libc::close(dir_fd) };
                return Err("运行目录路径包含无效字符".to_string());
            };
            let next_fd = unsafe {
                libc::openat(
                    dir_fd,
                    seg_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            unsafe { libc::close(dir_fd) };
            if next_fd < 0 {
                return Err(format!(
                    "无法安全打开运行目录（拒绝符号链接）: {}",
                    std::io::Error::last_os_error()
                ));
            }
            dir_fd = next_fd;
        }
        Ok(unsafe { OwnedFd::from_raw_fd(dir_fd) })
    }

    fn open_safe_log_in_dir(home_dirfd: RawFd) -> Result<File, String> {
        let log_name = CString::new("mihomo.log").unwrap();
        let fd = unsafe {
            libc::openat(
                home_dirfd,
                log_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(format!(
                "无法打开内核日志文件: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            unsafe { libc::close(fd) };
            return Err("无法校验内核日志文件元数据".to_string());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_nlink > 1 {
            unsafe { libc::close(fd) };
            return Err("内核日志文件不允许为符号链接或硬链接".to_string());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Safely transfers ownership of a regular, single-link, root-owned file inside `dirfd`
    /// using `openat(..., O_NOFOLLOW)` + `fstat` + `fchown`. Immune to symlink swaps and hardlink LPE.
    fn safe_fchown_regular_child(
        dirfd: RawFd,
        name: &CStr,
        uid: u32,
        gid: u32,
        require_root_owner: bool,
    ) -> bool {
        let fd = unsafe {
            libc::openat(
                dirfd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return false;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let ok = unsafe { libc::fstat(fd, &mut st) } == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && st.st_nlink == 1
            && (!require_root_owner || st.st_uid == 0);
        if ok {
            unsafe {
                let _ = libc::fchown(fd, uid, gid);
            }
        }
        unsafe { libc::close(fd) };
        ok
    }

    fn restore_runtime_ownership(allowed_canon: &Path, home_dir: &Path, uid: u32, gid: u32) {
        let Ok(home_dirfd) = open_dir_nofollow_within(allowed_canon, home_dir) else {
            return;
        };

        let ruleset_name = CString::new("ruleset").unwrap();
        let rs_fd = unsafe {
            libc::openat(
                home_dirfd.as_raw_fd(),
                ruleset_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if rs_fd >= 0 {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(rs_fd, &mut st) } == 0
                && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                && st.st_uid == 0
            {
                unsafe {
                    let _ = libc::fchown(rs_fd, uid, gid);
                }
            }
            let dirp = unsafe { libc::fdopendir(rs_fd) };
            if !dirp.is_null() {
                loop {
                    let entry = unsafe { libc::readdir(dirp) };
                    if entry.is_null() {
                        break;
                    }
                    let cname = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
                    let bytes = cname.to_bytes();
                    if bytes == b"." || bytes == b".." {
                        continue;
                    }
                    safe_fchown_regular_child(rs_fd, cname, uid, gid, true);
                }
                unsafe { libc::closedir(dirp) };
            } else {
                unsafe { libc::close(rs_fd) };
            }
        }

        for name in ["mihomo.log", "cache.db"] {
            if let Ok(cname) = CString::new(name) {
                safe_fchown_regular_child(home_dirfd.as_raw_fd(), &cname, uid, gid, true);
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
        security::validate_macos_install_params(owner_uid, owner_gid, allowed_root)?;
        let allowed_canon = fs::canonicalize(allowed_root)
            .map_err(|e| format!("无法解析用户数据目录: {e}"))?;

        let install_dir = Path::new(MACOS_HELPER_INSTALL_DIR);
        fs::create_dir_all(install_dir).map_err(|e| format!("创建服务目录失败: {e}"))?;
        let _ = fs::set_permissions(install_dir, fs::Permissions::from_mode(0o755));
        lchown_path(install_dir, 0, 0);

        let dst_helper = install_dir.join("orbsi-helper");
        let dst_core = install_dir.join("mihomo");

        // Stop any existing daemon cleanly and wait briefly for launchd teardown before bootstrapping.
        let service_target = format!("system/{MACOS_HELPER_LABEL}");
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &service_target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        for _ in 0..20 {
            let still_loaded = Command::new("/bin/launchctl")
                .args(["print", &service_target])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !still_loaded {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }

        let self_exe = std::env::current_exe().map_err(|e| format!("定位服务程序失败: {e}"))?;
        atomic_install_binary(&self_exe, &dst_helper, None)?;
        // Copy core into root-owned 0700 temp file first, verify SHA-256 on that file, then rename.
        atomic_install_binary(core_src, &dst_core, Some(MACOS_MIHOMO_SHA256))?;

        let plist = security::render_launchd_plist(
            MACOS_HELPER_LABEL,
            install_dir,
            MACOS_HELPER_SOCKET_PATH,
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
            .args(["enable", &service_target])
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
            .args(["kickstart", "-k", &service_target])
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

    fn atomic_install_binary(
        src: &Path,
        dst: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<(), String> {
        if fs::canonicalize(src).ok() == fs::canonicalize(dst).ok() {
            if let Some(expected) = expected_sha256 {
                let actual = sha256_file(dst)?;
                if !actual.eq_ignore_ascii_case(expected) {
                    return Err("Mihomo 内核 SHA-256 校验失败，拒绝安装".to_string());
                }
            }
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o755));
            lchown_path(dst, 0, 0);
            return Ok(());
        }
        let tmp = dst.with_extension(format!("next.{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let tmp_c = CString::new(tmp.as_os_str().as_bytes())
            .map_err(|_| "无效的临时目标路径".to_string())?;
        let raw_fd = unsafe {
            libc::open(
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o700 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            return Err(format!(
                "创建临时安装文件失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut dst_file = unsafe { File::from_raw_fd(raw_fd) };
        let mut src_file = File::open(src).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("打开源文件失败: {e}")
        })?;
        if let Err(e) = std::io::copy(&mut src_file, &mut dst_file) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("复制 {} 失败: {e}", dst.display()));
        }
        let _ = dst_file.sync_all();
        drop(dst_file);

        if let Some(expected) = expected_sha256 {
            match sha256_file(&tmp) {
                Ok(actual) if actual.eq_ignore_ascii_case(expected) => {}
                Ok(_) => {
                    let _ = fs::remove_file(&tmp);
                    return Err("Mihomo 内核 SHA-256 校验失败，拒绝安装".to_string());
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
            }
        }
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
        lchown_path(&tmp, 0, 0);
        fs::rename(&tmp, dst).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("安装 {} 失败: {e}", dst.display())
        })?;
        Ok(())
    }

    #[cfg(test)]
    mod mac_security_tests {
        use super::*;
        use std::os::unix::fs::symlink;

        #[test]
        fn open_dir_nofollow_and_safe_log_block_symlinks_and_hardlinks() {
            let base = std::env::temp_dir().join(format!("orbsi_helper_sec_{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let allowed = base.join("allowed");
            let runtime = allowed.join("runtime");
            let outside = base.join("outside");
            fs::create_dir_all(&runtime).unwrap();
            fs::create_dir_all(&outside).unwrap();

            let allowed_canon = fs::canonicalize(&allowed).unwrap();
            let runtime_canon = fs::canonicalize(&runtime).unwrap();
            let dirfd = open_dir_nofollow_within(&allowed_canon, &runtime_canon).unwrap();

            // Regular log file passes
            let log = open_safe_log_in_dir(dirfd.as_raw_fd()).unwrap();
            drop(log);
            fs::remove_file(runtime.join("mihomo.log")).unwrap();

            // Symlink log file is rejected
            let target = outside.join("victim.txt");
            fs::write(&target, b"root-secret").unwrap();
            symlink(&target, runtime.join("mihomo.log")).unwrap();
            assert!(
                open_safe_log_in_dir(dirfd.as_raw_fd()).is_err(),
                "symlink mihomo.log must be rejected"
            );
            fs::remove_file(runtime.join("mihomo.log")).unwrap();

            // Hardlink log file (st_nlink == 2) is rejected for both log open and fchown!
            fs::hard_link(&target, runtime.join("mihomo.log")).unwrap();
            assert!(
                open_safe_log_in_dir(dirfd.as_raw_fd()).is_err(),
                "hardlink mihomo.log must be rejected"
            );
            let cname = CString::new("mihomo.log").unwrap();
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            assert!(
                !safe_fchown_regular_child(dirfd.as_raw_fd(), &cname, uid, gid, false),
                "hardlink (st_nlink > 1) must NEVER be chowned"
            );

            // Symlinked intermediate directory inside allowed_root is rejected
            let sym_dir = allowed_canon.join("sym_runtime");
            symlink(&outside, &sym_dir).unwrap();
            assert!(
                open_dir_nofollow_within(&allowed_canon, &sym_dir).is_err(),
                "symlinked directory must be rejected"
            );

            let _ = fs::remove_dir_all(&base);
        }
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
