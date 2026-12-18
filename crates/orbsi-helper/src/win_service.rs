use crate::security::{self, ClientSlotGuard, MAX_CONCURRENT_CLIENTS};
use orbsi_core::core_binary::{sha256_file, WINDOWS_MIHOMO_SHA256};
use orbsi_core::helper_proto::{
    HelperPingResponse, HelperStartRequest, HelperStartResponse, HelperStopResponse,
    HELPER_DISPLAY_NAME, HELPER_INSTALL_DIR_REL, HELPER_PROTOCOL_VERSION,
    HELPER_RUNTIME_REG_SUBKEY, HELPER_SERVICE_NAME, WINDOWS_HELPER_PIPE_NAME,
};
use orbsi_core::parser::{validate_helper_runtime_yaml, MAX_SUBSCRIPTION_YAML_BYTES};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING,
    ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, RevertToSelf, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, GetFileInformationByHandle, GetFinalPathNameByHandleW, ReadFile, WriteFile,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_NAME_NORMALIZED,
    INVALID_FILE_ATTRIBUTES, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW, SC_MANAGER_ALL_ACCESS, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, OpenProcess, OpenThreadToken, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const PIPE_IO_TIMEOUT_MS: u32 = 5_000;
const PIPE_BUF_BYTES: u32 = 64 * 1024;
const PIPE_UNLIMITED_INSTANCES_U32: u32 = 255;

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

struct EventHandle(HANDLE);
unsafe impl Send for EventHandle {}
unsafe impl Sync for EventHandle {}

impl EventHandle {
    fn new_manual_reset() -> io::Result<Self> {
        let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(h))
    }

    fn signal(&self) {
        unsafe {
            SetEvent(self.0);
        }
    }
}

impl Drop for EventHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Connected server-side Windows Named Pipe with overlapped timeout-enforced I/O.
struct PipeStream {
    handle: HANDLE,
}
unsafe impl Send for PipeStream {}

impl PipeStream {
    fn raw_handle(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for PipeStream {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            // Never call blocking FlushFileBuffers here (unresponsive clients would pin all 16
            // server slots indefinitely) and avoid DisconnectNamedPipe so fast legitimate clients
            // can still finish draining the buffered JSON response before seeing EOF.
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

impl Read for &PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let ev = EventHandle::new_manual_reset()?;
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
        let wait = unsafe { WaitForSingleObject(ev.0, PIPE_IO_TIMEOUT_MS) };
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
            "named pipe read timed out",
        ))
    }
}

impl Write for &PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let ev = EventHandle::new_manual_reset()?;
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
        let wait = unsafe { WaitForSingleObject(ev.0, PIPE_IO_TIMEOUT_MS) };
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
            "named pipe write timed out",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        // Do not call blocking FlushFileBuffers on Named Pipes; WriteFile already queued the
        // full response into the kernel pipe buffer under PIPE_IO_TIMEOUT_MS.
        Ok(())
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

fn reject_reparse_segment(path: &Path) -> Result<(), String> {
    let wide = to_wide(&path.to_string_lossy());
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(format!("无法访问路径 {}", path.display()));
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "路径包含不允许的符号链接或挂载点: {}",
            path.display()
        ));
    }
    Ok(())
}

fn strip_prefix_case_insensitive(anchor: &Path, target: &Path) -> Option<PathBuf> {
    let a_comps: Vec<_> = anchor.components().collect();
    let t_comps: Vec<_> = target.components().collect();
    if t_comps.len() < a_comps.len() {
        return None;
    }
    for (a, t) in a_comps.iter().zip(t_comps.iter()) {
        if !a
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&t.as_os_str().to_string_lossy())
        {
            return None;
        }
    }
    let mut rel = PathBuf::new();
    for comp in &t_comps[a_comps.len()..] {
        rel.push(comp.as_os_str());
    }
    Some(rel)
}

/// Walks every directory/file segment from `anchor` (inclusive) down through `target`, rejecting
/// `..` traversal and any NTFS symlink / junction (`FILE_ATTRIBUTE_REPARSE_POINT`) BEFORE
/// canonicalization so swapping `%LOCALAPPDATA%\Orbsi` to a junction cannot bypass containment.
fn reject_reparse_chain(anchor: &Path, target: &Path) -> Result<(), String> {
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("路径包含非法目录跳转".to_string());
    }
    reject_reparse_segment(anchor)?;
    let rel = strip_prefix_case_insensitive(anchor, target)
        .ok_or_else(|| "路径不在允许的 Orbsi 目录范围内".to_string())?;
    let mut cur = anchor.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err("路径包含非法组件".to_string());
        };
        cur.push(seg);
        reject_reparse_segment(&cur)?;
    }
    Ok(())
}

fn verify_opened_file_handle(
    file: &File,
    allowed_norm: &Path,
    label: &str,
) -> Result<u64, String> {
    let handle: HANDLE = file.as_raw_handle();
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(format!("无法校验{label}句柄信息"));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!("{label}不允许为符号链接或重解析点"));
    }
    if info.nNumberOfLinks > 1 {
        return Err(format!("{label}不允许为硬链接"));
    }
    let mut buf = vec![0u16; 1024];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            FILE_NAME_NORMALIZED,
        )
    };
    if len == 0 || (len as usize) >= buf.len() {
        return Err(format!("无法解析{label}最终路径"));
    }
    let raw = String::from_utf16_lossy(&buf[..len as usize]);
    let final_norm = PathBuf::from(
        raw.to_lowercase()
            .trim_start_matches(r"\\?\")
            .to_string(),
    );
    if !final_norm.starts_with(allowed_norm) {
        return Err(format!("{label}最终路径不在允许的 Orbsi 用户数据目录内"));
    }
    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    Ok(size)
}

fn write_staged_config_win(dst: &Path, yaml: &str) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("无法创建暂存配置目录: {e}"))?;
    }
    let tmp = dst.with_extension(format!("yaml.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&tmp)
        .map_err(|e| format!("无法创建暂存配置文件: {e}"))?;
    if let Err(e) = f.write_all(yaml.as_bytes()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("写入暂存配置文件失败: {e}"));
    }
    drop(f);
    let _ = fs::remove_file(dst);
    fs::rename(&tmp, dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("部署暂存配置文件失败: {e}")
    })
}

struct ManagedCore {
    child: Child,
    _job: JobGuard,
    generation: u64,
}

struct ServiceState {
    owner_sid: String,
    owner_profile_root: Option<PathBuf>,
    allowed_root_override: Option<PathBuf>,
    core_exe: PathBuf,
    staged_config: PathBuf,
    lifecycle: Mutex<()>,
    verified_core: Mutex<Option<CoreMetaStamp>>,
    managed: Mutex<Option<ManagedCore>>,
    generation: AtomicU64,
    active_clients: Arc<AtomicUsize>,
    shutdown: AtomicBool,
    shutdown_event: EventHandle,
}

impl ServiceState {
    fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn stop_core_locked(&self) {
        let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut mc) = guard.take() {
            let _ = mc.child.kill();
            let _ = mc.child.wait();
            let _ = fs::remove_file(&self.staged_config);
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
        if guard.as_ref().is_some_and(|mc| mc.generation == gen_id)
            && let Some(mut mc) = guard.take()
        {
            let _ = mc.child.kill();
            let _ = mc.child.wait();
            let _ = fs::remove_file(&self.staged_config);
            orbsi_core::win_net::flush_windows_dns_cache();
        }
    }

    fn resolve_allowed_root(&self) -> Result<PathBuf, String> {
        if let Some(ref custom) = self.allowed_root_override {
            reject_reparse_segment(custom)?;
            return Ok(custom.clone());
        }
        let profile_root = self
            .owner_profile_root
            .as_ref()
            .ok_or_else(|| "无法解析服务所有者的用户目录，拒绝启动".to_string())?;
        let allowed = profile_root.join("AppData").join("Local").join("Orbsi");
        // Verify every user-writable ancestor segment from profile_root -> AppData -> Local -> Orbsi
        // BEFORE canonicalization so a junction on `Orbsi` or `Local` can never bypass containment.
        reject_reparse_chain(profile_root, &allowed)?;
        Ok(allowed)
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

        // Stop any prior instance before validating paths to avoid TOCTOU windows.
        self.stop_core_locked();

        let allowed = self.resolve_allowed_root()?;
        let home_raw = PathBuf::from(&req.home_dir);
        let cfg_raw = PathBuf::from(&req.config_path);
        // Reject any NTFS symlink/junction along every segment inside `allowed` BEFORE canonicalize!
        reject_reparse_chain(&allowed, &home_raw)?;
        reject_reparse_chain(&allowed, &cfg_raw)?;

        let allowed_canon = strict_canonical_lower(&allowed)
            .map_err(|e| format!("无法解析允许的 Orbsi 数据目录: {e}"))?;
        let home_canon_real =
            fs::canonicalize(&home_raw).map_err(|e| format!("无法解析运行目录: {e}"))?;
        let cfg_canon_real =
            fs::canonicalize(&cfg_raw).map_err(|e| format!("无法解析运行配置文件: {e}"))?;
        if !home_canon_real.is_dir() {
            return Err("运行目录必须是普通目录".to_string());
        }
        if !cfg_canon_real.is_file() {
            return Err("运行配置文件必须是普通文件".to_string());
        }

        let home_norm = canonical_lower_from(&home_canon_real);
        let cfg_norm = canonical_lower_from(&cfg_canon_real);
        security::validate_contained_paths(&allowed_canon, &home_norm, &cfg_norm)?;

        // Open, handle-verify, YAML-allowlist-validate, and stage `config.yaml` into a helper-owned
        // file so an unprivileged process cannot TOCTOU-swap or inject dangerous Mihomo config.
        let cfg_file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&cfg_canon_real)
            .map_err(|e| format!("无法打开运行配置文件: {e}"))?;
        let cfg_size = verify_opened_file_handle(&cfg_file, &allowed_canon, "运行配置文件")?;
        if cfg_size > MAX_SUBSCRIPTION_YAML_BYTES as u64 {
            return Err("运行配置文件超过 16 MiB 安全上限".to_string());
        }
        let mut cfg_buf = Vec::with_capacity((cfg_size as usize).min(256 * 1024));
        cfg_file
            .take(MAX_SUBSCRIPTION_YAML_BYTES as u64 + 1)
            .read_to_end(&mut cfg_buf)
            .map_err(|e| format!("读取运行配置文件失败: {e}"))?;
        if cfg_buf.len() > MAX_SUBSCRIPTION_YAML_BYTES {
            return Err("运行配置文件超过 16 MiB 安全上限".to_string());
        }
        let cfg_yaml = String::from_utf8(cfg_buf)
            .map_err(|_| "运行配置文件不是有效 UTF-8 编码".to_string())?;
        validate_helper_runtime_yaml(&cfg_yaml)?;
        write_staged_config_win(&self.staged_config, &cfg_yaml)?;

        if !self.core_exe.is_file() {
            let _ = fs::remove_file(&self.staged_config);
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
                let _ = fs::remove_file(&self.staged_config);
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
        verify_opened_file_handle(&log_file, &allowed_canon, "日志文件")?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("复制日志句柄失败: {e}"))?;

        let mut child = Command::new(&self.core_exe)
            .arg("-d")
            .arg(&home_canon_real)
            .arg("-f")
            .arg(&self.staged_config)
            // Cap Go GC heap so mihomo.exe stays ~35-70 MB even with 140k+ rulesets
            .env("GOMEMLIMIT", "160MiB")
            .env("GOGC", "40")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| {
                let _ = fs::remove_file(&self.staged_config);
                format!("启动 Mihomo 失败: {e}")
            })?;

        let pid = child.id();
        let job = match create_kill_on_close_job(&child) {
            Some(j) => j,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&self.staged_config);
                return Err("无法绑定 Mihomo 进程到 Job Object".to_string());
            }
        };

        let gen_id = self.generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);

        {
            let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(ManagedCore {
                child,
                _job: job,
                generation: gen_id,
            });
        }

        // Watch caller client_pid with bounded wait intervals so stopping or reconnecting
        // never leaks OS threads or process handles across the GUI's lifetime.
        let st = Arc::clone(self);
        let client_pid = req.client_pid;
        thread::spawn(move || unsafe {
            let h = OpenProcess(SYNCHRONIZE, 0, client_pid);
            if h.is_null() {
                st.stop_core_if_generation(gen_id);
                return;
            }
            loop {
                if st.shutdown.load(Ordering::SeqCst) || st.current_generation() != gen_id {
                    break;
                }
                let wait = WaitForSingleObject(h, 2_000);
                if wait == WAIT_OBJECT_0 {
                    st.stop_core_if_generation(gen_id);
                    break;
                }
                if wait != WAIT_TIMEOUT {
                    break;
                }
            }
            CloseHandle(h);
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
        let pipe_name = flag_value(&args, "--pipe")
            .unwrap_or_else(|| WINDOWS_HELPER_PIPE_NAME.to_string());
        let allowed_root = flag_value(&args, "--allowed-root").map(PathBuf::from);
        let core = flag_value(&args, "--core")
            .map(PathBuf::from)
            .unwrap_or_else(default_installed_core_path);
        run_server_loop(sid, core, pipe_name, allowed_root, true, None);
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

    run_server_loop(
        owner_sid,
        core_exe,
        WINDOWS_HELPER_PIPE_NAME.to_string(),
        None,
        false,
        Some(handle),
    );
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
                st.shutdown_event.signal();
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
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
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

fn create_pipe_instance(
    pipe_w: &[u16],
    sddl_w: &[u16],
    first_instance: bool,
) -> Result<HANDLE, String> {
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(format!(
            "构建 Named Pipe 安全描述符失败 (Win32 error {})",
            unsafe { GetLastError() }
        ));
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode =
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let max_instances = PIPE_UNLIMITED_INSTANCES_U32;
    let handle = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            open_mode,
            pipe_mode,
            max_instances,
            PIPE_BUF_BYTES,
            PIPE_BUF_BYTES,
            PIPE_IO_TIMEOUT_MS,
            &sa,
        )
    };
    unsafe {
        LocalFree(sd);
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "创建 Named Pipe 失败 (Win32 error {})",
            unsafe { GetLastError() }
        ));
    }
    Ok(handle)
}

fn wait_for_pipe_client(handle: HANDLE, shutdown_event: HANDLE) -> Result<bool, u32> {
    let io_ev = EventHandle::new_manual_reset().map_err(|_| unsafe { GetLastError() })?;
    let mut ov = OVERLAPPED {
        hEvent: io_ev.0,
        ..Default::default()
    };
    let rc = unsafe { ConnectNamedPipe(handle, &mut ov) };
    if rc != 0 {
        return Ok(true);
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_PIPE_CONNECTED {
        return Ok(true);
    }
    if err != ERROR_IO_PENDING {
        return Err(err);
    }
    let handles = [io_ev.0, shutdown_event];
    let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
    if wait == WAIT_OBJECT_0 {
        let mut transferred: u32 = 0;
        if unsafe { GetOverlappedResult(handle, &ov, &mut transferred, 0) } != 0 {
            return Ok(true);
        }
        return Err(unsafe { GetLastError() });
    }
    unsafe {
        CancelIoEx(handle, &ov);
        let mut transferred: u32 = 0;
        GetOverlappedResult(handle, &ov, &mut transferred, 1);
    }
    Ok(false)
}

fn run_server_loop(
    owner_sid: String,
    core_exe: PathBuf,
    pipe_name: String,
    allowed_root_override: Option<PathBuf>,
    console_mode: bool,
    status_handle: Option<SERVICE_STATUS_HANDLE>,
) {
    let Ok(sddl) = security::build_windows_pipe_sddl(&owner_sid, console_mode) else {
        return;
    };
    let Ok(shutdown_event) = EventHandle::new_manual_reset() else {
        return;
    };
    let pipe_w = to_wide(&pipe_name);
    let sddl_w = to_wide(&sddl);

    // First instance MUST carry FILE_FLAG_FIRST_PIPE_INSTANCE so an unprivileged process
    // cannot pre-create the pipe and hijack client requests.
    let mut listening = match create_pipe_instance(&pipe_w, &sddl_w, true) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Named pipe init failed: {e}");
            return;
        }
    };

    if !console_mode {
        clear_runtime_port_reg();
    }

    let owner_profile_root = lookup_profile_root_for_sid(&owner_sid);
    let staged_config = if !console_mode {
        install_root_dir().join("staged-config.yaml")
    } else if let Some(ref custom) = allowed_root_override {
        custom
            .parent()
            .unwrap_or(custom)
            .join(format!("orbsi-staged-{}.yaml", std::process::id()))
    } else {
        std::env::temp_dir().join(format!("orbsi-staged-{}.yaml", std::process::id()))
    };
    let _ = fs::remove_file(&staged_config);
    let state = Arc::new(ServiceState {
        owner_sid,
        owner_profile_root,
        allowed_root_override,
        core_exe,
        staged_config,
        lifecycle: Mutex::new(()),
        verified_core: Mutex::new(None),
        managed: Mutex::new(None),
        generation: AtomicU64::new(0),
        active_clients: Arc::new(AtomicUsize::new(0)),
        shutdown: AtomicBool::new(false),
        shutdown_event,
    });
    let _ = GLOBAL_STATE.set(Arc::clone(&state));
    if let Some(handle) = status_handle {
        report_status(handle, SERVICE_RUNNING, 0, 0);
    }

    // Blocking kernel overlapped accept: 0 wakeups/sec at idle, woken instantly via shutdown_event.
    while !state.shutdown.load(Ordering::SeqCst) {
        match wait_for_pipe_client(listening, state.shutdown_event.0) {
            Ok(true) => {
                if state.shutdown.load(Ordering::SeqCst) {
                    unsafe {
                        DisconnectNamedPipe(listening);
                        CloseHandle(listening);
                    }
                    listening = std::ptr::null_mut();
                    break;
                }
                let connected = PipeStream { handle: listening };
                listening = std::ptr::null_mut();

                // Spawn the next listening instance immediately so concurrent clients never see
                // ERROR_FILE_NOT_FOUND while this connection is handled.
                let next_listener = loop {
                    if state.shutdown.load(Ordering::SeqCst) {
                        break None;
                    }
                    match create_pipe_instance(&pipe_w, &sddl_w, false) {
                        Ok(h) => break Some(h),
                        Err(_) => thread::sleep(Duration::from_millis(50)),
                    }
                };

                let Some(slot) =
                    ClientSlotGuard::try_acquire(&state.active_clients, MAX_CONCURRENT_CLIENTS)
                else {
                    write_json_response(
                        &connected,
                        "503 Service Unavailable",
                        r#"{"ok":false,"error":"too many concurrent requests"}"#,
                    );
                    drop(connected);
                    if let Some(h) = next_listener {
                        listening = h;
                        continue;
                    }
                    break;
                };

                let st = Arc::clone(&state);
                thread::spawn(move || {
                    let _slot = slot;
                    handle_client(st, connected);
                });

                match next_listener {
                    Some(h) => listening = h,
                    None => break,
                }
            }
            Ok(false) => {
                unsafe {
                    CloseHandle(listening);
                }
                listening = std::ptr::null_mut();
                break;
            }
            Err(_) => {
                unsafe {
                    DisconnectNamedPipe(listening);
                    CloseHandle(listening);
                }
                listening = std::ptr::null_mut();
                if state.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(120));
                match create_pipe_instance(&pipe_w, &sddl_w, false) {
                    Ok(h) => listening = h,
                    Err(_) => break,
                }
            }
        }
    }

    if !listening.is_null() && listening != INVALID_HANDLE_VALUE {
        unsafe {
            CloseHandle(listening);
        }
    }
    state.stop_core();
    if !console_mode {
        clear_runtime_port_reg();
    }
}

fn handle_client(state: Arc<ServiceState>, stream: PipeStream) {
    // Kernel SDDL DACL already restricts access to LocalSystem + owner_sid; verify peer PID & SID
    // explicitly as defense in depth and bind `start_core` to the exact caller PID.
    let Some((peer_sid, peer_pid)) = peer_sid_and_pid_for_pipe(stream.raw_handle()) else {
        write_json_response(
            &stream,
            "403 Forbidden",
            r#"{"ok":false,"error":"forbidden: unable to verify peer credentials"}"#,
        );
        return;
    };
    if !security::is_valid_windows_sid(&state.owner_sid)
        || !peer_sid.eq_ignore_ascii_case(&state.owner_sid)
    {
        write_json_response(
            &stream,
            "403 Forbidden",
            r#"{"ok":false,"error":"forbidden: peer SID mismatch"}"#,
        );
        return;
    }

    let mut reader = BufReader::new(&stream);
    let head = match security::parse_http_request_head(&mut reader) {
        Ok(h) => h,
        Err(e) => {
            let err_json = format!(r#"{{"ok":false,"error":"{}"}}"#, e.message());
            write_json_response(&stream, e.status(), &err_json);
            return;
        }
    };

    let mut body = vec![0u8; head.content_length];
    if head.content_length > 0 && reader.read_exact(&mut body).is_err() {
        write_json_response(&stream, "400 Bad Request", r#"{"ok":false}"#);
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
            write_json_response(&stream, "200 OK", &json);
        }
        ("POST", "/start") => {
            if !security::is_json_content_type(head.content_type.as_deref()) {
                write_json_response(
                    &stream,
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
                        write_json_response(&stream, "200 OK", &json);
                    }
                    Err(err) => {
                        let resp = HelperStartResponse {
                            ok: false,
                            core_pid: None,
                            error: Some(err),
                        };
                        let json = serde_json::to_string(&resp).unwrap_or_default();
                        write_json_response(&stream, "200 OK", &json);
                    }
                },
                Err(e) => {
                    let resp = HelperStartResponse {
                        ok: false,
                        core_pid: None,
                        error: Some(format!("无效请求体: {e}")),
                    };
                    let json = serde_json::to_string(&resp).unwrap_or_default();
                    write_json_response(&stream, "400 Bad Request", &json);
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
            write_json_response(&stream, "200 OK", &json);
        }
        _ => {
            write_json_response(&stream, "404 Not Found", r#"{"ok":false}"#);
        }
    }
}

fn write_json_response(mut stream: &PipeStream, status: &str, json: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
        json.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

struct ImpersonateRevertGuard;
impl Drop for ImpersonateRevertGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = RevertToSelf();
        }
    }
}

/// Verifies client SID directly via `ImpersonateNamedPipeClient` + `OpenThreadToken` (immune to
/// PID reuse between pipe connect and `OpenProcess`), alongside `GetNamedPipeClientProcessId`.
fn peer_sid_and_pid_for_pipe(handle: HANDLE) -> Option<(String, u32)> {
    let mut pid: u32 = 0;
    if unsafe { GetNamedPipeClientProcessId(handle, &mut pid) } == 0 || pid == 0 {
        return None;
    }
    unsafe {
        if ImpersonateNamedPipeClient(handle) == 0 {
            return None;
        }
        let _revert = ImpersonateRevertGuard;
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) == 0 {
            return None;
        }
        drop(_revert);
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
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) == 0
        {
            CloseHandle(token);
            return None;
        }
        let user = &*(buf.as_ptr().cast::<TOKEN_USER>());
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
        LocalFree(sid_ptr.cast());
        CloseHandle(token);
        Some((sid, pid))
    }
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
    fs::copy(core_src, &tmp_core).map_err(|e| format!("复制待校验 Mihomo 内核失败: {e}"))?;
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
    clear_runtime_port_reg();
    thread::sleep(Duration::from_millis(350));

    let self_exe = std::env::current_exe().map_err(|e| format!("定位当前程序失败: {e}"))?;
    if normalize_path(&self_exe) != normalize_path(&dst_helper) {
        fs::copy(&self_exe, &dst_helper).map_err(|e| format!("复制服务程序失败: {e}"))?;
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

fn clear_runtime_port_reg() {
    let subkey = to_wide(HELPER_RUNTIME_REG_SUBKEY);
    unsafe {
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey.as_ptr());
    }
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
            buf.as_mut_ptr().cast(),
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
            std::ptr::from_ref(&info).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) == 0
        {
            return None;
        }
        if AssignProcessToJobObject(job, child.as_raw_handle()) == 0 {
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
            CoTaskMemFree(ptr.cast());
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

fn strict_canonical_lower(p: &Path) -> Result<PathBuf, io::Error> {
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
