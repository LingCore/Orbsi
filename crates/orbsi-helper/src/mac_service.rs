use crate::security::{self, ClientSlotGuard, MAX_CONCURRENT_CLIENTS};
use orbsi_core::core_binary::{sha256_file, MACOS_MIHOMO_SHA256};
use orbsi_core::helper_proto::{
    HelperPingResponse, HelperStartRequest, HelperStartResponse, HelperStopResponse,
    HELPER_PROTOCOL_VERSION, MACOS_HELPER_INSTALL_DIR, MACOS_HELPER_LABEL,
    MACOS_HELPER_PLIST_PATH, MACOS_HELPER_SOCKET_PATH,
};
use orbsi_core::parser::{validate_helper_runtime_yaml, MAX_SUBSCRIPTION_YAML_BYTES};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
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
    pid_file: PathBuf,
    staged_config: PathBuf,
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
        let _ = fs::remove_file(&self.staged_config);
        if self.is_root {
            flush_macos_dns_cache();
            if let Ok((allowed_fd, allowed_norm)) = open_dir_nofollow_from_root(&self.allowed_root)
            {
                restore_runtime_ownership(
                    allowed_fd.as_raw_fd(),
                    &allowed_norm,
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
            remove_core_pidfile(&self.pid_file);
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
            remove_core_pidfile(&self.pid_file);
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

        // Walk EVERY segment of `self.allowed_root` from `/` with O_NOFOLLOW so replacing the
        // user's Orbsi folder with a symlink to `/etc` can NEVER bypass containment.
        let (allowed_fd, allowed_norm) = open_dir_nofollow_from_root(&self.allowed_root)?;
        let home_norm = normalize_macos_system_prefix(Path::new(&req.home_dir))?;
        let cfg_norm = normalize_macos_system_prefix(Path::new(&req.config_path))?;

        security::validate_contained_paths(&allowed_norm, &home_norm, &cfg_norm)?;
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

        // Walk `home_norm` and `cfg_norm` strictly via openat(O_NOFOLLOW) anchored at `allowed_fd`.
        let home_dirfd =
            open_dir_nofollow_within_fd(allowed_fd.as_raw_fd(), &allowed_norm, &home_norm)?;
        let cfg_parent = cfg_norm
            .parent()
            .ok_or_else(|| "运行配置文件路径无效".to_string())?;
        let cfg_name = cfg_norm
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .ok_or_else(|| "运行配置文件名无效".to_string())?;
        let cfg_parent_fd =
            open_dir_nofollow_within_fd(allowed_fd.as_raw_fd(), &allowed_norm, cfg_parent)?;
        let validated_yaml = read_and_validate_config_in_dir(cfg_parent_fd.as_raw_fd(), cfg_name)?;
        write_staged_config(&self.staged_config, &validated_yaml)?;

        let log_file = open_safe_log_in_dir(home_dirfd.as_raw_fd())?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("复制内核日志句柄失败: {e}"))?;

        let mut cmd = Command::new(&self.core_exe);
        cmd.arg("-d")
            .arg(&home_norm)
            .arg("-f")
            .arg(&self.staged_config)
            .env("GOMEMLIMIT", "160MiB")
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

        let child = cmd.spawn().map_err(|e| {
            let _ = fs::remove_file(&self.staged_config);
            format!("启动 Mihomo 失败: {e}")
        })?;
        let pid = child.id();
        let gen_id = self.generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        write_core_pidfile(&self.pid_file, pid, &self.core_exe);

        {
            let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(ManagedCore {
                child,
                generation: gen_id,
                home_dir: home_norm,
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
    if let Ok(meta) = fs::symlink_metadata(&socket_path)
        && !meta.is_dir() {
            let _ = fs::remove_file(&socket_path);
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
        // Restrict socket strictly to `owner_uid` (0o600) instead of 0o660/staff so no other
        // local user in `staff` can connect or occupy client slots; `/var/run` is root-owned so
        // `owner_uid` cannot unlink or swap the socket.
        lchown_path(&socket_path, owner_uid, owner_gid);
        let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
        rotate_helper_log_if_oversized(Path::new(MACOS_HELPER_INSTALL_DIR).join("helper.log"));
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

    let state_dir = if is_root {
        PathBuf::from(MACOS_HELPER_INSTALL_DIR)
    } else {
        socket_path
            .parent()
            .unwrap_or_else(|| Path::new(MACOS_HELPER_INSTALL_DIR))
            .to_path_buf()
    };
    let pid_file = state_dir.join("core.pid");
    let staged_config = state_dir.join("staged-config.yaml");
    let _ = fs::remove_file(&staged_config);
    // Reap any orphaned root `mihomo` left behind if a previous helper instance crashed or was
    // SIGKILLed while launchd KeepAlive respawned us (verified via `proc_pidpath` against PID reuse).
    if reap_orphan_core_from_pidfile(&pid_file, &core_exe) && is_root {
        flush_macos_dns_cache();
    }

    let state = Arc::new(ServiceState {
        owner_uid,
        owner_gid,
        allowed_root,
        core_exe,
        pid_file,
        staged_config,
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
    if let Some((dev, ino)) = bound_sock_id
        && let Ok(cur) = fs::symlink_metadata(&socket_path)
            && cur.dev() == dev && cur.ino() == ino {
                let _ = fs::remove_file(&socket_path);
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
            return;
        }
        // Fallback to lightweight kill(pid, 0) polling if kqueue registration fails (e.g. ENFILE/EMFILE)
        // instead of silently abandoning orphan cleanup.
        watch_client_exit_polling(state, client_pid as libc::pid_t, gen_id);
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
            unsafe { libc::close(kq) };
            watch_client_exit_polling(state, client_pid as libc::pid_t, gen_id);
            return;
        }
    }
    unsafe { libc::close(kq) };
}

fn watch_client_exit_polling(state: Arc<ServiceState>, peer_pid: i32, gen_id: u64) {
    loop {
        if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) || state.current_generation() != gen_id {
            break;
        }
        let rc = unsafe { libc::kill(peer_pid, 0) };
        if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            state.stop_core_if_generation(gen_id);
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }
}

fn process_executable_path(pid: libc::pid_t) -> Option<PathBuf> {
    if pid <= 0 {
        return None;
    }
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let len = unsafe {
        libc::proc_pidpath(
            pid,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len() as u32,
        )
    };
    if len <= 0 {
        return None;
    }
    let s = std::str::from_utf8(&buf[..len as usize]).ok()?;
    Some(PathBuf::from(s))
}

fn write_core_pidfile(pid_file: &Path, pid: u32, core_exe: &Path) {
    let exe = fs::canonicalize(core_exe).unwrap_or_else(|_| core_exe.to_path_buf());
    let content = format!("{pid}\n{}\n", exe.display());
    let tmp = pid_file.with_extension("pid.tmp");
    let _ = fs::remove_file(&tmp);
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        && f.write_all(content.as_bytes()).is_ok()
    {
        let _ = fs::rename(&tmp, pid_file);
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

fn remove_core_pidfile(pid_file: &Path) {
    let _ = fs::remove_file(pid_file);
}

/// Checks `core.pid` left behind by a previously crashed helper. Verifies via `proc_pidpath`
/// that the live PID still executes the exact expected binary before terminating it (PID-reuse safe).
fn reap_orphan_core_from_pidfile(pid_file: &Path, expected_core_exe: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(pid_file) else {
        return false;
    };
    let mut lines = raw.lines();
    let pid_opt = lines.next().and_then(|s| s.trim().parse::<libc::pid_t>().ok());
    let recorded_exe = lines.next().map(str::trim).filter(|s| !s.is_empty());
    remove_core_pidfile(pid_file);
    let Some(pid) = pid_opt.filter(|&p| p > 1) else {
        return false;
    };
    let Some(actual_path) = process_executable_path(pid) else {
        return false;
    };
    let actual_canon = fs::canonicalize(&actual_path).unwrap_or(actual_path);
    let expected_canon =
        fs::canonicalize(expected_core_exe).unwrap_or_else(|_| expected_core_exe.to_path_buf());
    let matches_recorded = recorded_exe.is_some_and(|rec| {
        let rec_canon = fs::canonicalize(rec).unwrap_or_else(|_| PathBuf::from(rec));
        actual_canon == rec_canon
    });
    if actual_canon != expected_canon && !matches_recorded {
        return false;
    }
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_millis(1600);
    while Instant::now() < deadline {
        if unsafe { libc::kill(pid, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    true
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

/// Normalizes only macOS SIP-immutable depth-1 root aliases (`/tmp` -> `/private/tmp`,
/// `/var` -> `/private/var`) without touching the filesystem or following user-owned symlinks.
fn normalize_macos_system_prefix(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("路径必须是绝对路径".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("路径不允许包含相对目录跳转".to_string());
    }
    if let Ok(rest) = path.strip_prefix("/tmp") {
        return Ok(Path::new("/private/tmp").join(rest));
    }
    if let Ok(rest) = path.strip_prefix("/var") {
        return Ok(Path::new("/private/var").join(rest));
    }
    Ok(path.to_path_buf())
}

/// Walks EVERY directory segment starting from `/` with `O_NOFOLLOW | O_DIRECTORY`, guaranteeing
/// that neither `allowed_root` nor any ancestor segment can be swapped to a symlink.
fn open_dir_nofollow_from_root(path: &Path) -> Result<(OwnedFd, PathBuf), String> {
    let norm = normalize_macos_system_prefix(path)?;
    let root_c = CString::new("/").unwrap();
    let mut dir_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(format!(
            "无法打开根目录: {}",
            std::io::Error::last_os_error()
        ));
    }
    for comp in norm.components() {
        match comp {
            Component::RootDir => continue,
            Component::Normal(seg) => {
                let Ok(seg_c) = CString::new(seg.as_bytes()) else {
                    unsafe { libc::close(dir_fd) };
                    return Err("目录路径包含无效字符".to_string());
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
                        "无法安全打开目录（拒绝符号链接）: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                dir_fd = next_fd;
            }
            _ => {
                unsafe { libc::close(dir_fd) };
                return Err("目录路径包含非法组件".to_string());
            }
        }
    }
    Ok((unsafe { OwnedFd::from_raw_fd(dir_fd) }, norm))
}

fn open_dir_nofollow_within_fd(
    allowed_fd: RawFd,
    allowed_norm: &Path,
    target: &Path,
) -> Result<OwnedFd, String> {
    let rel = target
        .strip_prefix(allowed_norm)
        .map_err(|_| "配置路径不在允许的 Orbsi 用户数据目录内".to_string())?;
    let mut dir_fd = unsafe { libc::fcntl(allowed_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dir_fd < 0 {
        return Err(format!(
            "无法复制允许目录句柄: {}",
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

/// Opens a regular, single-link, size-capped `config.yaml` via `openat(O_NOFOLLOW)` inside a
/// verified directory fd and validates its full YAML against the privileged helper allowlist.
fn read_and_validate_config_in_dir(parent_dirfd: RawFd, filename: &str) -> Result<String, String> {
    let name_c = CString::new(filename).map_err(|_| "无效的配置文件名".to_string())?;
    let fd = unsafe {
        libc::openat(
            parent_dirfd,
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "无法安全读取运行配置文件（拒绝符号链接）: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        unsafe { libc::close(fd) };
        return Err("无法校验运行配置文件元数据".to_string());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_nlink != 1 {
        unsafe { libc::close(fd) };
        return Err("运行配置文件必须是普通单链接文件".to_string());
    }
    if st.st_size < 0 || (st.st_size as usize) > MAX_SUBSCRIPTION_YAML_BYTES {
        unsafe { libc::close(fd) };
        return Err("运行配置文件超过 16 MiB 安全上限".to_string());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let mut buf = Vec::with_capacity((st.st_size as usize).min(256 * 1024));
    file.take(MAX_SUBSCRIPTION_YAML_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取运行配置文件失败: {e}"))?;
    if buf.len() > MAX_SUBSCRIPTION_YAML_BYTES {
        return Err("运行配置文件超过 16 MiB 安全上限".to_string());
    }
    let yaml = String::from_utf8(buf).map_err(|_| "运行配置文件不是有效 UTF-8 编码".to_string())?;
    validate_helper_runtime_yaml(&yaml)?;
    Ok(yaml)
}

/// Atomically stages validated YAML into a helper-owned `0o600` file so unprivileged processes
/// cannot TOCTOU-swap `config.yaml` between validation and Mihomo startup.
fn write_staged_config(dst: &Path, yaml: &str) -> Result<(), String> {
    let tmp = dst.with_extension(format!("yaml.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let tmp_c = CString::new(tmp.as_os_str().as_bytes())
        .map_err(|_| "无效的暂存配置路径".to_string())?;
    let raw_fd = unsafe {
        libc::open(
            tmp_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        return Err(format!(
            "无法创建暂存配置文件: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut f = unsafe { File::from_raw_fd(raw_fd) };
    if let Err(e) = f.write_all(yaml.as_bytes()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("写入暂存配置文件失败: {e}"));
    }
    drop(f);
    fs::rename(&tmp, dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("部署暂存配置文件失败: {e}")
    })
}

fn rotate_helper_log_if_oversized(log_path: PathBuf) {
    const MAX_HELPER_LOG_BYTES: i64 = 2 * 1024 * 1024;
    let Ok(cpath) = CString::new(log_path.as_os_str().as_bytes()) else {
        return;
    };
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } == 0
        && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && st.st_nlink == 1
        && st.st_size > MAX_HELPER_LOG_BYTES
    {
        unsafe {
            let _ = libc::ftruncate(fd, 0);
        }
    }
    unsafe {
        libc::close(fd);
    }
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

fn restore_runtime_ownership(
    allowed_fd: RawFd,
    allowed_norm: &Path,
    home_dir: &Path,
    uid: u32,
    gid: u32,
) {
    let Ok(home_dirfd) = open_dir_nofollow_within_fd(allowed_fd, allowed_norm, home_dir) else {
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
    let (_allowed_fd, allowed_canon) = open_dir_nofollow_from_root(allowed_root)?;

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

        let (allowed_fd, allowed_norm) = open_dir_nofollow_from_root(&allowed).unwrap();
        let runtime_norm = normalize_macos_system_prefix(&runtime).unwrap();
        let dirfd =
            open_dir_nofollow_within_fd(allowed_fd.as_raw_fd(), &allowed_norm, &runtime_norm)
                .unwrap();

        // Symlinked allowed_root itself must be rejected BEFORE any containment check (P0-1)!
        let sym_allowed = base.join("sym_allowed");
        symlink(&outside, &sym_allowed).unwrap();
        assert!(
            open_dir_nofollow_from_root(&sym_allowed).is_err(),
            "symlinked allowed_root must be rejected"
        );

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
        let sym_dir = allowed_norm.join("sym_runtime");
        symlink(&outside, &sym_dir).unwrap();
        assert!(
            open_dir_nofollow_within_fd(allowed_fd.as_raw_fd(), &allowed_norm, &sym_dir).is_err(),
            "symlinked directory must be rejected"
        );

        // Config reader blocks hardlinks, symlinks, and disallowed YAML keys (P0-1)
        let good_cfg = "external-controller: 127.0.0.1:19090\nsecret: helper-unit-secret-123\nmode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT\n";
        fs::write(runtime.join("good.yaml"), good_cfg).unwrap();
        assert!(read_and_validate_config_in_dir(dirfd.as_raw_fd(), "good.yaml").is_ok());

        let evil_cfg = "external-controller: 0.0.0.0:19090\nsecret: helper-unit-secret-123\nntp:\n  write-to-system: true\n";
        fs::write(runtime.join("evil.yaml"), evil_cfg).unwrap();
        assert!(
            read_and_validate_config_in_dir(dirfd.as_raw_fd(), "evil.yaml").is_err(),
            "evil YAML with ntp/0.0.0.0 controller must be rejected by helper"
        );

        fs::hard_link(&target, runtime.join("hard_cfg.yaml")).unwrap();
        assert!(
            read_and_validate_config_in_dir(dirfd.as_raw_fd(), "hard_cfg.yaml").is_err(),
            "hardlinked config.yaml must be rejected"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn orphan_pidfile_reaper_verifies_executable_path_before_terminating() {
        let base = std::env::temp_dir().join(format!("orbsi_pid_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let pidfile = base.join("core.pid");

        // 1. Mismatched binary path (PID reuse defense): must NOT kill the running sleep process!
        let mut benign = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let wrong_exe = Path::new("/nonexistent/mihomo");
        fs::write(&pidfile, format!("{}\n{}\n", benign.id(), wrong_exe.display())).unwrap();
        assert!(
            !reap_orphan_core_from_pidfile(&pidfile, wrong_exe),
            "must refuse to terminate PID whose proc_pidpath does not match"
        );
        assert!(benign.try_wait().unwrap().is_none(), "benign process must still be alive");
        assert!(!pidfile.exists(), "stale pidfile should be cleared");

        // 2. Matching binary path: reaps the orphan process cleanly!
        write_core_pidfile(&pidfile, benign.id(), Path::new("/bin/sleep"));
        assert!(reap_orphan_core_from_pidfile(&pidfile, Path::new("/bin/sleep")));
        let _ = benign.wait();
        assert!(!pidfile.exists());
        let _ = fs::remove_dir_all(&base);
    }
}
