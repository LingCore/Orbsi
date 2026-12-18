//! `orbsi-updater.exe`: tiny standalone Win32 updater helper modeled directly on Win顺's
//! `WinShunUpdate.exe`. Zero heavy crates (only `windows-sys`), copied into `Updates/` and run
//! from outside the replaced folder so nothing inside `<app>` stays locked during swap.
//!
//! Modes:
//! - `--portable --pid <pid> --ready <event> --app <dir> --stage <dir> --backup <dir> --log <file>`
//! - `--watch-setup --pid <pid> --start <exe> --log <file>`

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![cfg_attr(not(windows), allow(dead_code))]

#[cfg(windows)]
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(windows)]
use std::path::PathBuf;
use std::path::Path;
#[cfg(windows)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
const UPDATING_MUTEX: &str = "Local\\Orbsi.Updating";
#[cfg(windows)]
const DEFAULT_INSTANCE_MUTEX: &str = "Local\\OrbsiSingleInstanceMutex";

#[derive(Default)]
struct SwapMoves {
    backed_up: Vec<String>,
    placed: Vec<String>,
}

fn append_log(log_file: Option<&Path>, msg: &str) {
    let Some(path) = log_file else { return };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "[{ts}] {msg}");
    }
}

fn is_protected_entry_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    trimmed.is_empty()
        || name == "."
        || name == ".."
        || trimmed.eq_ignore_ascii_case("data")
        || trimmed.eq_ignore_ascii_case(".orbsi-update-new")
        || trimmed.eq_ignore_ascii_case(".orbsi-update-old")
}

fn staged_entry_names(stage: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let Ok(rd) = fs::read_dir(stage) else {
        return names;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_protected_entry_name(&name) {
            continue;
        }
        names.push(name);
    }
    names.sort();
    names
}

fn normalize_windows_folder_prefix(s: &str) -> String {
    s.replace('/', "\\")
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn starts_with_folder(image: &str, folder: &Path) -> bool {
    let resolved = fs::canonicalize(folder).unwrap_or_else(|_| folder.to_path_buf());
    let mut pfx = normalize_windows_folder_prefix(&resolved.to_string_lossy());
    if pfx.is_empty() {
        return false;
    }
    pfx.push('\\');
    normalize_windows_folder_prefix(image).starts_with(&pfx)
}

#[cfg(windows)]
fn move_with_retry(from: &Path, to: &Path, log_file: Option<&Path>) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};

    let from_w: Vec<u16> = from
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let to_w: Vec<u16> = to
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut last_err = 0u32;
    for _ in 0..40 {
        let ok = unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
        if ok != 0 {
            return true;
        }
        last_err = unsafe { GetLastError() };
        if !matches!(
            last_err,
            ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION
        ) {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    append_log(
        log_file,
        &format!(
            "move failed (err={last_err}): {} -> {}",
            from.display(),
            to.display()
        ),
    );
    false
}

#[cfg(not(windows))]
fn move_with_retry(from: &Path, to: &Path, log_file: Option<&Path>) -> bool {
    match fs::rename(from, to) {
        Ok(()) => true,
        Err(e) => {
            append_log(
                log_file,
                &format!("move failed ({e}): {} -> {}", from.display(), to.display()),
            );
            false
        }
    }
}

fn remove_tree_safe(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return true;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return if meta.is_dir() {
            fs::remove_dir(path).is_ok()
        } else {
            fs::remove_file(path).is_ok()
        };
    }
    let mut ok = true;
    if let Ok(rd) = fs::read_dir(path) {
        for entry in rd.flatten() {
            ok = remove_tree_safe(&entry.path()) && ok;
        }
    }
    fs::remove_dir(path).is_ok() && ok
}

fn swap_in(
    app: &Path,
    stage: &Path,
    backup: &Path,
    moves: &mut SwapMoves,
    log_file: Option<&Path>,
    fail_after: Option<usize>,
) -> bool {
    if fs::symlink_metadata(backup).is_ok() && !remove_tree_safe(backup) {
        append_log(
            log_file,
            &format!("cannot clean stale backup dir {}", backup.display()),
        );
        return false;
    }
    if let Err(e) = fs::create_dir_all(backup) {
        append_log(
            log_file,
            &format!("cannot create backup dir {}: {e}", backup.display()),
        );
        return false;
    }

    let mut done = 0usize;
    let mut step = |from: &Path, to: &Path| -> bool {
        if let Some(limit) = fail_after
            && done >= limit {
                append_log(
                    log_file,
                    &format!("injected test failure at move #{done}: {}", from.display()),
                );
                return false;
            }
        done += 1;
        move_with_retry(from, to, log_file)
    };

    for name in staged_entry_names(stage) {
        let current = app.join(&name);
        if fs::symlink_metadata(&current).is_ok() {
            if !step(&current, &backup.join(&name)) {
                if roll_back(app, stage, backup, moves, log_file) {
                    remove_tree_safe(backup);
                }
                return false;
            }
            moves.backed_up.push(name.clone());
        }
        if !step(&stage.join(&name), &current) {
            if roll_back(app, stage, backup, moves, log_file) {
                remove_tree_safe(backup);
            }
            return false;
        }
        moves.placed.push(name);
    }

    append_log(
        log_file,
        &format!(
            "swapped in {} entries, backed up {}",
            moves.placed.len(),
            moves.backed_up.len()
        ),
    );
    true
}

fn roll_back(
    app: &Path,
    stage: &Path,
    backup: &Path,
    moves: &SwapMoves,
    log_file: Option<&Path>,
) -> bool {
    let mut ok = true;
    for name in moves.placed.iter().rev() {
        ok = move_with_retry(&app.join(name), &stage.join(name), log_file) && ok;
    }
    for name in moves.backed_up.iter().rev() {
        ok = move_with_retry(&backup.join(name), &app.join(name), log_file) && ok;
    }
    append_log(
        log_file,
        if ok {
            "rolled back cleanly"
        } else {
            "rollback incomplete"
        },
    );
    ok
}

#[cfg(windows)]
mod win_runner {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_CANCELLED,
        ERROR_ELEVATION_REQUIRED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        CreateMutexW, CreateProcessW, GetCurrentProcessId, GetExitCodeProcess, OpenEventW,
        OpenMutexW, OpenProcess, QueryFullProcessImageNameW, SetEvent, TerminateProcess,
        WaitForSingleObject, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_TERMINATE, STARTUPINFOW,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
        SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    const SYNCHRONIZE: u32 = 0x0010_0000;
    const EVENT_MODIFY_STATE: u32 = 0x0002;

    fn wide_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_path_z(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn instance_running(mutex_name: &str) -> bool {
        let w = wide_z(mutex_name);
        unsafe {
            let h = OpenMutexW(SYNCHRONIZE, 0, w.as_ptr());
            if !h.is_null() {
                CloseHandle(h);
                return true;
            }
            GetLastError() == ERROR_ACCESS_DENIED
        }
    }

    /// Gracefully waits for, then terminates, any leftover process executing from inside `folder`
    /// (e.g. a lingering `mihomo.exe`). Never touches processes outside `folder`.
    fn end_processes_from(folder: &Path, log_file: Option<&Path>) {
        let self_pid = unsafe { GetCurrentProcessId() };
        for round in 0..2 {
            let mut ours: Vec<(u32, HANDLE)> = Vec::new();
            let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return;
            }
            let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut more = unsafe { Process32FirstW(snap, &mut entry) };
            while more != 0 {
                let pid = entry.th32ProcessID;
                if pid != self_pid && pid != 0 {
                    let h = unsafe {
                        OpenProcess(
                            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE,
                            0,
                            pid,
                        )
                    };
                    if !h.is_null() {
                        let mut buf = vec![0u16; 520];
                        let mut len = buf.len() as u32;
                        let ok = unsafe {
                            QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len)
                        };
                        if ok != 0 {
                            let img = String::from_utf16_lossy(&buf[..len as usize]);
                            if starts_with_folder(&img, folder) {
                                ours.push((pid, h));
                            } else {
                                unsafe { CloseHandle(h) };
                            }
                        } else {
                            unsafe { CloseHandle(h) };
                        }
                    }
                }
                more = unsafe { Process32NextW(snap, &mut entry) };
            }
            unsafe { CloseHandle(snap) };

            if ours.is_empty() {
                return;
            }
            for (pid, h) in ours {
                if round == 0 && unsafe { WaitForSingleObject(h, 8_000) } == WAIT_OBJECT_0 {
                    unsafe { CloseHandle(h) };
                    continue;
                }
                append_log(log_file, &format!("ending process {pid} inside app folder"));
                unsafe {
                    TerminateProcess(h, 1);
                    WaitForSingleObject(h, 5_000);
                    CloseHandle(h);
                }
            }
        }
    }

    struct Started {
        process: HANDLE,
        declined: bool,
    }

    fn start_exe(exe: &Path, folder: Option<&Path>, log_file: Option<&Path>) -> Started {
        let exe_w = wide_path_z(exe);
        let mut cmd_w = wide_z(&format!("\"{}\"", exe.display()));
        let dir_w = folder.map(wide_path_z);
        let dir_ptr = dir_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());

        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        let ok = unsafe {
            CreateProcessW(
                exe_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                0,
                std::ptr::null(),
                dir_ptr,
                &si,
                &mut pi,
            )
        };
        if ok != 0 {
            unsafe { CloseHandle(pi.hThread) };
            append_log(
                log_file,
                &format!("started {} (pid {})", exe.display(), pi.dwProcessId),
            );
            return Started {
                process: pi.hProcess,
                declined: false,
            };
        }

        let err = unsafe { GetLastError() };
        if err != ERROR_ELEVATION_REQUIRED {
            append_log(
                log_file,
                &format!("cannot start {} (err={err})", exe.display()),
            );
            return Started {
                process: std::ptr::null_mut(),
                declined: false,
            };
        }

        let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
        sei.lpFile = exe_w.as_ptr();
        sei.lpDirectory = dir_ptr;
        sei.nShow = SW_SHOWNORMAL;

        if unsafe { ShellExecuteExW(&mut sei) } == 0 || sei.hProcess.is_null() {
            let why = unsafe { GetLastError() };
            append_log(
                log_file,
                &format!("elevated start failed for {} (err={why})", exe.display()),
            );
            return Started {
                process: std::ptr::null_mut(),
                declined: why == ERROR_CANCELLED,
            };
        }
        append_log(log_file, &format!("started {} elevated", exe.display()));
        Started {
            process: sei.hProcess,
            declined: false,
        }
    }

    /// Confirms the newly launched `orbsi.exe` stayed alive and acquired its single-instance mutex
    /// (allowing up to 45 s for AV inspection on first launch).
    fn came_up(process: HANDLE, instance_mutex: &str, log_file: Option<&Path>) -> bool {
        let mut alive_checks = 0u32;
        for waited in (0..45_000).step_by(250) {
            if unsafe { WaitForSingleObject(process, 0) } == WAIT_OBJECT_0 {
                let mut code = 0u32;
                unsafe { GetExitCodeProcess(process, &mut code) };
                append_log(
                    log_file,
                    &format!("new version exited prematurely (code={code}, waited={waited}ms)"),
                );
                return false;
            }
            if instance_running(instance_mutex) {
                alive_checks += 1;
                if alive_checks >= 4 {
                    return true;
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        // Still running after 45s even if mutex check was denied/slow
        unsafe { WaitForSingleObject(process, 0) != WAIT_OBJECT_0 }
    }

    pub fn run(args: &[String]) -> i32 {
        let mut mode = String::new();
        let mut opts: HashMap<String, String> = HashMap::new();
        let mut i = 1;
        while i < args.len() {
            let a = &args[i];
            if a == "--portable" || a == "--watch-setup" {
                mode = a.clone();
                i += 1;
            } else if a.starts_with("--") && i + 1 < args.len() {
                opts.insert(a.clone(), args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
        }

        let log_path = opts.get("--log").filter(|s| !s.is_empty()).map(PathBuf::from);
        let log_ref = log_path.as_deref();
        let instance_mutex = opts
            .get("--instance")
            .filter(|s| !s.is_empty())
            .map(String::as_str)
            .unwrap_or(DEFAULT_INSTANCE_MUTEX);

        let mutex_w = wide_z(UPDATING_MUTEX);
        let updating_mutex = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_w.as_ptr()) };
        if updating_mutex.is_null() || unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            if !updating_mutex.is_null() {
                unsafe { CloseHandle(updating_mutex) };
            }
            append_log(log_ref, "another updater instance is already running; aborting");
            return 5;
        }

        let pid: u32 = opts
            .get("--pid")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let (held_proc, can_sync) = if pid != 0 {
            let full = unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !full.is_null() {
                (full, true)
            } else {
                // Medium-IL watcher observing a High-IL Inno Setup installer cannot request
                // SYNCHRONIZE, but PROCESS_QUERY_LIMITED_INFORMATION is permitted across MIC
                // boundaries for GetExitCodeProcess polling.
                let limited = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                (limited, false)
            }
        } else {
            (std::ptr::null_mut(), false)
        };

        if let Some(ready_name) = opts.get("--ready").filter(|s| !s.is_empty()) {
            let rw = wide_z(ready_name);
            let ev = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, rw.as_ptr()) };
            if !ev.is_null() {
                unsafe {
                    SetEvent(ev);
                    CloseHandle(ev);
                }
            }
        }

        let code = if mode == "--portable" {
            let app = opts.get("--app").map(PathBuf::from);
            let stage = opts.get("--stage").map(PathBuf::from);
            let backup = opts.get("--backup").map(PathBuf::from);
            match (app, stage, backup) {
                (Some(app), Some(stage), Some(backup)) => run_portable(
                    pid,
                    &app,
                    &stage,
                    &backup,
                    held_proc,
                    instance_mutex,
                    log_ref,
                ),
                _ => {
                    append_log(log_ref, "missing --app/--stage/--backup");
                    1
                }
            }
        } else if mode == "--watch-setup" {
            match opts.get("--start").map(PathBuf::from) {
                Some(exe) => run_watch_setup(held_proc, can_sync, &exe, instance_mutex, log_ref),
                None => {
                    append_log(log_ref, "missing --start");
                    1
                }
            }
        } else {
            append_log(log_ref, "bad mode");
            1
        };

        if !held_proc.is_null() {
            unsafe { CloseHandle(held_proc) };
        }
        if !updating_mutex.is_null() {
            unsafe { CloseHandle(updating_mutex) };
        }
        code
    }

    fn run_portable(
        pid: u32,
        app: &Path,
        stage: &Path,
        backup: &Path,
        held_proc: HANDLE,
        instance_mutex: &str,
        log_file: Option<&Path>,
    ) -> i32 {
        append_log(log_file, &format!("portable update start: {}", app.display()));
        if !held_proc.is_null()
            && unsafe { WaitForSingleObject(held_proc, 120_000) } != WAIT_OBJECT_0
        {
            append_log(
                log_file,
                &format!("Orbsi (pid {pid}) did not exit in time; aborting swap"),
            );
            remove_tree_safe(stage);
            return 2;
        }

        let max_wait = if held_proc.is_null() { 120_000 } else { 30_000 };
        for _ in (0..max_wait).step_by(250) {
            if !instance_running(instance_mutex) {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        if instance_running(instance_mutex) {
            append_log(log_file, "Orbsi mutex still held; aborting swap");
            remove_tree_safe(stage);
            return 2;
        }

        end_processes_from(app, log_file);

        let exe = app.join("orbsi.exe");
        let mut moves = SwapMoves::default();
        if !swap_in(app, stage, backup, &mut moves, log_file, None) {
            remove_tree_safe(stage);
            if moves.backed_up.is_empty() {
                remove_tree_safe(backup);
            }
            let old = start_exe(&exe, Some(app), log_file);
            if !old.process.is_null() {
                unsafe { CloseHandle(old.process) };
            }
            return 3;
        }

        let fresh = start_exe(&exe, Some(app), log_file);
        if !fresh.process.is_null() && came_up(fresh.process, instance_mutex, log_file) {
            unsafe { CloseHandle(fresh.process) };
            if !remove_tree_safe(backup) {
                append_log(log_file, "some backup entries remained after swap");
            }
            remove_tree_safe(stage);
            append_log(log_file, "portable update done");
            return 0;
        }

        if fresh.declined {
            remove_tree_safe(backup);
            remove_tree_safe(stage);
            append_log(log_file, "UAC declined; new files kept for next launch");
            return 0;
        }

        if !fresh.process.is_null() {
            unsafe {
                TerminateProcess(fresh.process, 1);
                WaitForSingleObject(fresh.process, 10_000);
                CloseHandle(fresh.process);
            }
        }
        end_processes_from(app, log_file);
        if roll_back(app, stage, backup, &moves, log_file) {
            remove_tree_safe(stage);
            remove_tree_safe(backup);
        } else {
            append_log(log_file, "kept stage and backup for manual recovery");
        }
        let old = start_exe(&exe, Some(app), log_file);
        if !old.process.is_null() {
            unsafe { CloseHandle(old.process) };
        }
        4
    }

    fn run_watch_setup(
        setup_proc: HANDLE,
        can_sync: bool,
        exe: &Path,
        instance_mutex: &str,
        log_file: Option<&Path>,
    ) -> i32 {
        const STILL_ACTIVE_CODE: u32 = 259;
        const WAIT_FAILED_CODE: u32 = 0xFFFF_FFFF;
        if !setup_proc.is_null() {
            let waited_via_sync = can_sync
                && unsafe { WaitForSingleObject(setup_proc, 600_000) } != WAIT_FAILED_CODE;
            if !waited_via_sync {
                // Cross-MIC fallback: poll GetExitCodeProcess until setup.exe exits (up to 10 min).
                let max_polls = 2_400u32;
                for _ in 0..max_polls {
                    let mut code = 0u32;
                    if unsafe { GetExitCodeProcess(setup_proc, &mut code) } == 0
                        || code != STILL_ACTIVE_CODE
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
            let mut code = 0u32;
            unsafe { GetExitCodeProcess(setup_proc, &mut code) };
            append_log(log_file, &format!("setup ended (code={code})"));
        }
        std::thread::sleep(Duration::from_secs(6));
        if instance_running(instance_mutex) {
            return 0;
        }
        append_log(log_file, "Orbsi not running after setup; relaunching");
        let started = start_exe(exe, exe.parent(), log_file);
        if !started.process.is_null() {
            unsafe { CloseHandle(started.process) };
        }
        0
    }
}

fn main() {
    #[cfg(windows)]
    {
        let args: Vec<String> = std::env::args().collect();
        std::process::exit(win_runner::run(&args));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swap_in_replaces_app_preserves_data_and_rolls_back_on_failure() {
        let tmp = std::env::temp_dir().join(format!("orbsi_swap_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let app = tmp.join("app");
        let stage = app.join(".orbsi-update-new");
        let backup = app.join(".orbsi-update-old");
        let data = app.join("data");

        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&stage).unwrap();
        fs::write(app.join("orbsi.exe"), b"OLD_EXE").unwrap();
        fs::write(app.join("orbsi-helper.exe"), b"OLD_HELPER").unwrap();
        fs::write(data.join("settings.json"), b"{\"theme\":\"dark\"}").unwrap();

        fs::write(stage.join("orbsi.exe"), b"NEW_EXE").unwrap();
        fs::write(stage.join("orbsi-helper.exe"), b"NEW_HELPER").unwrap();
        fs::create_dir_all(stage.join("data")).unwrap();
        fs::write(stage.join("data").join("settings.json"), b"WRONG").unwrap();

        // 1. Mid-swap failure must roll back 100% cleanly and clean backup so retries succeed!
        for fail_idx in 0..=3 {
            let mut fail_moves = SwapMoves::default();
            assert!(!swap_in(&app, &stage, &backup, &mut fail_moves, None, Some(fail_idx)));
            assert_eq!(fs::read(app.join("orbsi.exe")).unwrap(), b"OLD_EXE");
            assert_eq!(fs::read(app.join("orbsi-helper.exe")).unwrap(), b"OLD_HELPER");
            assert_eq!(
                fs::read(data.join("settings.json")).unwrap(),
                b"{\"theme\":\"dark\"}"
            );
            assert!(!backup.exists(), "clean rollback must remove backup dir (step {fail_idx})");
        }

        // 2. Stale leftover backup dir must NOT brick a subsequent swap!
        fs::create_dir_all(&backup).unwrap();
        fs::write(backup.join("orbsi.exe"), b"STALE_OLD").unwrap();
        let mut ok_moves = SwapMoves::default();
        assert!(swap_in(&app, &stage, &backup, &mut ok_moves, None, None));
        assert_eq!(fs::read(app.join("orbsi.exe")).unwrap(), b"NEW_EXE");
        assert_eq!(fs::read(app.join("orbsi-helper.exe")).unwrap(), b"NEW_HELPER");
        assert_eq!(
            fs::read(data.join("settings.json")).unwrap(),
            b"{\"theme\":\"dark\"}"
        );
        assert_eq!(fs::read(backup.join("orbsi.exe")).unwrap(), b"OLD_EXE");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn protected_names_and_folder_prefix_normalization() {
        assert!(is_protected_entry_name("data"));
        assert!(is_protected_entry_name("DATA."));
        assert!(is_protected_entry_name("data "));
        assert!(is_protected_entry_name(".orbsi-update-new"));
        assert!(is_protected_entry_name(".orbsi-update-old"));
        assert!(!is_protected_entry_name("orbsi.exe"));

        assert!(starts_with_folder(
            r"\\?\C:\Users\Alice\Orbsi\core\mihomo.exe",
            Path::new(r"C:\Users\Alice\Orbsi")
        ));
        assert!(!starts_with_folder(
            r"C:\Users\Alice\OrbsiEvil\orbsi.exe",
            Path::new(r"C:\Users\Alice\Orbsi")
        ));
    }
}
