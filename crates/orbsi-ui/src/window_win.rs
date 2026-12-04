#[cfg(windows)]
use raw_window_handle::RawWindowHandle;
#[cfg(windows)]
use windows::Win32::Foundation::{HWND, LPARAM, POINT, RECT, WPARAM};
#[cfg(windows)]
use windows::Win32::Graphics::Dwm::{
    DwmFlush, DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
#[cfg(windows)]
use windows::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromPoint, MonitorFromWindow, HMONITOR, MONITORINFO,
    MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTOPRIMARY,
};
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
#[cfg(windows)]
use windows::Win32::UI::HiDpi::{
    GetDpiForMonitor, GetSystemMetricsForDpi, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, MDT_EFFECTIVE_DPI,
};
#[cfg(windows)]
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, FindWindowW, GetClientRect, GetGUIThreadInfo, GetWindowRect,
    GetWindowThreadProcessId, IsIconic, IsWindowVisible, LoadImageW, SendMessageW,
    SetForegroundWindow, SetWindowPos, ShowWindow, ASFW_ANY, GUITHREADINFO, GUI_INMOVESIZE,
    ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTCOLOR, LR_SHARED, SM_CXICON, SM_CXSMICON,
    SM_CYICON, SM_CYSMICON, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER, SW_HIDE, SW_RESTORE,
    SW_SHOW, WM_SETICON,
};

use crate::window_plan::MonitorMetrics;

#[cfg(windows)]
pub fn enable_per_monitor_dpi_awareness() {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

#[cfg(windows)]
pub fn read_windows_text_scale_percent() -> u32 {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
        REG_VALUE_TYPE,
    };

    let subkey: Vec<u16> = "Software\\Microsoft\\Accessibility\0"
        .encode_utf16()
        .collect();
    let value_name: Vec<u16> = "TextScaleFactor\0".encode_utf16().collect();

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return 100;
        }

        let mut val_type = REG_VALUE_TYPE(0);
        let mut data: u32 = 100;
        let mut data_len = std::mem::size_of::<u32>() as u32;
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(value_name.as_ptr()),
            None,
            Some(&mut val_type),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut data_len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);

        if ok && val_type == REG_DWORD && (100..=225).contains(&data) {
            data
        } else {
            100
        }
    }
}

#[cfg(windows)]
fn metrics_from_hmonitor(hmon: HMONITOR) -> Option<MonitorMetrics> {
    if hmon.is_invalid() {
        return None;
    }
    unsafe {
        let mut info = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if !GetMonitorInfoW(hmon, &mut info).as_bool() {
            return None;
        }
        let mut dpi_x: u32 = 96;
        let mut dpi_y: u32 = 96;
        if GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y).is_err() {
            dpi_x = 96;
        }
        let m = info.rcMonitor;
        let w = info.rcWork;
        Some(MonitorMetrics {
            phys_w: (m.right - m.left).max(640),
            phys_h: (m.bottom - m.top).max(480),
            work_left: w.left,
            work_top: w.top,
            work_w: (w.right - w.left).max(640),
            work_h: (w.bottom - w.top).max(480),
            dpi: dpi_x.clamp(96, 288),
        })
    }
}

#[cfg(windows)]
pub fn query_primary_monitor_metrics() -> MonitorMetrics {
    unsafe {
        let hmon = MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY);
        metrics_from_hmonitor(hmon).unwrap_or_else(MonitorMetrics::fallback_1080p)
    }
}

#[cfg(windows)]
pub fn query_window_monitor_metrics(hwnd_raw: isize) -> Option<MonitorMetrics> {
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        metrics_from_hmonitor(hmon)
    }
}

#[cfg(windows)]
pub fn in_move_size_loop(hwnd_raw: isize) -> bool {
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let tid = GetWindowThreadProcessId(hwnd, None);
        if tid == 0 {
            return false;
        }
        let mut info = GUITHREADINFO {
            cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        if GetGUIThreadInfo(tid, &mut info).is_ok() {
            (info.flags & GUI_INMOVESIZE).0 != 0
        } else {
            false
        }
    }
}

#[cfg(windows)]
pub fn window_client_physical_size(hwnd_raw: isize) -> Option<(u32, u32)> {
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let mut rc = RECT::default();
        if GetClientRect(hwnd, &mut rc).is_ok() {
            let w = (rc.right - rc.left).max(0) as u32;
            let h = (rc.bottom - rc.top).max(0) as u32;
            if w > 0 && h > 0 {
                return Some((w, h));
            }
        }
    }
    None
}

#[cfg(windows)]
pub fn center_window_in_monitor_work_area(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut _);
    let Some(m) = query_window_monitor_metrics(hwnd_raw) else {
        return;
    };
    unsafe {
        let mut rc = RECT::default();
        if GetWindowRect(hwnd, &mut rc).is_err() {
            return;
        }
        let win_w = rc.right - rc.left;
        let win_h = rc.bottom - rc.top;
        if win_w <= 0 || win_h <= 0 {
            return;
        }
        let x = m.work_left + ((m.work_w - win_w) / 2).max(0);
        let y = m.work_top + ((m.work_h - win_h) / 2).max(0);
        let _ = SetWindowPos(
            hwnd,
            None,
            x,
            y,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

#[cfg(windows)]
pub fn hwnd_from_raw(raw: RawWindowHandle) -> Option<isize> {
    match raw {
        RawWindowHandle::Win32(win) => Some(win.hwnd.get()),
        _ => None,
    }
}

/// Blocks the caller thread cleanly in the Windows kernel until the next DWM
/// compositor vertical blank (exact hardware VSync, zero timer jitter).
#[cfg(windows)]
pub fn wait_dwm_vsync() -> bool {
    unsafe { DwmFlush().is_ok() }
}

#[cfg(windows)]
pub fn apply_win32_window_icons(hwnd_raw: isize, dpi: u32) {
    use windows::core::PCWSTR;
    let hwnd = HWND(hwnd_raw as *mut _);
    let eff_dpi = dpi.clamp(96, 288);
    // tauri-winres embeds assets/orbsi.ico under Win32 resource ID 32512 (IDI_APPLICATION).
    let icon_res = PCWSTR(32512usize as *const u16);
    unsafe {
        let Ok(hmod) = GetModuleHandleW(None) else {
            return;
        };
        let big_w = GetSystemMetricsForDpi(SM_CXICON, eff_dpi).max(32);
        let big_h = GetSystemMetricsForDpi(SM_CYICON, eff_dpi).max(32);
        let sm_w = GetSystemMetricsForDpi(SM_CXSMICON, eff_dpi).max(16);
        let sm_h = GetSystemMetricsForDpi(SM_CYSMICON, eff_dpi).max(16);

        if let Ok(big) = LoadImageW(
            Some(hmod.into()),
            icon_res,
            IMAGE_ICON,
            big_w,
            big_h,
            LR_DEFAULTCOLOR | LR_SHARED,
        ) {
            if !big.is_invalid() {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_BIG as usize)),
                    Some(LPARAM(big.0 as isize)),
                );
            }
        }
        if let Ok(sm) = LoadImageW(
            Some(hmod.into()),
            icon_res,
            IMAGE_ICON,
            sm_w,
            sm_h,
            LR_DEFAULTCOLOR | LR_SHARED,
        ) {
            if !sm.is_invalid() {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_SMALL as usize)),
                    Some(LPARAM(sm.0 as isize)),
                );
            }
        }
    }
}

#[cfg(windows)]
pub fn apply_win11_frame(hwnd_raw: isize, is_dark: bool, border_rgb: u32) {
    use windows::Win32::Graphics::Dwm::DWMWINDOWATTRIBUTE;

    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let pref = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &pref as *const _ as *const _,
            std::mem::size_of_val(&pref) as u32,
        );

        let dark_val: i32 = if is_dark { 1 } else { 0 };
        // Windows 10 20H1+ & Windows 11 use attr 20; Win10 1903/1909 uses attr 19.
        if DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark_val as *const _ as *const _,
            std::mem::size_of_val(&dark_val) as u32,
        )
        .is_err()
        {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWINDOWATTRIBUTE(19),
                &dark_val as *const _ as *const _,
                std::mem::size_of_val(&dark_val) as u32,
            );
        }

        let r = (border_rgb >> 16) & 0xFF;
        let g = (border_rgb >> 8) & 0xFF;
        let b = border_rgb & 0xFF;
        let colorref: u32 = r | (g << 8) | (b << 16);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            &colorref as *const _ as *const _,
            std::mem::size_of_val(&colorref) as u32,
        );

        // Windows 10 frameless windows lack DWMWA_WINDOW_CORNER_PREFERENCE drop shadow:
        // enable clean CS_DROPSHADOW when running on Windows 10 (build < 22000).
        if is_windows_10_or_older() {
            use windows::Win32::UI::WindowsAndMessaging::{
                GetClassLongPtrW, SetClassLongPtrW, CS_DROPSHADOW, GCL_STYLE,
            };
            let style = GetClassLongPtrW(hwnd, GCL_STYLE);
            if (style & CS_DROPSHADOW.0 as usize) == 0 {
                let _ = SetClassLongPtrW(hwnd, GCL_STYLE, (style | CS_DROPSHADOW.0 as usize) as isize);
            }
        }
    }
}

#[cfg(windows)]
fn is_windows_10_or_older() -> bool {
    use std::sync::OnceLock;
    static IS_WIN10: OnceLock<bool> = OnceLock::new();
    *IS_WIN10.get_or_init(|| {
        use windows::core::PCWSTR;
        use windows::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
            REG_SZ, REG_VALUE_TYPE,
        };
        let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\0"
            .encode_utf16()
            .collect();
        let valname: Vec<u16> = "CurrentBuildNumber\0".encode_utf16().collect();
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                Some(0),
                KEY_READ,
                &mut hkey,
            )
            .is_err()
            {
                return false;
            }
            let mut buf = [0u16; 32];
            let mut len = (buf.len() * 2) as u32;
            let mut val_type = REG_VALUE_TYPE(0);
            let ok = RegQueryValueExW(
                hkey,
                PCWSTR(valname.as_ptr()),
                None,
                Some(&mut val_type),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut len),
            )
            .is_ok();
            let _ = RegCloseKey(hkey);
            if ok && val_type == REG_SZ && len >= 2 {
                let end = (len as usize / 2).saturating_sub(1);
                let s = String::from_utf16_lossy(&buf[..end]);
                if let Ok(build) = s.trim_end_matches('\0').parse::<u32>() {
                    return build < 22000;
                }
            }
            false
        }
    })
}

#[cfg(windows)]
pub fn get_window_rect(hwnd_raw: isize) -> Option<(i32, i32, i32, i32)> {
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        if IsIconic(hwnd).as_bool() {
            return None;
        }
        let mut rc = RECT::default();
        if GetWindowRect(hwnd, &mut rc).is_err() {
            return None;
        }
        // Reject Windows minimized sentinel coords (~ -32000, -32000)
        if rc.left < -10_000 && rc.top < -10_000 {
            return None;
        }
        let w = rc.right - rc.left;
        let h = rc.bottom - rc.top;
        if w <= 0 || h <= 0 {
            return None;
        }
        Some((rc.left, rc.top, w, h))
    }
}

#[cfg(windows)]
pub fn set_window_topmost(hwnd_raw: isize, topmost: bool) {
    use windows::Win32::UI::WindowsAndMessaging::{HWND_NOTOPMOST, HWND_TOPMOST, SWP_NOMOVE};
    let hwnd = HWND(hwnd_raw as *mut _);
    let insert_after = if topmost { HWND_TOPMOST } else { HWND_NOTOPMOST };
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            Some(insert_after),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

#[cfg(windows)]
pub fn move_window_clamped(hwnd_raw: isize, x: i32, y: i32, target_w: i32, target_h: i32) {
    let hwnd = HWND(hwnd_raw as *mut _);
    let m = unsafe {
        let hmon = MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST);
        metrics_from_hmonitor(hmon)
    }
    .or_else(|| query_window_monitor_metrics(hwnd_raw))
    .unwrap_or_else(query_primary_monitor_metrics);

    let max_x = m.work_left + (m.work_w - target_w).max(0);
    let max_y = m.work_top + (m.work_h - target_h).max(0);
    let cx = x.clamp(m.work_left, max_x);
    let cy = y.clamp(m.work_top, max_y);
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            None,
            cx,
            cy,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

/// Reads cumulative (in_bytes, out_bytes) across operational physical Ethernet/Wi-Fi adapters
/// via `GetIfTable2`, excluding loopback, tunnel, and filter drivers to avoid double counting.
#[cfg(windows)]
pub fn read_system_nic_totals() -> Option<(u64, u64)> {
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr).is_err() || table_ptr.is_null() {
            return None;
        }
        let num = (*table_ptr).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr() as *const MIB_IF_ROW2, num);
        let mut rx_total: u64 = 0;
        let mut tx_total: u64 = 0;
        for row in rows {
            if row.OperStatus != IfOperStatusUp {
                continue;
            }
            // MIB_IF_TYPE_ETHERNET_CSMACD = 6, IF_TYPE_IEEE80211 = 71
            if row.Type != 6 && row.Type != 71 {
                continue;
            }
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let is_hardware = (flags & 0x01) != 0;
            let is_filter = (flags & 0x02) != 0;
            if !is_hardware || is_filter {
                continue;
            }
            rx_total = rx_total.saturating_add(row.InOctets);
            tx_total = tx_total.saturating_add(row.OutOctets);
        }
        FreeMibTable(table_ptr as *const _);
        Some((rx_total, tx_total))
    }
}

#[cfg(windows)]
pub fn hide_window(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let _ = ShowWindow(hwnd, SW_HIDE);
    }
}

#[cfg(windows)]
pub fn show_and_focus_window(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        let _ = SetForegroundWindow(hwnd);
    }
}

/// Toggles window visibility from the system tray and returns `true` if now visible.
#[cfg(windows)]
pub fn toggle_window_visibility(hwnd_raw: isize) -> bool {
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        if IsWindowVisible(hwnd).as_bool() && !IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_HIDE);
            false
        } else {
            show_and_focus_window(hwnd_raw);
            true
        }
    }
}

#[cfg(windows)]
pub struct SingleInstanceGuard {
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
pub fn show_fatal_error(title: &str, message: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let msg_w: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(msg_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(windows)]
pub fn acquire_single_instance(window_title: &str) -> Option<SingleInstanceGuard> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;

    let name: Vec<u16> = "Local\\OrbsiSingleInstanceMutex\0".encode_utf16().collect();
    unsafe {
        let Ok(handle) = CreateMutexW(None, false, PCWSTR(name.as_ptr())) else {
            return None;
        };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let title_w: Vec<u16> = window_title
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            if let Ok(existing) = FindWindowW(PCWSTR::null(), PCWSTR(title_w.as_ptr())) {
                if !existing.0.is_null() {
                    let _ = AllowSetForegroundWindow(ASFW_ANY);
                    let _ = ShowWindow(existing, SW_RESTORE);
                    let _ = SetForegroundWindow(existing);
                }
            }
            let _ = windows::Win32::Foundation::CloseHandle(handle);
            return None;
        }
        Some(SingleInstanceGuard { handle })
    }
}
