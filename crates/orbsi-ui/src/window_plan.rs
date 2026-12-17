use orbsi_core::config::MiniStyle;

/// Base desktop design-space dimensions: refined portrait instrument panel (424 x 592, exact multiples of 8).
///
/// Vertical rhythm (sleek desktop proportions, symmetric 40pt top/bottom caps):
/// - Titlebar:          40 pt  (24x24 brand logo & 28x28 crisp controls)
/// - Unified Hero:     108 pt+ (88x88 globe + airy status & telemetry, expands cleanly for AI badge)
/// - Lower workspace:  404 pt  -> Mode 36 + AI bar 30 + Subhead 32 + Search 34 + ~7x38 Node rows
/// - Bottom footer:     40 pt  (3-segment view switcher + Theme pill)
///
/// Total:              424 x 592 design pt (freely resizable on desktop)
pub const DESIGN_WIDTH: f32 = 424.0;
pub const DESIGN_HEIGHT: f32 = 592.0;

/// Minimum logical size for desktop resizing (scaled by `app_scale_factor`).
pub const MIN_WINDOW_WIDTH: f32 = 392.0;
pub const MIN_WINDOW_HEIGHT: f32 = 480.0;

/// Single source of truth for the Settings -> 界面缩放 segmented selector & F6 shortcut cycle.
pub const SCALE_PRESETS: [(Option<u16>, &str); 5] = [
    (None, "自动"),
    (Some(85), "85%"),
    (Some(100), "100%"),
    (Some(110), "110%"),
    (Some(125), "125%"),
];

/// Design-space distance from the Windows main window's right edge to the center of the shrink (PiP) button:
/// Right border 1 + right pad 6 + close 28 + gap 2 + min 28 + gap 2 + half mini 14 = 81 from right.
#[cfg_attr(not(windows), allow(dead_code))]
pub const MAIN_SHRINK_RIGHT_OFFSET: f32 = 81.0;
#[cfg_attr(not(windows), allow(dead_code))]
pub const MAIN_SHRINK_CENTER_Y: f32 = 20.0;

/// Tokline-style floating speed strip design dimensions (clean multiples of 4).
/// Compact = 176x32 (above Windows SM_CYMIN floor); Meter = 120x44 (narrow stacked card).
pub const MINI_COMPACT_W: f32 = 176.0;
pub const MINI_COMPACT_H: f32 = 32.0;
pub const MINI_METER_W: f32 = 120.0;
pub const MINI_METER_H: f32 = 44.0;

pub fn mini_design_size(style: MiniStyle) -> (f32, f32) {
    match style {
        MiniStyle::Compact => (MINI_COMPACT_W, MINI_COMPACT_H),
        MiniStyle::Meter => (MINI_METER_W, MINI_METER_H),
    }
}

/// Center of the hover-overlay expand button inside the mini strip (design pt from top-left).
/// Matches `screens.rs` (`.left(s.p(2.)).w(s.p(22.))`, center `x = 13.0`) so button-on-button
/// swap aligns clicking again without moving the cursor.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn mini_expand_center(style: MiniStyle) -> (f32, f32) {
    match style {
        MiniStyle::Compact => (13.0, MINI_COMPACT_H * 0.5),
        MiniStyle::Meter => (13.0, 11.0),
    }
}

/// Clamps `(x, y, w, h)` in physical screen pixels inside the given monitor's work area.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn clamp_to_work_area(
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    mon: MonitorMetrics,
) -> (i32, i32) {
    let max_x = mon.work_left + (mon.work_w - w).max(0);
    let max_y = mon.work_top + (mon.work_h - h).max(0);
    (x.clamp(mon.work_left, max_x), y.clamp(mon.work_top, max_y))
}

/// Places the mini strip so its expand button lands directly on the main window's shrink button
/// (`main_origin + (main_phys_w - MAIN_SHRINK_RIGHT_OFFSET * eff, MAIN_SHRINK_CENTER_Y * eff)`),
/// clamped inside `mon`'s work area. Works accurately even after user window resizing.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn place_mini_on_shrink_button(
    main_origin: (i32, i32),
    main_phys_w: i32,
    style: MiniStyle,
    eff: f32,
    mon: MonitorMetrics,
) -> (i32, i32, i32, i32) {
    let (dw, dh) = mini_design_size(style);
    let mini_w = (dw * eff).round() as i32;
    let mini_h = (dh * eff).round() as i32;
    let (ex, ey) = mini_expand_center(style);
    let shrink_x = main_phys_w - (MAIN_SHRINK_RIGHT_OFFSET * eff).round() as i32;
    let anchor_x = main_origin.0 + shrink_x;
    let anchor_y = main_origin.1 + (MAIN_SHRINK_CENTER_Y * eff).round() as i32;
    let raw_x = anchor_x - (ex * eff).round() as i32;
    let raw_y = anchor_y - (ey * eff).round() as i32;
    let (cx, cy) = clamp_to_work_area(raw_x, raw_y, mini_w, mini_h, mon);
    (cx, cy, mini_w, mini_h)
}

/// Computes the main window's top-left origin when expanding from the mini strip at `mini_origin`
/// so the main window's shrink button lands directly under the mini strip's expand button,
/// clamped cleanly into `mon`'s work area.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn place_main_on_expand_button(
    mini_origin: (i32, i32),
    main_phys_size: (i32, i32),
    style: MiniStyle,
    mini_eff: f32,
    main_eff: f32,
    mon: MonitorMetrics,
) -> (i32, i32) {
    let (ex, ey) = mini_expand_center(style);
    let expand_screen_x = mini_origin.0 + (ex * mini_eff).round() as i32;
    let expand_screen_y = mini_origin.1 + (ey * mini_eff).round() as i32;
    let (main_w, main_h) = main_phys_size;
    let shrink_x = main_w - (MAIN_SHRINK_RIGHT_OFFSET * main_eff).round() as i32;
    let raw_x = expand_screen_x - shrink_x;
    let raw_y = expand_screen_y - (MAIN_SHRINK_CENTER_Y * main_eff).round() as i32;
    clamp_to_work_area(raw_x, raw_y, main_w, main_h, mon)
}

/// Safe work-area envelope ratios so the window never crowds or clips behind the taskbar/dock
/// even on high-DPI small laptops (e.g., 1920x1080 @ 150%/200% or 1366x768 @ 125%).
const MAX_WORK_WIDTH_RATIO: f32 = 0.72;
const MAX_WORK_HEIGHT_RATIO: f32 = 0.84;

const MIN_APP_SCALE: f32 = 0.70;
const MAX_APP_SCALE: f32 = 1.50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorMetrics {
    pub phys_w: i32,
    pub phys_h: i32,
    pub work_left: i32,
    pub work_top: i32,
    pub work_w: i32,
    pub work_h: i32,
    pub dpi: u32,
}

impl MonitorMetrics {
    pub fn fallback_1080p() -> Self {
        Self {
            phys_w: 1920,
            phys_h: 1080,
            work_left: 0,
            work_top: 0,
            work_w: 1920,
            work_h: 1032,
            dpi: 96,
        }
    }

    pub fn dpi_scale(self) -> f32 {
        (self.dpi.clamp(96, 288) as f32) / 96.0
    }

    pub fn dpi_percent(self) -> u32 {
        (self.dpi_scale() * 100.0).round() as u32
    }

    pub fn work_logical_size(self) -> (f32, f32) {
        let s = self.dpi_scale();
        (
            (self.work_w.max(640) as f32) / s,
            (self.work_h.max(480) as f32) / s,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DisplayPlan {
    pub monitor: MonitorMetrics,
    pub text_scale_percent: u32,
    pub app_scale_factor: f32,
    pub effective_scale_percent: u32,
    pub target_phys_w: u32,
    pub target_phys_h: u32,
    pub clamped_by_screen: bool,
}

impl DisplayPlan {
    /// Human-readable summary shown in Settings -> 界面缩放 on Windows.
    pub fn summary_zh(self) -> String {
        let app_pct = (self.app_scale_factor * 100.0).round() as u32;
        let note = if self.clamped_by_screen {
            "（已适配当前屏幕）"
        } else {
            ""
        };
        format!(
            "{}×{} · 系统 {}% · 应用 {}% · 实际 {}%{note}",
            self.monitor.phys_w,
            self.monitor.phys_h,
            self.monitor.dpi_percent(),
            app_pct,
            self.effective_scale_percent
        )
    }

    /// Human-readable summary shown in Settings -> 界面缩放 on macOS.
    #[cfg(any(target_os = "macos", test))]
    pub fn summary_macos_zh(self) -> String {
        let app_pct = (self.app_scale_factor * 100.0).round() as u32;
        let dpi_pct = self.monitor.dpi_percent();
        let note = if self.clamped_by_screen {
            "（已适配当前屏幕）"
        } else {
            ""
        };
        if dpi_pct >= 200 {
            format!(
                "{}×{} · Retina {}% · 应用 {}%{note}",
                self.monitor.phys_w, self.monitor.phys_h, dpi_pct, app_pct
            )
        } else {
            format!(
                "{}×{} · 系统 {}% · 应用 {}%{note}",
                self.monitor.phys_w, self.monitor.phys_h, dpi_pct, app_pct
            )
        }
    }

    pub fn effective_scale(self) -> f32 {
        self.monitor.dpi_scale() * self.app_scale_factor
    }
}

/// Computes the adaptive desktop application scale for the given monitor and optional user override.
///
/// Native Shell is per-monitor DPI aware and renders all coordinates in logical DIPs, so the OS
/// display scaling (100% / 125% / 150% / 200%) already defines the user's preferred physical scale.
/// Auto mode therefore preserves crisp 1.00x native pixel alignment (never stacking Windows
/// `TextScaleFactor` on top of HiDPI scaling, which previously caused bloated 173%–224% chrome and
/// text overflow on 2560x1600 @ 150% displays), lifts only unscaled 4K displays (`work_h_log >= 1800`)
/// to 1.25x, and clamps safely inside `72% W x 84% H` of the monitor's logical work area.
pub fn plan_for_monitor(
    monitor: MonitorMetrics,
    text_scale_percent: u32,
    ui_scale_pref: Option<u16>,
) -> DisplayPlan {
    let tsf = text_scale_percent.clamp(100, 225);
    let dpi_scale = monitor.dpi_scale();
    let (work_w_log, work_h_log) = monitor.work_logical_size();

    let desired_app_scale = match ui_scale_pref {
        Some(pct) => (pct.clamp(75, 150) as f32) / 100.0,
        None => {
            if work_h_log >= 1800.0 {
                1.25
            } else {
                1.00
            }
        }
    };

    let max_by_w = (work_w_log * MAX_WORK_WIDTH_RATIO) / DESIGN_WIDTH;
    let max_by_h = (work_h_log * MAX_WORK_HEIGHT_RATIO) / DESIGN_HEIGHT;
    let work_cap = max_by_w.min(max_by_h).max(MIN_APP_SCALE);

    let clamped_by_screen = desired_app_scale > work_cap + 0.005;

    // Quantize to 0.01 steps so floating-point noise never triggers needless window resizes.
    let clamped = desired_app_scale
        .min(work_cap)
        .clamp(MIN_APP_SCALE, MAX_APP_SCALE);
    let app_scale_factor = ((clamped * 100.0) + 1e-4).floor() / 100.0;

    let effective = dpi_scale * app_scale_factor;
    let target_phys_w = (DESIGN_WIDTH * effective).round() as u32;
    let target_phys_h = (DESIGN_HEIGHT * effective).round() as u32;
    let effective_scale_percent =
        ((f64::from(dpi_scale) * f64::from(app_scale_factor) * 100.0) + 1e-4).round() as u32;

    DisplayPlan {
        monitor,
        text_scale_percent: tsf,
        app_scale_factor,
        effective_scale_percent,
        target_phys_w,
        target_phys_h,
        clamped_by_screen,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mon(pw: i32, ph: i32, dpi: u32) -> MonitorMetrics {
        MonitorMetrics {
            phys_w: pw,
            phys_h: ph,
            work_left: 0,
            work_top: 0,
            work_w: pw,
            work_h: ph - ((48.0 * dpi as f32 / 96.0).round() as i32),
            dpi,
        }
    }

    #[test]
    fn keeps_clean_native_1x_on_2560x1600_at_150_dpi_without_text_scale_bloat() {
        for tsf in [100, 120, 130, 150] {
            let p = plan_for_monitor(mon(2560, 1600, 144), tsf, None);
            assert!((p.app_scale_factor - 1.00).abs() < 0.001);
            assert_eq!(p.effective_scale_percent, 150);
            assert_eq!((p.target_phys_w, p.target_phys_h), (636, 888));
            assert!(!p.clamped_by_screen);
            assert!(p.target_phys_h <= (p.monitor.work_h as f32 * 0.85) as u32);
        }
    }

    #[test]
    fn preserves_exact_1x_hinting_on_1080p_1440p_and_768p() {
        for (w, h, dpi) in [(1920, 1080, 96), (1366, 768, 96), (2560, 1440, 120)] {
            let p = plan_for_monitor(mon(w, h, dpi), 100, None);
            assert!((p.app_scale_factor - 1.0).abs() < 0.001);
            assert!(!p.clamped_by_screen);
        }
    }

    #[test]
    fn clamps_safely_on_tight_high_dpi_1080p_screens() {
        let p200 = plan_for_monitor(mon(1920, 1080, 192), 100, None);
        assert!(p200.clamped_by_screen);
        assert!(p200.target_phys_h <= (p200.monitor.work_h as f32 * 0.86) as u32);
        assert!(p200.app_scale_factor >= 0.70 && p200.app_scale_factor <= 0.74);

        let p150 = plan_for_monitor(mon(1920, 1080, 144), 130, None);
        assert!(p150.clamped_by_screen);
        assert!(p150.target_phys_h <= (p150.monitor.work_h as f32 * 0.85) as u32);
        assert!(p150.app_scale_factor >= 0.94 && p150.app_scale_factor <= 0.96);
    }

    #[test]
    fn lifts_unscaled_4k_and_honors_manual_presets() {
        let p4k100 = plan_for_monitor(mon(3840, 2160, 96), 100, None);
        assert!((p4k100.app_scale_factor - 1.25).abs() < 0.001);

        let p4k150 = plan_for_monitor(mon(3840, 2160, 144), 100, None);
        assert!((p4k150.app_scale_factor - 1.00).abs() < 0.001);

        let compact = plan_for_monitor(mon(2560, 1600, 144), 130, Some(85));
        assert!((compact.app_scale_factor - 0.85).abs() < 0.001);
        assert_eq!(compact.effective_scale_percent, 128);

        let legacy90 = plan_for_monitor(mon(2560, 1600, 144), 130, Some(90));
        assert!((legacy90.app_scale_factor - 0.90).abs() < 0.001);
        assert_eq!(legacy90.effective_scale_percent, 135);

        let comfy = plan_for_monitor(mon(2560, 1600, 144), 130, Some(110));
        assert!((comfy.app_scale_factor - 1.10).abs() < 0.001);
        assert_eq!(comfy.effective_scale_percent, 165);
    }

    #[test]
    fn mini_button_on_button_swap_round_trips_for_default_and_resized_main_windows() {
        let m = mon(2560, 1600, 144);
        let eff = 1.50_f32;
        for style in [MiniStyle::Compact, MiniStyle::Meter] {
            for main_size in [
                ((DESIGN_WIDTH * eff).round() as i32, (DESIGN_HEIGHT * eff).round() as i32),
                (760, 1020),
            ] {
                let main_origin = (920, 280);
                let (mx, my, mw, mh) =
                    place_mini_on_shrink_button(main_origin, main_size.0, style, eff, m);
                let (ex, ey) = mini_expand_center(style);
                let expected_shrink_x =
                    main_origin.0 + main_size.0 - (MAIN_SHRINK_RIGHT_OFFSET * eff).round() as i32;
                assert_eq!(mx + (ex * eff).round() as i32, expected_shrink_x);
                assert_eq!(
                    my + (ey * eff).round() as i32,
                    main_origin.1 + (MAIN_SHRINK_CENTER_Y * eff).round() as i32
                );
                assert!(mw > 0 && mh > 0);
                let back = place_main_on_expand_button((mx, my), main_size, style, eff, eff, m);
                assert_eq!(back, main_origin);
                let corner_back =
                    place_main_on_expand_button((2400, 1480), main_size, style, eff, eff, m);
                assert!(corner_back.0 + main_size.0 <= m.work_left + m.work_w);
                assert!(corner_back.1 + main_size.1 <= m.work_top + m.work_h);
            }
        }
    }
}
