#![windows_subsystem = "windows"]

mod app;
mod assets;
mod file_dialog;
mod globe;
mod icons;
mod styles;
mod theme;
mod tray;
mod window_plan;
mod window_win;

use iced::{window, Size};

use app::OrbsiApp;
use assets::{register_sarasa_fonts, FONT_REGULAR};
use window_plan::{DESIGN_HEIGHT, DESIGN_WIDTH};

fn main() -> iced::Result {
    #[cfg(windows)]
    window_win::enable_per_monitor_dpi_awareness();

    #[cfg(windows)]
    let _single_instance = match window_win::acquire_single_instance("Orbsi") {
        Some(guard) => guard,
        None => return Ok(()),
    };

    if let Err(err) = register_sarasa_fonts() {
        #[cfg(windows)]
        window_win::show_fatal_error("Orbsi 字体加载失败", &err);
        #[cfg(not(windows))]
        eprintln!("{err}");
        return Ok(());
    }

    let win_settings = window::Settings {
        size: Size::new(DESIGN_WIDTH, DESIGN_HEIGHT),
        position: window::Position::Centered,
        resizable: false,
        decorations: false,
        transparent: false,
        exit_on_close_request: false,
        // On Windows, leave winit's single-bitmap icon unset so the window inherits the
        // embedded multi-resolution orbsi.ico (ID 32512), refined per-DPI via WM_SETICON.
        icon: None,
        ..window::Settings::default()
    };

    iced::application(OrbsiApp::boot, OrbsiApp::update, OrbsiApp::view)
        .title(OrbsiApp::title)
        .theme(OrbsiApp::theme)
        .scale_factor(OrbsiApp::scale_factor)
        .subscription(OrbsiApp::subscription)
        .default_font(FONT_REGULAR)
        .antialiasing(true)
        .window(win_settings)
        .run()
}
