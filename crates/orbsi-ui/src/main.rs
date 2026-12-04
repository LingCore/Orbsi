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

use app::{OrbsiApp, MAIN_WINDOW_TITLE, MINI_WINDOW_TITLE};
use assets::{register_sarasa_fonts, FONT_REGULAR};

fn main() -> iced::Result {
    #[cfg(windows)]
    window_win::enable_per_monitor_dpi_awareness();

    #[cfg(windows)]
    let _single_instance = match window_win::acquire_single_instance(MAIN_WINDOW_TITLE, MINI_WINDOW_TITLE) {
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

    iced::daemon(OrbsiApp::boot, OrbsiApp::update, OrbsiApp::view)
        .title(OrbsiApp::title)
        .theme(OrbsiApp::theme)
        .scale_factor(OrbsiApp::scale_factor)
        .subscription(OrbsiApp::subscription)
        .default_font(FONT_REGULAR)
        .antialiasing(true)
        .run()
}
