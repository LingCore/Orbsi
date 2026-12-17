mod app;
mod controls;
pub mod desktop;
mod drawing;
#[cfg(windows)]
mod file_dialog;
mod format;
mod globe;
mod icons;
mod panes;
mod profile_work;
mod screens;
mod theme;
mod window_plan;
#[cfg(windows)]
mod window_win;

#[cfg(windows)]
pub fn run_windows() -> std::process::ExitCode {
    use nsh_platform_windows::{AppOptions, AppSource, Root, run_app};
    let option = |flag: &str| std::env::args().any(|arg| arg.eq_ignore_ascii_case(flag));
    if option("--quit") {
        return if window_win::request_running_instance_quit() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        };
    }
    window_win::enable_per_monitor_dpi_awareness();
    let Some(_instance) = window_win::acquire_single_instance(
        app::MAIN_WINDOW_TITLE,
        app::MINI_WINDOW_TITLE,
        option("--autostart"),
    ) else {
        return std::process::ExitCode::SUCCESS;
    };
    run_app(
        AppSource::Rust(Root::of::<desktop::Orbsi>()),
        AppOptions {
            app_id: "Orbsi".into(),
            title: "Orbsi Desktop Host".into(),
            ..Default::default()
        },
    )
}

#[cfg(target_os = "macos")]
pub fn run_macos() -> std::process::ExitCode {
    use nsh_platform_macos::{AppOptions, AppSource, Root, run_app};
    let silent = std::env::args().any(|arg| arg.eq_ignore_ascii_case("--autostart"));
    let _instance_guard = match orbsi_core::config::AppPaths::default_app() {
        Ok(paths) => match orbsi_core::macos::acquire_data_dir_instance_lock(&paths.runtime_dir) {
            Some(lock) => Some(lock),
            None => {
                if !silent {
                    orbsi_core::macos::activate_running_bundle();
                }
                return std::process::ExitCode::SUCCESS;
            }
        },
        Err(_) => None,
    };
    run_app(
        AppSource::Rust(Root::of::<desktop::Orbsi>()),
        AppOptions {
            app_id: "dev.lingcore.orbsi".into(),
            title: "Orbsi".into(),
            ..Default::default()
        },
    )
}

use nsh_core::prelude::{native_module, Registry};

#[native_module("orbsi/native")]
fn native(registry: &mut Registry) {
    #[cfg(target_os = "android")]
    orbsi_core::keep_tile_jni_symbols();
    registry.register::<desktop::Orbsi>();
}
