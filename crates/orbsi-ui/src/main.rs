#![windows_subsystem = "windows"]
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    orbsi_ui::run_windows()
}
#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    use nsh_platform_macos::{AppOptions, AppSource, Root, run_app};
    run_app(
        AppSource::Rust(Root::of::<orbsi_ui::desktop::Orbsi>()),
        AppOptions {
            app_id: "dev.lingcore.orbsi".into(),
            title: "Orbsi".into(),
            ..Default::default()
        },
    )
}
#[cfg(not(any(windows, target_os = "macos")))]
fn main() {
    eprintln!("请通过 Native Shell 的 Android 宿主运行 Orbsi。");
}
