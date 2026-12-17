#![windows_subsystem = "windows"]
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    orbsi_ui::run_windows()
}
#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    orbsi_ui::run_macos()
}
#[cfg(not(any(windows, target_os = "macos")))]
fn main() {
    eprintln!("请通过 Native Shell 的 Android 宿主运行 Orbsi。");
}
