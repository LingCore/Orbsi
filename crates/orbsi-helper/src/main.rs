#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod security;

#[cfg(windows)]
mod win_service;

#[cfg(target_os = "macos")]
mod mac_service;

fn main() {
    #[cfg(windows)]
    std::process::exit(win_service::entry());
    #[cfg(target_os = "macos")]
    std::process::exit(mac_service::entry());
}
