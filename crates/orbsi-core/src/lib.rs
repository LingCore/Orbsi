#[cfg(not(target_os = "android"))]
pub mod diagnostics;
pub mod config;
pub mod core_binary;
pub mod global_rules;
pub mod helper_proto;
pub mod mihomo;
pub mod parser;
pub mod providers;
pub mod quality;
mod rule_bundle;
pub mod updater;
pub mod win_net;

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "android")]
pub mod android;
#[cfg(target_os = "android")]
pub use android::{
    InstalledApp, finish_activity, keep_tile_jni_symbols, list_installed_apps,
    refresh_tile_from_disk,
};
