pub mod config;
pub mod core_binary;
pub mod global_rules;
pub mod helper_proto;
pub mod mihomo;
pub mod parser;
pub mod providers;
mod rule_bundle;
pub mod updater;
pub mod win_net;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
pub use android::{finish_activity, keep_tile_jni_symbols, refresh_tile_from_disk};
