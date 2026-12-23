// Test the actual patched sweep detector with synthetic per-second counters.
// Concord is a pinned path dependency outside the Orbsi workspace.
#[path = "../../../target/concord-src/crates/tunnel/src/udp/silence.rs"]
mod silence;
