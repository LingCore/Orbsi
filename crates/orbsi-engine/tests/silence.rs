// Test the actual patched silence detector with synthetic traffic and timestamps.
// Concord is a pinned path dependency outside the Orbsi workspace.
#[path = "../../../target/concord-src/crates/tunnel/src/udp/silence.rs"]
mod silence;

#[test]
fn burst_with_no_replies_does_not_recycle_a_new_association() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let monitor = silence::Monitor::default();
    let upload = AtomicU64::new(0);
    let download = AtomicU64::new(0);
    for i in 1..=1024 {
        upload.store(i, Ordering::Relaxed);
        assert!(!monitor.stalled(&upload, &download));
    }
    download.store(1, Ordering::Relaxed);
    assert!(!monitor.stalled(&upload, &download));
}
