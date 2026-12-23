//! The native engine and desktop UI share the same in-memory ranking window.
use crate::config::{DelayError, DelayResult};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NodeDelay {
    pub ms: Option<u32>,
    pub err: Option<DelayError>,
    recent: [u32; 8],
    last: Option<Instant>,
}

impl NodeDelay {
    pub fn apply(&mut self, result: DelayResult) {
        if self.expired() {
            self.recent = [0; 8];
        }
        self.last = Some(Instant::now());
        self.recent.rotate_right(1);
        // Zero is unused. Successful controller probes have strictly positive delay.
        self.recent[0] = result.unwrap_or(u32::MAX);
        match result {
            Ok(ms) => {
                self.ms = Some(ms);
                self.err = None;
            }
            Err(err) => {
                self.ms = None;
                self.err = Some(err);
            }
        }
    }

    fn expired(&self) -> bool {
        self.last
            .is_some_and(|at| at.elapsed() >= Duration::from_secs(1800))
    }

    // Keep visible latency literal. Rank on typical RTT, recurring spikes and
    // a bounded failure cost that falls as fresh successful samples arrive.
    pub fn score(&self) -> Option<u32> {
        let ms = self.ms?;
        if self.expired() {
            return None;
        }
        let mut sorted = self.recent;
        sorted.sort_unstable();
        let used = sorted.partition_point(|&v| v == 0);
        let end = sorted.partition_point(|&v| v < u32::MAX);
        let good = &sorted[used..end];
        if good.is_empty() {
            return Some(ms);
        }
        let median = good[(good.len() - 1) / 2];
        let recurring = good[good.len().saturating_sub(2)];
        let penalty = 800 * (sorted.len() - end) / (sorted.len() - used);
        Some(median.max(recurring).saturating_add(penalty as u32))
    }
}

pub fn is_ai_restricted_region_code(code: &str) -> bool {
    matches!(
        code.trim().to_ascii_uppercase().as_str(),
        "CN" | "HK" | "MO" | "RU" | "BY" | "KP" | "IR" | "SY" | "CU"
    )
}

impl From<DelayResult> for NodeDelay {
    fn from(value: DelayResult) -> Self {
        let mut delay = Self::default();
        delay.apply(value);
        delay
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn stability_rank_penalizes_recurring_spikes_and_recovers_after_success() {
        use super::{DelayError, NodeDelay};
        let mut d = NodeDelay::default();
        for ms in [30, 30, 900, 30] {
            d.apply(Ok(ms));
        }
        assert_eq!(d.score(), Some(30));
        d.apply(Ok(850));
        d.apply(Ok(30));
        assert_eq!(d.score(), Some(850));
        d.apply(Err(DelayError::TimedOut));
        assert_eq!(d.score(), None);
        d.apply(Ok(25));
        assert!(d.score().unwrap() > 850);
        for _ in 0..8 {
            d.apply(Ok(25));
        }
        assert_eq!(d.score(), Some(25));
        d.last = Some(std::time::Instant::now() - std::time::Duration::from_secs(1801));
        assert_eq!(d.score(), None);
        d.apply(Ok(80));
        assert_eq!(d.score(), Some(80));
    }
}
