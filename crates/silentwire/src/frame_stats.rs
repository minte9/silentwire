//! Frame-time statistics for NFR-005, enabled with `SILENTWIRE_FRAME_STATS=1`.
//!
//! NFR-005 counts frames rendered within 500 ms after a new snapshot is applied
//! ("during refresh"). Frame time is the CPU time spent in the application's UI
//! function (update and layout); GPU time is not included.

use std::time::Duration;

/// Frames within this time after a snapshot is applied are sampled.
pub const SAMPLE_WINDOW: Duration = Duration::from_millis(500);

/// Environment variable that enables statistics.
pub const ENV_VAR: &str = "SILENTWIRE_FRAME_STATS";

#[derive(Debug, Default)]
pub struct FrameStats {
    refreshes: usize,
    samples: Vec<Duration>,
}

impl FrameStats {
    /// Statistics are collected only if `SILENTWIRE_FRAME_STATS=1`.
    pub fn from_env() -> Option<FrameStats> {
        (std::env::var(ENV_VAR).as_deref() == Ok("1")).then(FrameStats::default)
    }

    /// Number of refreshes NFR-005 measures over; the summary is also printed after each
    /// such block, so measurements do not depend on a clean application exit.
    pub const REPORT_EVERY: usize = 60;

    /// Called when a new snapshot is applied to the view. Returns `true` after every
    /// [`Self::REPORT_EVERY`] refreshes.
    pub fn refresh_applied(&mut self) -> bool {
        self.refreshes += 1;
        self.refreshes.is_multiple_of(Self::REPORT_EVERY)
    }

    /// Records one frame; `since_applied` is the time since the last snapshot was
    /// applied (`None` before the first one).
    pub fn record(&mut self, frame_time: Duration, since_applied: Option<Duration>) {
        if since_applied.is_some_and(|t| t <= SAMPLE_WINDOW) {
            self.samples.push(frame_time);
        }
    }

    /// Summary line, or a note if nothing was sampled.
    pub fn summary(&self) -> String {
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        match (percentile(&sorted, 95), sorted.last()) {
            (Some(p95), Some(max)) => format!(
                "frame stats: {} refreshes, {} frames sampled, p95 {:.2} ms, max {:.2} ms",
                self.refreshes,
                sorted.len(),
                p95.as_secs_f64() * 1000.0,
                max.as_secs_f64() * 1000.0
            ),
            _ => format!(
                "frame stats: {} refreshes, no frames sampled",
                self.refreshes
            ),
        }
    }
}

/// Nearest-rank percentile of sorted samples.
fn percentile(sorted: &[Duration], p: usize) -> Option<Duration> {
    let rank = (p * sorted.len()).div_ceil(100).max(1);
    sorted.get(rank - 1).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    #[test]
    fn only_frames_within_the_window_after_a_refresh_are_sampled() {
        let mut stats = FrameStats::default();
        stats.record(ms(50), None); // before the first snapshot
        assert!(!stats.refresh_applied());
        stats.record(ms(10), Some(ms(0)));
        stats.record(ms(20), Some(ms(500)));
        stats.record(ms(90), Some(ms(501))); // outside the window
        assert_eq!(stats.samples, vec![ms(10), ms(20)]);
        assert_eq!(
            stats.summary(),
            "frame stats: 1 refreshes, 2 frames sampled, p95 20.00 ms, max 20.00 ms"
        );
    }

    #[test]
    fn nearest_rank_p95() {
        let sorted: Vec<Duration> = (1..=20).map(ms).collect();
        assert_eq!(percentile(&sorted, 95), Some(ms(19)));
        assert_eq!(percentile(&[], 95), None);
    }

    #[test]
    fn empty_summary_is_explicit() {
        assert_eq!(
            FrameStats::default().summary(),
            "frame stats: 0 refreshes, no frames sampled"
        );
    }

    #[test]
    fn reports_after_every_block_of_refreshes() {
        let mut stats = FrameStats::default();
        let reports = (0..120).filter(|_| stats.refresh_applied()).count();
        assert_eq!(reports, 2);
    }
}
