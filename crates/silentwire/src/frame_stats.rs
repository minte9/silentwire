//! Frame-time statistics for NFR-005, enabled with `SILENTWIRE_FRAME_STATS=1`.
//!
//! NFR-005 counts frames rendered within 500 ms after a new snapshot is applied
//! ("during refresh"). The frame time is eframe's CPU time per frame, which covers the
//! application's UI code and rendering (excluding waiting for vsync). eframe reports
//! it one frame later, so each value is attributed to the frame it describes.
//!
//! Statistics are reported per block of [`FrameStats::REPORT_EVERY`] refreshes. The
//! first refresh after start is excluded as warm-up (window and GPU setup).

use std::time::Duration;

/// Frames within this time after a snapshot is applied are sampled.
pub const SAMPLE_WINDOW: Duration = Duration::from_millis(500);

/// Environment variable that enables statistics.
pub const ENV_VAR: &str = "SILENTWIRE_FRAME_STATS";

#[derive(Debug, Default)]
pub struct FrameStats {
    warmed_up: bool,
    block_refreshes: usize,
    samples: Vec<Duration>,
}

impl FrameStats {
    /// Number of refreshes per reported block (NFR-005 measures 60).
    pub const REPORT_EVERY: usize = 60;

    /// Statistics are collected only if `SILENTWIRE_FRAME_STATS=1`.
    pub fn from_env() -> Option<FrameStats> {
        (std::env::var(ENV_VAR).as_deref() == Ok("1")).then(FrameStats::default)
    }

    /// Called when a new snapshot is applied, after the previous frame was recorded.
    /// Returns the report for a completed block of refreshes, which then restarts.
    pub fn refresh_applied(&mut self) -> Option<String> {
        if !self.warmed_up {
            self.warmed_up = true;
            return None;
        }
        let report = (self.block_refreshes == Self::REPORT_EVERY).then(|| {
            let report = self.summary();
            self.samples.clear();
            self.block_refreshes = 0;
            report
        });
        self.block_refreshes += 1;
        report
    }

    /// Records the CPU time of a frame; `since_applied` is the time between applying the
    /// last snapshot and that frame (`None` before the first snapshot).
    pub fn record(&mut self, frame_time: Duration, since_applied: Option<Duration>) {
        if self.block_refreshes > 0 && since_applied.is_some_and(|t| t <= SAMPLE_WINDOW) {
            self.samples.push(frame_time);
        }
    }

    /// Summary of the current block.
    pub fn summary(&self) -> String {
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        match (percentile(&sorted, 95), sorted.last()) {
            (Some(p95), Some(max)) => format!(
                "frame stats: {} refreshes, {} frames sampled, p95 {:.2} ms, max {:.2} ms",
                self.block_refreshes,
                sorted.len(),
                p95.as_secs_f64() * 1000.0,
                max.as_secs_f64() * 1000.0
            ),
            _ => format!(
                "frame stats: {} refreshes, no frames sampled",
                self.block_refreshes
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
    fn first_refresh_is_warm_up_and_not_sampled() {
        let mut stats = FrameStats::default();
        assert_eq!(stats.refresh_applied(), None); // warm-up
        stats.record(ms(99), Some(ms(0)));
        assert!(stats.samples.is_empty());
        assert_eq!(stats.refresh_applied(), None); // first counted refresh
        stats.record(ms(10), Some(ms(0)));
        assert_eq!(stats.samples, vec![ms(10)]);
    }

    #[test]
    fn only_frames_within_the_window_after_a_refresh_are_sampled() {
        let mut stats = FrameStats::default();
        stats.refresh_applied();
        stats.refresh_applied();
        stats.record(ms(10), Some(ms(0)));
        stats.record(ms(20), Some(ms(500)));
        stats.record(ms(90), Some(ms(501)));
        stats.record(ms(90), None);
        assert_eq!(stats.samples, vec![ms(10), ms(20)]);
        assert_eq!(
            stats.summary(),
            "frame stats: 1 refreshes, 2 frames sampled, p95 20.00 ms, max 20.00 ms"
        );
    }

    #[test]
    fn block_report_includes_frames_of_the_last_refresh_and_then_resets() {
        let mut stats = FrameStats::default();
        stats.refresh_applied(); // warm-up
        let mut reports = Vec::new();
        for refresh in 1..=FrameStats::REPORT_EVERY + 1 {
            if let Some(report) = stats.refresh_applied() {
                reports.push(report);
            }
            // The frame after refresh 60 is the slowest; it must be in the report.
            let frame = if refresh == FrameStats::REPORT_EVERY {
                ms(77)
            } else {
                ms(5)
            };
            if refresh <= FrameStats::REPORT_EVERY {
                stats.record(frame, Some(ms(10)));
            }
        }
        assert_eq!(
            reports,
            vec!["frame stats: 60 refreshes, 60 frames sampled, p95 5.00 ms, max 77.00 ms"]
        );
        assert!(stats.samples.is_empty(), "samples reset after the report");
        assert_eq!(stats.block_refreshes, 1);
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
}
