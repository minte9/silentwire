//! Duration statistics for `--bench`.

use std::time::Duration;

/// Summary statistics over a set of durations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub min: Duration,
    pub median: Duration,
    pub p95: Duration,
    pub max: Duration,
}

/// Computes min, median, 95th percentile and max using the nearest-rank method:
/// the p-th percentile is the value at rank `ceil(p/100 × n)` in sorted order.
///
/// Returns `None` for an empty input.
pub fn summarize(samples: &[Duration]) -> Option<Summary> {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    Some(Summary {
        min: *sorted.first()?,
        median: nearest_rank(&sorted, 50)?,
        p95: nearest_rank(&sorted, 95)?,
        max: *sorted.last()?,
    })
}

fn nearest_rank(sorted: &[Duration], percentile: usize) -> Option<Duration> {
    let rank = (percentile * sorted.len()).div_ceil(100).max(1);
    sorted.get(rank - 1).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(values: &[u64]) -> Vec<Duration> {
        values.iter().map(|&v| Duration::from_millis(v)).collect()
    }

    #[test]
    fn empty_input_has_no_summary() {
        assert_eq!(summarize(&[]), None);
    }

    #[test]
    fn single_sample() {
        let s = summarize(&ms(&[7])).unwrap();
        assert_eq!(
            (s.min, s.median, s.p95, s.max),
            (ms(&[7])[0], ms(&[7])[0], ms(&[7])[0], ms(&[7])[0])
        );
    }

    #[test]
    fn nearest_rank_on_unsorted_input() {
        // 1..=20 shuffled: median rank ceil(10) = 10, p95 rank ceil(19) = 19.
        let s = summarize(&ms(&[
            20, 3, 1, 19, 2, 18, 4, 17, 5, 16, 6, 15, 7, 14, 8, 13, 9, 12, 10, 11,
        ]))
        .unwrap();
        assert_eq!(s.min, Duration::from_millis(1));
        assert_eq!(s.median, Duration::from_millis(10));
        assert_eq!(s.p95, Duration::from_millis(19));
        assert_eq!(s.max, Duration::from_millis(20));
    }

    #[test]
    fn thirty_samples_p95_is_rank_29() {
        let values: Vec<u64> = (1..=30).collect();
        let s = summarize(&ms(&values)).unwrap();
        assert_eq!(s.median, Duration::from_millis(15));
        assert_eq!(s.p95, Duration::from_millis(29));
    }
}
