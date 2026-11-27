//! The collector thread: takes snapshots off the UI thread and publishes the latest.
//!
//! The UI never waits for collection or conversion. The worker takes a snapshot,
//! converts it to display rows ([`view::prepare`]), drops the raw snapshot, publishes
//! the result into a "latest value" slot (overwriting the previous one, so nothing
//! accumulates if the UI is slow) and then calls a notification callback, which the
//! application uses to request a repaint.

use std::io;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use silentwire_core::{Collector, Snapshot};

use crate::view::{self, Prepared};

/// Something that produces snapshots; the real [`Collector`] or a test double.
pub trait SnapshotSource: Send + 'static {
    fn snapshot(&mut self) -> Snapshot;
}

impl SnapshotSource for Collector {
    fn snapshot(&mut self) -> Snapshot {
        Collector::snapshot(self)
    }
}

/// A published, display-ready snapshot with a sequence number (1 for the first).
#[derive(Debug, Clone)]
pub struct Published {
    pub sequence: u64,
    pub prepared: Arc<Prepared>,
}

type Slot = Arc<Mutex<Option<Published>>>;

/// Handle to the running collector thread. Dropping it stops the thread.
pub struct Worker {
    slot: Slot,
    stop: Option<Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl Worker {
    /// Starts the thread. It takes the first snapshot immediately, then one every
    /// `interval`, measured from the start of the previous snapshot.
    pub fn start(
        mut source: impl SnapshotSource,
        interval: Duration,
        notify: impl Fn() + Send + 'static,
    ) -> io::Result<Worker> {
        let slot: Slot = Arc::new(Mutex::new(None));
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let thread_slot = Arc::clone(&slot);
        let handle = std::thread::Builder::new()
            .name("silentwire-collector".into())
            .spawn(move || {
                let mut sequence = 0u64;
                loop {
                    let started = Instant::now();
                    let prepared = Arc::new(view::prepare(&source.snapshot()));
                    sequence += 1;
                    *thread_slot.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(Published { sequence, prepared });
                    notify();
                    let wait = interval.saturating_sub(started.elapsed());
                    // A stop message or a dropped sender ends the loop immediately.
                    match stop_rx.recv_timeout(wait) {
                        Err(RecvTimeoutError::Timeout) => continue,
                        Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            })?;
        Ok(Worker {
            slot,
            stop: Some(stop_tx),
            handle: Some(handle),
        })
    }

    /// The most recent snapshot, if one has been published.
    pub fn latest(&self) -> Option<Published> {
        self.slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// `false` if the thread has ended (it only ends when stopped, or if it failed).
    pub fn is_running(&self) -> bool {
        self.handle.as_ref().is_some_and(|h| !h.is_finished())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Dropping the sender wakes the thread; then wait for it to finish.
        drop(self.stop.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use silentwire_core::ProcessScan;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Produces empty snapshots and counts calls.
    struct Counting(Arc<AtomicUsize>);

    impl SnapshotSource for Counting {
        fn snapshot(&mut self) -> Snapshot {
            self.0.fetch_add(1, Ordering::SeqCst);
            Snapshot {
                sockets: vec![],
                sources: vec![],
                process_scan: ProcessScan::default(),
            }
        }
    }

    fn wait_until(deadline: Duration, mut condition: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + deadline;
        while Instant::now() < end {
            if condition() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        condition()
    }

    #[test]
    fn first_snapshot_is_published_immediately_and_notifies() {
        let calls = Arc::new(AtomicUsize::new(0));
        let notified = Arc::new(AtomicUsize::new(0));
        let n = Arc::clone(&notified);
        let worker = Worker::start(
            Counting(Arc::clone(&calls)),
            Duration::from_secs(3600),
            move || {
                n.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();
        // The notification follows publishing, so once notified, the slot is filled.
        assert!(wait_until(Duration::from_secs(5), || notified
            .load(Ordering::SeqCst)
            >= 1));
        assert_eq!(worker.latest().unwrap().sequence, 1);
        assert!(worker.is_running());
    }

    #[test]
    fn snapshots_repeat_and_only_the_latest_is_kept() {
        let calls = Arc::new(AtomicUsize::new(0));
        let worker = Worker::start(
            Counting(Arc::clone(&calls)),
            Duration::from_millis(20),
            || {},
        )
        .unwrap();
        // Nobody reads the slot meanwhile; it must hold the newest snapshot, not a queue.
        assert!(wait_until(Duration::from_secs(5), || worker
            .latest()
            .is_some_and(|p| p.sequence >= 5)));
    }

    /// Records the start time of each snapshot and takes a fixed time to "collect".
    struct Timed(Arc<Mutex<Vec<Instant>>>, Duration);

    impl SnapshotSource for Timed {
        fn snapshot(&mut self) -> Snapshot {
            self.0.lock().unwrap().push(Instant::now());
            std::thread::sleep(self.1);
            Snapshot {
                sockets: vec![],
                sources: vec![],
                process_scan: ProcessScan::default(),
            }
        }
    }

    #[test]
    fn interval_is_measured_from_start_to_start() {
        let interval = Duration::from_millis(100);
        let collect_time = Duration::from_millis(40);
        let starts = Arc::new(Mutex::new(Vec::new()));
        let worker =
            Worker::start(Timed(Arc::clone(&starts), collect_time), interval, || {}).unwrap();
        assert!(wait_until(Duration::from_secs(10), || starts
            .lock()
            .unwrap()
            .len()
            >= 6));
        drop(worker);
        let starts = starts.lock().unwrap();
        let mut gaps: Vec<Duration> = starts.windows(2).map(|w| w[1] - w[0]).collect();
        gaps.sort();
        let median = gaps[gaps.len() / 2];
        // Start-to-start: about 100 ms. End-to-start would give about 140 ms; no
        // waiting at all would give about 40 ms.
        assert!(gaps[0] >= Duration::from_millis(95), "gaps {gaps:?}");
        assert!(median < Duration::from_millis(125), "gaps {gaps:?}");
    }

    #[test]
    fn dropping_the_worker_stops_the_thread_promptly() {
        let calls = Arc::new(AtomicUsize::new(0));
        let worker = Worker::start(
            Counting(Arc::clone(&calls)),
            Duration::from_secs(3600),
            || {},
        )
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || calls
            .load(Ordering::SeqCst)
            == 1));
        let started = Instant::now();
        drop(worker);
        // Without the stop signal, the thread would sleep for an hour.
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_failed_source_is_reported_as_not_running() {
        struct Panicking;
        impl SnapshotSource for Panicking {
            fn snapshot(&mut self) -> Snapshot {
                panic!("simulated collector failure");
            }
        }
        let worker = Worker::start(Panicking, Duration::from_millis(10), || {}).unwrap();
        assert!(wait_until(Duration::from_secs(5), || !worker.is_running()));
        assert!(worker.latest().is_none());
    }
}
