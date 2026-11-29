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

use silentwire_core::Snapshot;

use crate::helper::{HelperCommand, HelperState};
use crate::history::{HistoryView, Recorder};
use crate::view::{self, Prepared};

/// Something that produces snapshots; the application's
/// [`LiveSource`](crate::helper::LiveSource) or a test double.
pub trait SnapshotSource: Send + 'static {
    fn snapshot(&mut self) -> Snapshot;

    /// Handles a "show all processes" request from the window (FR-004).
    fn command(&mut self, _command: HelperCommand) {}

    /// The helper's state, published with each snapshot.
    fn helper_state(&self) -> HelperState {
        HelperState::Off
    }
}

/// A published, display-ready snapshot with a sequence number (1 for the first).
#[derive(Debug, Clone)]
pub struct Published {
    pub sequence: u64,
    pub prepared: Arc<Prepared>,
    /// The helper's state after this snapshot (FR-004).
    pub helper: HelperState,
    /// History status and newest events after this snapshot (FR-006).
    pub history: HistoryView,
}

/// A request from the window to the collector thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Helper(HelperCommand),
    /// Delete all history and restart learning (FR-006).
    ClearHistory,
}

type Slot = Arc<Mutex<Option<Published>>>;

/// Handle to the running collector thread. Dropping it stops the thread.
pub struct Worker {
    slot: Slot,
    /// Commands for the source; dropping the sender stops the thread.
    commands: Option<Sender<Command>>,
    handle: Option<JoinHandle<()>>,
}

impl Worker {
    /// Starts the thread. It takes the first snapshot immediately, then one every
    /// `interval`, measured from the start of the previous snapshot. A command from
    /// [`Worker::send`] is handed to the source and followed by an immediate snapshot,
    /// so the window reflects it without waiting for the next interval. The `recorder`
    /// updates the baseline and history after each snapshot (FR-006).
    pub fn start(
        mut source: impl SnapshotSource,
        mut recorder: Recorder,
        interval: Duration,
        notify: impl Fn() + Send + 'static,
    ) -> io::Result<Worker> {
        let slot: Slot = Arc::new(Mutex::new(None));
        let (command_tx, command_rx) = mpsc::channel::<Command>();
        let thread_slot = Arc::clone(&slot);
        let handle = std::thread::Builder::new()
            .name("silentwire-collector".into())
            .spawn(move || {
                let mut sequence = 0u64;
                loop {
                    let started = Instant::now();
                    let mut snapshot = source.snapshot();
                    recorder.process(&mut snapshot);
                    let prepared = Arc::new(view::prepare(&snapshot));
                    drop(snapshot);
                    sequence += 1;
                    let helper = source.helper_state();
                    let history = recorder.view();
                    *thread_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Published {
                        sequence,
                        prepared,
                        helper,
                        history,
                    });
                    notify();
                    let wait = interval.saturating_sub(started.elapsed());
                    // A dropped sender ends the loop immediately.
                    match command_rx.recv_timeout(wait) {
                        Err(RecvTimeoutError::Timeout) => continue,
                        Ok(Command::Helper(command)) => source.command(command),
                        Ok(Command::ClearHistory) => recorder.clear(),
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            })?;
        Ok(Worker {
            slot,
            commands: Some(command_tx),
            handle: Some(handle),
        })
    }

    /// Passes a "show all processes" command to the collector thread.
    pub fn send(&self, command: HelperCommand) {
        self.send_command(Command::Helper(command));
    }

    /// Asks the collector thread to delete all history (FR-006); the next snapshot
    /// follows immediately.
    pub fn clear_history(&self) {
        self.send_command(Command::ClearHistory);
    }

    fn send_command(&self, command: Command) {
        if let Some(commands) = &self.commands {
            // If the thread has ended, the problem is already shown as stalled.
            let _ = commands.send(command);
        }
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
        drop(self.commands.take());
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
                system_scan: None,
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
            Recorder::disabled(),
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
            Recorder::disabled(),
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
                system_scan: None,
            }
        }
    }

    #[test]
    fn interval_is_measured_from_start_to_start() {
        let interval = Duration::from_millis(100);
        let collect_time = Duration::from_millis(40);
        let starts = Arc::new(Mutex::new(Vec::new()));
        let worker = Worker::start(
            Timed(Arc::clone(&starts), collect_time),
            Recorder::disabled(),
            interval,
            || {},
        )
        .unwrap();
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
            Recorder::disabled(),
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
        let worker = Worker::start(
            Panicking,
            Recorder::disabled(),
            Duration::from_millis(10),
            || {},
        )
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || !worker.is_running()));
        assert!(worker.latest().is_none());
    }

    #[test]
    fn commands_reach_the_source_and_trigger_an_immediate_snapshot() {
        struct Recording(Arc<Mutex<Vec<HelperCommand>>>, HelperState);
        impl SnapshotSource for Recording {
            fn snapshot(&mut self) -> Snapshot {
                Snapshot {
                    sockets: vec![],
                    sources: vec![],
                    process_scan: ProcessScan::default(),
                    system_scan: None,
                }
            }
            fn command(&mut self, command: HelperCommand) {
                self.0.lock().unwrap().push(command);
                self.1 = HelperState::Starting;
            }
            fn helper_state(&self) -> HelperState {
                self.1.clone()
            }
        }
        let commands = Arc::new(Mutex::new(Vec::new()));
        let worker = Worker::start(
            Recording(Arc::clone(&commands), HelperState::Off),
            Recorder::disabled(),
            Duration::from_secs(3600),
            || {},
        )
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || worker
            .latest()
            .is_some()));
        assert_eq!(worker.latest().unwrap().helper, HelperState::Off);
        worker.send(HelperCommand::Start);
        // Without the immediate snapshot, the state would appear after an hour.
        assert!(wait_until(Duration::from_secs(5), || worker
            .latest()
            .is_some_and(
                |p| p.sequence == 2 && p.helper == HelperState::Starting
            )));
        assert_eq!(*commands.lock().unwrap(), vec![HelperCommand::Start]);
    }
}
