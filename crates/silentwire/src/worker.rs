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

use crate::autostart::{Autostart, AutostartView};
use crate::helper::{HelperCommand, HelperState};
use crate::history::{HistoryView, Recorder};
use crate::notify::{Notifications, NotifyView};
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
    /// Notification status and count (FR-007).
    pub notifications: NotifyView,
    /// Start-at-login state and the last error (FR-008).
    pub autostart: AutostartView,
}

/// A request from the window to the collector thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Helper(HelperCommand),
    /// Delete all history and restart learning (FR-006).
    ClearHistory,
    /// Turn notifications on or off for this run (FR-007).
    SetNotifications(bool),
    /// Write or remove the autostart entry (FR-008).
    SetAutostart(bool),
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
    /// so the window reflects it without waiting for the next interval. The recorder
    /// (FR-006) is created by `recorder` as the thread's first step, so the history
    /// file is never opened on the UI thread (ADR-0008 §3); it then updates the
    /// baseline and history after each snapshot.
    pub fn start(
        mut source: impl SnapshotSource,
        recorder: impl FnOnce() -> Recorder + Send + 'static,
        notifications: impl FnOnce() -> Notifications + Send + 'static,
        autostart: impl FnOnce() -> Autostart + Send + 'static,
        interval: Duration,
        notify: impl Fn() + Send + 'static,
    ) -> io::Result<Worker> {
        let slot: Slot = Arc::new(Mutex::new(None));
        let (command_tx, command_rx) = mpsc::channel::<Command>();
        let thread_slot = Arc::clone(&slot);
        let handle = std::thread::Builder::new()
            .name("silentwire-collector".into())
            .spawn(move || {
                let mut recorder = recorder();
                let mut notifications = notifications();
                let autostart = autostart();
                let mut autostart_view = AutostartView {
                    state: autostart.state(),
                    error: None,
                };
                // Notification limits use a monotonic clock (FR-007, D79).
                let clock = Instant::now();
                let mut sequence = 0u64;
                loop {
                    let started = Instant::now();
                    let mut snapshot = source.snapshot();
                    recorder.process(&mut snapshot);
                    let monotonic = i64::try_from(clock.elapsed().as_secs()).unwrap_or(i64::MAX);
                    notifications.process(&snapshot, monotonic);
                    let prepared = Arc::new(view::prepare(&snapshot));
                    drop(snapshot);
                    sequence += 1;
                    let helper = source.helper_state();
                    let history = recorder.view();
                    let notify_view = notifications.view();
                    *thread_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Published {
                        sequence,
                        prepared,
                        helper,
                        history,
                        notifications: notify_view,
                        autostart: autostart_view,
                    });
                    notify();
                    let wait = interval.saturating_sub(started.elapsed());
                    // A dropped sender ends the loop immediately.
                    match command_rx.recv_timeout(wait) {
                        Err(RecvTimeoutError::Timeout) => continue,
                        Ok(Command::Helper(command)) => source.command(command),
                        Ok(Command::ClearHistory) => recorder.clear(),
                        Ok(Command::SetNotifications(on)) => notifications.set_enabled(on),
                        Ok(Command::SetAutostart(on)) => {
                            let result = if on {
                                autostart.enable()
                            } else {
                                autostart.disable()
                            };
                            // The state is read again either way, so the checkbox shows
                            // the file as it is and can be used again after an error.
                            autostart_view = AutostartView {
                                state: autostart.state(),
                                error: result.err(),
                            };
                        }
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

    /// Turns notifications on or off for this run (FR-007).
    pub fn set_notifications(&self, on: bool) {
        self.send_command(Command::SetNotifications(on));
    }

    /// Writes or removes the autostart entry (FR-008).
    pub fn set_autostart(&self, on: bool) {
        self.send_command(Command::SetAutostart(on));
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

    /// An autostart entry in a folder that does not exist, never written by tests.
    fn no_autostart() -> Autostart {
        Autostart::at(
            std::path::PathBuf::from("/nonexistent/autostart/x.desktop"),
            false,
        )
    }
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
            Recorder::disabled,
            Notifications::disabled,
            no_autostart,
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
            Recorder::disabled,
            Notifications::disabled,
            no_autostart,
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
            Recorder::disabled,
            Notifications::disabled,
            no_autostart,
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
            Recorder::disabled,
            Notifications::disabled,
            no_autostart,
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
            Recorder::disabled,
            Notifications::disabled,
            no_autostart,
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
            Recorder::disabled,
            Notifications::disabled,
            no_autostart,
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

    #[test]
    fn clear_history_reaches_the_recorder() {
        use silentwire_core::{
            Finding, IpFamily, Owner, Processes, Protocol, Rule, Severity, State,
        };
        /// One finding in the first snapshot only.
        struct Once(bool);
        impl SnapshotSource for Once {
            fn snapshot(&mut self) -> Snapshot {
                let findings = if std::mem::replace(&mut self.0, false) {
                    vec![Finding {
                        rule: Rule::Det003,
                        severity: Severity::Info,
                        explanation: "listener".into(),
                    }]
                } else {
                    vec![]
                };
                Snapshot {
                    sockets: vec![silentwire_core::Socket {
                        protocol: Protocol::Tcp,
                        family: IpFamily::V4,
                        local: "10.0.0.2:5".parse().unwrap(),
                        remote: None,
                        state: State::Listen,
                        owner: Owner::Unknown,
                        inode: Some(1),
                        processes: Processes::Unobserved,
                        findings,
                    }],
                    sources: vec![],
                    process_scan: ProcessScan::default(),
                    system_scan: None,
                }
            }
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!(
            "silentwire-worker-{}-{nanos:09}",
            std::process::id()
        ));
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(&dir)
            .unwrap();
        let path = dir.join("silentwire").join(silentwire_history::FILE_NAME);
        let factory_path = path.clone();
        let worker = Worker::start(
            Once(true),
            move || {
                Recorder::from_result(
                    silentwire_history::History::open(
                        &factory_path,
                        crate::history::unix_now(),
                        Duration::ZERO,
                    ),
                    Duration::ZERO,
                )
            },
            Notifications::disabled,
            no_autostart,
            Duration::from_secs(3600),
            || {},
        )
        .unwrap();
        assert!(wait_until(Duration::from_secs(5), || worker
            .latest()
            .is_some_and(|p| p.history.rows.len() == 1)));
        worker.clear_history();
        assert!(wait_until(Duration::from_secs(5), || worker
            .latest()
            .is_some_and(|p| p.sequence == 2 && p.history.rows.is_empty())));
        drop(worker);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn autostart_commands_publish_the_real_state_also_after_errors() {
        use crate::autostart::{AutostartState, FILE_NAME};
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let root = std::env::temp_dir().join(format!(
            "silentwire-worker-autostart-{}-{nanos:09}",
            std::process::id()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let path = root.join("autostart").join(FILE_NAME);
        let factory_path = path.clone();
        let worker = Worker::start(
            Counting(Arc::new(AtomicUsize::new(0))),
            Recorder::disabled,
            Notifications::disabled,
            move || Autostart::at(factory_path, true),
            Duration::from_secs(3600),
            || {},
        )
        .unwrap();
        let state = |worker: &Worker| worker.latest().map(|p| p.autostart);
        assert!(wait_until(Duration::from_secs(5), || state(&worker)
            .is_some_and(|v| v.state == AutostartState::Off)));
        worker.set_autostart(true);
        assert!(wait_until(Duration::from_secs(5), || state(&worker)
            .is_some_and(
                |v| v.state == AutostartState::On && v.error.is_none()
            )));
        // Deleting fails in a read-only folder: the error is shown, the state stays On
        // (the file is still there) and usable for another try.
        let dir = path.parent().unwrap().to_path_buf();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        worker.set_autostart(false);
        let failed = wait_until(Duration::from_secs(5), || {
            state(&worker).is_some_and(|v| v.error.is_some())
        });
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(failed);
        let view = state(&worker).unwrap();
        assert_eq!(view.state, AutostartState::On);
        assert!(view.state.usable());
        worker.set_autostart(false);
        assert!(wait_until(Duration::from_secs(5), || state(&worker)
            .is_some_and(
                |v| v.state == AutostartState::Off && v.error.is_none()
            )));
        assert!(!path.exists());
        drop(worker);
        let _ = std::fs::remove_dir_all(&root);
    }
}
