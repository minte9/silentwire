//! Local history in the desktop application (FR-006, ADR-0008).
//!
//! The [`Recorder`] lives on the collector thread. After detection it updates the
//! baseline (adding DET-010/DET-011 findings) and records the snapshot's findings in
//! the history file. Any history error makes history unavailable for the rest of the
//! session; monitoring and detection carry on without it.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use silentwire_core::baseline::{Baseline, LEARNING, utc_date_time};
use silentwire_core::text::strip_invisible;
use silentwire_core::{Severity, Snapshot};
use silentwire_history::{Event, History, HistoryError};

/// Newest events shown in the History view (FR-006).
pub const SHOWN_EVENTS: usize = 1000;

/// State of the history, for the status line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryStatus {
    /// Disabled with `--no-history`.
    Off,
    /// Building the baseline; first-seen rules are not active yet.
    Learning {
        minutes_left: u64,
        events: i64,
        baseline_full: bool,
    },
    /// Recording, first-seen rules active.
    On { events: i64, baseline_full: bool },
    /// Could not be opened or written this session.
    Unavailable(&'static str),
}

impl HistoryStatus {
    /// Status line text.
    pub fn text(&self) -> String {
        match self {
            HistoryStatus::Off => "History: off (--no-history)".to_string(),
            HistoryStatus::Learning {
                minutes_left,
                baseline_full,
                ..
            } => format!(
                "History: learning, {minutes_left} min left{}",
                full_note(*baseline_full)
            ),
            HistoryStatus::On {
                events,
                baseline_full,
            } => format!(
                "History: on ({events} {}){}",
                if *events == 1 { "event" } else { "events" },
                full_note(*baseline_full)
            ),
            HistoryStatus::Unavailable(reason) => format!("History unavailable: {reason}"),
        }
    }

    /// `true` if the history can be cleared.
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            HistoryStatus::Learning { .. } | HistoryStatus::On { .. }
        )
    }
}

/// Status addition when the baseline reached its size limit (D76).
fn full_note(full: bool) -> &'static str {
    if full {
        "; list of known programs and ports is full: new activity is flagged but not \
         remembered"
    } else {
        ""
    }
}

/// Longest explanation shown in the History view (stored texts are already bounded;
/// this also bounds a file edited by hand).
const MAX_SHOWN_CHARS: usize = 1000;

/// One History view row, ready for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRow {
    /// `YYYY-MM-DD HH:MM:SS` (UTC).
    pub first_seen: String,
    /// `YYYY-MM-DD HH:MM:SS` (UTC).
    pub last_seen: String,
    /// Severity for the colour, if it is a known one.
    pub severity: Option<Severity>,
    pub severity_text: String,
    pub rule: String,
    pub explanation: String,
}

/// Display text from the history file. Explanations were escaped before they were
/// stored; anyone with the user's account can edit the file, so control and
/// invisible characters are removed again (without escaping backslashes twice) and
/// the length is bounded.
fn shown(text: &str) -> String {
    let clean = strip_invisible(text);
    match clean.char_indices().nth(MAX_SHOWN_CHARS) {
        Some((cut, _)) => format!("{}…", clean.get(..cut).unwrap_or_default()),
        None => clean,
    }
}

impl From<&Event> for HistoryRow {
    fn from(event: &Event) -> Self {
        let severity = match event.severity.as_str() {
            "Warning" => Some(Severity::Warning),
            "Info" => Some(Severity::Info),
            _ => None,
        };
        HistoryRow {
            first_seen: utc_date_time(event.first_seen),
            last_seen: utc_date_time(event.last_seen),
            severity,
            severity_text: shown(&event.severity),
            rule: shown(&event.rule),
            explanation: shown(&event.explanation),
        }
    }
}

/// What the window needs: the status and the newest events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryView {
    pub status: HistoryStatus,
    pub rows: Arc<Vec<HistoryRow>>,
}

/// Unix time now; 0 if the clock is before 1970.
pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The learning time: [`LEARNING`], or in debug builds `SILENTWIRE_LEARNING_SECS`
/// for the live check (D73). Release builds ignore the variable.
pub fn learning_time() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(secs) = std::env::var("SILENTWIRE_LEARNING_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        return Duration::from_secs(secs);
    }
    LEARNING
}

struct Active {
    store: History,
    baseline: Baseline,
}

/// Baseline and history store on the collector thread.
pub struct Recorder {
    active: Option<Active>,
    status: HistoryStatus,
    rows: Arc<Vec<HistoryRow>>,
    learning: Duration,
    previous: Option<Instant>,
}

impl Recorder {
    /// History disabled (`--no-history`): no file is touched.
    pub fn disabled() -> Self {
        Recorder {
            active: None,
            status: HistoryStatus::Off,
            rows: Arc::new(Vec::new()),
            learning: LEARNING,
            previous: None,
        }
    }

    /// Opens the history at the user's default path.
    pub fn open_default() -> Self {
        let learning = learning_time();
        match silentwire_history::default_path() {
            Ok(path) => Self::from_result(History::open(&path, unix_now(), learning), learning),
            Err(err) => Self::from_result(Err(err), learning),
        }
    }

    /// A recorder from an open attempt.
    pub fn from_result(
        opened: Result<(History, Baseline), HistoryError>,
        learning: Duration,
    ) -> Self {
        let mut recorder = Recorder {
            active: None,
            status: HistoryStatus::Off,
            rows: Arc::new(Vec::new()),
            learning,
            previous: None,
        };
        match opened {
            Ok((store, baseline)) => {
                recorder.active = Some(Active { store, baseline });
                recorder.reload_events();
            }
            Err(err) => recorder.status = HistoryStatus::Unavailable(err.message()),
        }
        recorder
    }

    /// Updates the baseline and records the snapshot (after detection).
    pub fn process(&mut self, snapshot: &mut Snapshot) {
        let now = unix_now();
        let elapsed = self
            .previous
            .replace(Instant::now())
            .map_or(Duration::ZERO, |p| p.elapsed());
        let Some(active) = &mut self.active else {
            return;
        };
        let changes = active.baseline.observe(snapshot, now, elapsed);
        match active
            .store
            .record(&mut active.baseline, snapshot, changes, now)
        {
            Ok(true) => self.reload_events(),
            Ok(false) => self.update_status(),
            Err(err) => self.fail(&err),
        }
    }

    /// Deletes all history and restarts learning (after the user confirmed).
    pub fn clear(&mut self) {
        let Some(active) = &mut self.active else {
            return;
        };
        match active.store.clear(unix_now(), self.learning) {
            Ok(baseline) => {
                active.baseline = baseline;
                self.reload_events();
            }
            Err(err) => self.fail(&err),
        }
    }

    /// Status and events for the window.
    pub fn view(&self) -> HistoryView {
        HistoryView {
            status: self.status.clone(),
            rows: Arc::clone(&self.rows),
        }
    }

    fn reload_events(&mut self) {
        let Some(active) = &self.active else { return };
        match active.store.recent_events(SHOWN_EVENTS) {
            Ok(events) => {
                self.rows = Arc::new(events.iter().map(HistoryRow::from).collect());
                self.update_status();
            }
            Err(err) => self.fail(&err),
        }
    }

    fn update_status(&mut self) {
        let Some(active) = &self.active else { return };
        let events = active.store.event_count();
        let baseline_full = active.baseline.is_full();
        self.status = if active.baseline.is_learning() {
            let left = active.baseline.progress().learning_left.as_secs();
            HistoryStatus::Learning {
                minutes_left: left.div_ceil(60),
                events,
                baseline_full,
            }
        } else {
            HistoryStatus::On {
                events,
                baseline_full,
            }
        };
    }

    fn fail(&mut self, err: &HistoryError) {
        self.active = None;
        self.status = HistoryStatus::Unavailable(err.message());
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        if let Some(active) = &mut self.active {
            // Best effort at window close; nothing is lost but the last minute of
            // last-seen times if this fails.
            let _ = active.store.flush(&mut active.baseline, unix_now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use silentwire_core::{Finding, ProcessScan, Rule};
    use std::os::unix::fs::DirBuilderExt;

    /// A new folder only this user can use, with an unpredictable name (no shared
    /// /tmp path another user could prepare).
    fn private_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!(
            "silentwire-{label}-{}-{nanos:09}",
            std::process::id()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    #[test]
    fn rows_from_the_file_are_sanitised_and_bounded() {
        let event = Event {
            first_seen: 1_796_000_000,
            last_seen: 1_796_000_060,
            rule: "DET-0\u{202e}06".into(),
            severity: "Bogus".into(),
            explanation: format!("a\u{1b}[2Jb\\u{{1b}} {}", "x".repeat(5000)),
        };
        let row = HistoryRow::from(&event);
        assert_eq!(row.first_seen, "2026-11-30 00:53:20");
        assert_eq!(row.last_seen, "2026-11-30 00:54:20");
        assert_eq!(row.rule, "DET-006");
        assert_eq!(row.severity, None);
        assert!(
            row.explanation.starts_with("a[2Jb\\u{1b} x"),
            "{}",
            row.explanation
        );
        assert_eq!(row.explanation.chars().count(), MAX_SHOWN_CHARS + 1);
    }

    fn empty() -> Snapshot {
        Snapshot {
            sockets: vec![],
            sources: vec![],
            process_scan: ProcessScan::default(),
            system_scan: None,
        }
    }

    #[test]
    fn status_texts() {
        assert_eq!(HistoryStatus::Off.text(), "History: off (--no-history)");
        let learning = HistoryStatus::Learning {
            minutes_left: 7,
            events: 0,
            baseline_full: false,
        };
        assert_eq!(learning.text(), "History: learning, 7 min left");
        let on = |events, baseline_full| HistoryStatus::On {
            events,
            baseline_full,
        };
        assert_eq!(on(1, false).text(), "History: on (1 event)");
        assert_eq!(on(1284, false).text(), "History: on (1284 events)");
        assert_eq!(
            on(2, true).text(),
            "History: on (2 events); list of known programs and ports is full: new \
             activity is flagged but not remembered"
        );
        assert_eq!(
            HistoryStatus::Unavailable("the disk is full").text(),
            "History unavailable: the disk is full"
        );
    }

    #[test]
    fn disabled_recorder_does_nothing() {
        let mut recorder = Recorder::disabled();
        let mut snap = empty();
        recorder.process(&mut snap);
        recorder.clear();
        assert_eq!(recorder.view().status, HistoryStatus::Off);
        assert!(!recorder.view().status.is_active());
    }

    #[test]
    fn open_failure_is_unavailable_and_monitoring_continues() {
        let mut recorder = Recorder::from_result(Err(HistoryError::InUse), LEARNING);
        let mut snap = empty();
        snap.sockets = vec![];
        recorder.process(&mut snap);
        assert_eq!(
            recorder.view().status,
            HistoryStatus::Unavailable("the history file is used by another SilentWire window")
        );
    }

    #[test]
    fn a_write_failure_makes_history_unavailable_and_findings_stay() {
        let dir = private_temp_dir("failure");
        let path = dir.join("silentwire").join(silentwire_history::FILE_NAME);
        let opened = History::open(&path, unix_now(), Duration::ZERO);
        let mut recorder = Recorder::from_result(opened, Duration::ZERO);
        assert!(recorder.view().status.is_active());
        recorder.fail(&HistoryError::DiskFull);
        let mut snap = empty();
        snap.sockets = vec![silentwire_core::Socket {
            protocol: silentwire_core::Protocol::Tcp,
            family: silentwire_core::IpFamily::V4,
            local: "10.0.0.2:5".parse().unwrap(),
            remote: None,
            state: silentwire_core::State::Listen,
            owner: silentwire_core::Owner::Unknown,
            inode: Some(1),
            processes: silentwire_core::Processes::Unobserved,
            findings: vec![Finding {
                rule: Rule::Det003,
                severity: Severity::Info,
                explanation: "listener".into(),
            }],
        }];
        recorder.process(&mut snap);
        recorder.clear();
        assert_eq!(
            recorder.view().status,
            HistoryStatus::Unavailable("the disk is full")
        );
        assert_eq!(snap.sockets[0].findings.len(), 1, "detection unaffected");
        drop(recorder);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_and_clears_through_a_real_file() {
        let dir = private_temp_dir("recorder");
        let path = dir.join("silentwire").join(silentwire_history::FILE_NAME);
        let opened = History::open(&path, unix_now(), Duration::from_secs(120));
        let mut recorder = Recorder::from_result(opened, Duration::from_secs(120));
        assert_eq!(
            recorder.view().status,
            HistoryStatus::Learning {
                minutes_left: 2,
                events: 0,
                baseline_full: false,
            }
        );
        let mut snap = empty();
        snap.sockets = vec![silentwire_core::Socket {
            protocol: silentwire_core::Protocol::Tcp,
            family: silentwire_core::IpFamily::V4,
            local: "10.0.0.2:5".parse().unwrap(),
            remote: None,
            state: silentwire_core::State::Listen,
            owner: silentwire_core::Owner::Unknown,
            inode: Some(1),
            processes: silentwire_core::Processes::Unobserved,
            findings: vec![Finding {
                rule: Rule::Det003,
                severity: Severity::Info,
                explanation: "listener".into(),
            }],
        }];
        recorder.process(&mut snap);
        let view = recorder.view();
        assert_eq!(view.rows.len(), 1);
        assert_eq!(view.rows[0].explanation, "listener");
        assert_eq!(view.rows[0].rule, "DET-003");
        assert_eq!(view.rows[0].severity, Some(Severity::Info));
        recorder.clear();
        assert!(recorder.view().rows.is_empty());
        assert!(recorder.view().status.is_active());
        drop(recorder);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
