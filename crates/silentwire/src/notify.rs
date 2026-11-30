//! Desktop notifications (FR-007, ADR-0009).
//!
//! [`Policy`] is pure: it decides on each snapshot (on the collector thread) whether a
//! notification is due and builds its text. Its times are seconds of a monotonic clock
//! (since the collector started), so changing the system clock cannot block or flood
//! notifications. [`Notifier`] owns a thread that runs `/usr/bin/notify-send` with a
//! fixed argument list and a minimal environment, waits for it, and kills it if it
//! hangs. [`Notifications`] combines both for the worker.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use silentwire_core::text::strip_invisible;
use silentwire_core::{Rule, Severity, Snapshot};

/// The notification program (package `libnotify-bin`).
pub const NOTIFY_SEND: &str = "/usr/bin/notify-send";
/// A finding is notified again only more than this long after its last notification.
pub const REPEAT_AFTER_SECS: i64 = 60 * 60;
/// The window of the hourly limits.
pub const RATE_WINDOW_SECS: i64 = 60 * 60;
/// Least time between two notifications.
pub const MIN_SPACING_SECS: i64 = 10;
/// Most notifications per rolling hour (plus one "left out" note per hour).
pub const MAX_PER_HOUR: usize = 20;
/// Most of those that may contain only first-seen (Info) findings, so that a flood of
/// new listeners from another local user cannot use up the budget for Warnings (D79).
pub const MAX_INFO_PER_HOUR: usize = 10;
/// Longest notification body, in characters.
pub const MAX_BODY_CHARS: usize = 300;
/// Most findings waiting for the next allowed notification.
const MAX_PENDING: usize = 200;
/// A hanging `notify-send` is killed after this long.
const CHILD_TIMEOUT: Duration = Duration::from_secs(5);
/// Waits before notify-send is tried again after a failure: 1, 5, then 30 minutes.
const RETRY_AFTER: [Duration; 3] = [
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(30 * 60),
];
/// Environment variables passed to `notify-send` (ADR-0009 §2).
const PASSED_ENV: [&str; 5] = [
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "DISPLAY",
    "HOME",
    "LANG",
];

/// Title for notifications that contain a Warning.
pub const TITLE_WARNING: &str = "SilentWire: Warning";
/// Title for first-seen findings only.
pub const TITLE_NEW: &str = "SilentWire: new network activity";
/// Title and body of the note sent at most once per hour when findings were left out.
pub const TITLE_LEFT_OUT: &str = "SilentWire: more findings";
const BODY_LEFT_OUT: &str = "Some findings were not notified (at most 20 notifications \
per hour, 10 of them for new network activity). They are shown in the SilentWire window \
and in History. Warnings held back are notified when the limit allows.";

/// `true` for findings that are notified: Warnings and first-seen findings.
pub fn notifiable(rule: Rule, severity: Severity) -> bool {
    severity == Severity::Warning || matches!(rule, Rule::Det010 | Rule::Det011)
}

/// Text for a notification body: control and invisible characters removed, the
/// markup characters GNOME interprets escaped, cut to [`MAX_BODY_CHARS`] characters
/// (counted before escaping, so an entity is never cut in half).
pub fn clean_body(text: &str) -> String {
    let clean = strip_invisible(text);
    let mut out = String::with_capacity(clean.len());
    for (count, c) in clean.chars().enumerate() {
        if count == MAX_BODY_CHARS {
            out.push('…');
            break;
        }
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

/// A notification ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub title: &'static str,
    /// Already cleaned with [`clean_body`].
    pub body: String,
    /// Warnings are `critical` (GNOME keeps them until dismissed).
    pub critical: bool,
}

/// A finding as identified for repeat suppression: its rule and
/// [`Finding::identity`](silentwire_core::Finding::identity).
type Key = (Rule, Arc<str>);

/// A finding waiting to be notified: its key, severity and the explanation shown.
#[derive(Debug, Clone)]
struct Item {
    key: Key,
    severity: Severity,
    text: Arc<str>,
}

/// Decides which findings are notified (FR-007). Times are monotonic seconds.
#[derive(Debug, Default)]
pub struct Policy {
    /// Last notification time per notified finding (only findings actually notified,
    /// at most [`MAX_PENDING`] per notification and [`MAX_PER_HOUR`] notifications
    /// per hour, so it stays bounded).
    notified: HashMap<Key, i64>,
    /// Notifiable findings present in the previous snapshot.
    present: HashSet<Key>,
    /// Findings that appeared but were not notified yet, in order of appearance.
    pending: Vec<Item>,
    /// Times of notifications in the rolling hour.
    sent: VecDeque<i64>,
    /// Times of those that contained only first-seen (Info) findings.
    sent_info: VecDeque<i64>,
    /// Time of the last notification of any kind (spacing).
    last: Option<i64>,
    /// Time of the last "left out" note.
    left_out_at: Option<i64>,
    /// Findings were left out since the last note.
    left_out: bool,
    started: bool,
}

impl Policy {
    /// Decides on one snapshot. With `enabled` false, nothing is sent and nothing is
    /// kept for later.
    pub fn decide(&mut self, snapshot: &Snapshot, now: i64, enabled: bool) -> Option<Notice> {
        // Notifiable findings of this snapshot, each once, in snapshot order.
        let mut current: Vec<Item> = Vec::new();
        let mut keys: HashSet<Key> = HashSet::new();
        for finding in snapshot.sockets.iter().flat_map(|s| &s.findings) {
            if notifiable(finding.rule, finding.severity) {
                let key = (finding.rule, Arc::from(finding.identity()));
                if keys.insert(key.clone()) {
                    current.push(Item {
                        key,
                        severity: finding.severity,
                        text: Arc::from(finding.explanation.as_str()),
                    });
                }
            }
        }
        self.notified
            .retain(|_, at| now.saturating_sub(*at) <= REPEAT_AFTER_SECS);
        if !self.started {
            // Findings present at start are visible in the window; not notified.
            self.started = true;
            self.present = keys;
            return None;
        }
        // A held finding is sent with its latest explanation (e.g. DET-005 count).
        if !self.pending.is_empty() {
            let latest: HashMap<&Key, &Arc<str>> =
                current.iter().map(|item| (&item.key, &item.text)).collect();
            for held in &mut self.pending {
                if let Some(text) = latest.get(&held.key) {
                    held.text = Arc::clone(text);
                }
            }
        }
        let appeared: Vec<Item> = current
            .into_iter()
            .filter(|item| {
                !self.present.contains(&item.key) && !self.notified.contains_key(&item.key)
            })
            .collect();
        self.present = keys;
        if !enabled {
            self.pending.clear();
            return None;
        }
        for item in appeared {
            self.queue(item);
        }

        for times in [&mut self.sent, &mut self.sent_info] {
            while times
                .front()
                .is_some_and(|at| now.saturating_sub(*at) >= RATE_WINDOW_SECS)
            {
                times.pop_front();
            }
        }
        if self.pending.is_empty() && !self.left_out {
            return None;
        }
        if self
            .last
            .is_some_and(|at| now.saturating_sub(at) < MIN_SPACING_SECS)
        {
            return None; // kept in `pending` for a later snapshot
        }

        let room = MAX_PER_HOUR.saturating_sub(self.sent.len());
        let room_info = room.min(MAX_INFO_PER_HOUR.saturating_sub(self.sent_info.len()));
        let has_warning = self
            .pending
            .iter()
            .any(|item| item.severity == Severity::Warning);
        let batch: Vec<Item> = if room > 0 && (has_warning || room_info > 0) {
            std::mem::take(&mut self.pending)
        } else {
            // No room: first-seen findings are dropped (not marked as notified);
            // Warnings stay pending until there is room.
            let before = self.pending.len();
            self.pending
                .retain(|item| item.severity == Severity::Warning);
            self.left_out |= self.pending.len() < before || !self.pending.is_empty();
            Vec::new()
        };
        if batch.is_empty() {
            return self.left_out_note(now);
        }
        for item in &batch {
            self.notified.insert(item.key.clone(), now);
        }
        self.sent.push_back(now);
        if !has_warning {
            self.sent_info.push_back(now);
        }
        self.last = Some(now);
        Some(build_notice(batch))
    }

    /// Adds a finding to `pending` (bounded; a Warning may replace a first-seen
    /// finding when full).
    fn queue(&mut self, item: Item) {
        if let Some(held) = self.pending.iter_mut().find(|p| p.key == item.key) {
            held.text = item.text; // the latest explanation (e.g. DET-005 count)
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            let replace = (item.severity == Severity::Warning)
                .then(|| {
                    self.pending
                        .iter()
                        .position(|p| p.severity != Severity::Warning)
                })
                .flatten();
            match replace {
                Some(index) => {
                    self.pending.remove(index);
                }
                None => {
                    self.left_out = true;
                    return;
                }
            }
            self.left_out = true;
        }
        self.pending.push(item);
    }

    /// The "left out" note, at most once per rolling hour.
    fn left_out_note(&mut self, now: i64) -> Option<Notice> {
        if !self.left_out
            || self
                .left_out_at
                .is_some_and(|at| now.saturating_sub(at) < RATE_WINDOW_SECS)
        {
            return None;
        }
        self.left_out = false;
        self.left_out_at = Some(now);
        self.last = Some(now);
        Some(Notice {
            title: TITLE_LEFT_OUT,
            body: clean_body(BODY_LEFT_OUT),
            critical: false,
        })
    }
}

/// One notice for the findings of one decision: Warnings first, then by rule, then in
/// order of appearance (never by text other programs choose).
fn build_notice(mut findings: Vec<Item>) -> Notice {
    findings.sort_by_key(|item| (std::cmp::Reverse(item.severity), item.key.0.id()));
    let warnings = findings
        .iter()
        .filter(|item| item.severity == Severity::Warning)
        .count();
    let first = findings
        .first()
        .map(|item| format!("{}: {}", item.key.0.id(), item.text))
        .unwrap_or_default();
    let body = match (findings.len(), warnings) {
        (0 | 1, _) => first,
        (n, w) if w > 1 => format!("{n} new findings ({w} Warnings). {first}"),
        (n, _) => format!("{n} new findings. {first}"),
    };
    Notice {
        title: if warnings > 0 {
            TITLE_WARNING
        } else {
            TITLE_NEW
        },
        body: clean_body(&body),
        critical: warnings > 0,
    }
}

/// Why notifications cannot be sent.
pub type Unavailable = &'static str;

#[derive(Debug, Clone, Copy)]
enum State {
    Working,
    /// The program is missing: for the whole run.
    Missing,
    /// A failure: tried again after `until`.
    Failed {
        reason: Unavailable,
        until: Instant,
        failures: usize,
    },
}

struct Shared {
    state: Mutex<State>,
    delivered: AtomicU64,
    stop: AtomicBool,
}

impl Shared {
    fn state(&self) -> State {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, state: State) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = state;
    }

    fn unavailable(&self) -> Option<Unavailable> {
        match self.state() {
            State::Working => None,
            State::Missing => Some("notify-send is not installed"),
            State::Failed { reason, until, .. } => (Instant::now() < until).then_some(reason),
        }
    }
}

/// Runs `notify-send` on its own thread.
pub struct Notifier {
    tx: Option<Sender<Notice>>,
    shared: Arc<Shared>,
    handle: Option<JoinHandle<()>>,
}

impl Notifier {
    /// Notifier for the installed `notify-send`.
    pub fn installed() -> Notifier {
        Notifier::start(PathBuf::from(NOTIFY_SEND))
    }

    /// Notifier for `program` (tests use a stand-in).
    pub fn start(program: PathBuf) -> Notifier {
        let initial = if program.is_file() {
            State::Working
        } else {
            State::Missing
        };
        let shared = Arc::new(Shared {
            state: Mutex::new(initial),
            delivered: AtomicU64::new(0),
            stop: AtomicBool::new(false),
        });
        let (tx, rx) = mpsc::channel::<Notice>();
        let thread_shared = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("silentwire-notifier".into())
            .spawn(move || {
                for notice in rx {
                    if thread_shared.stop.load(Ordering::SeqCst) {
                        break;
                    }
                    if thread_shared.unavailable().is_some() {
                        continue;
                    }
                    match run(&program, &notice, &thread_shared.stop) {
                        Ok(true) => {
                            thread_shared.delivered.fetch_add(1, Ordering::SeqCst);
                            thread_shared.set(State::Working);
                        }
                        Ok(false) => {} // stopped while waiting
                        Err(None) => thread_shared.set(State::Missing),
                        Err(Some(reason)) => {
                            let failures = match thread_shared.state() {
                                State::Failed { failures, .. } => failures + 1,
                                _ => 1,
                            };
                            let wait = RETRY_AFTER
                                .get(failures - 1)
                                .or(RETRY_AFTER.last())
                                .copied()
                                .unwrap_or(Duration::from_secs(60));
                            thread_shared.set(State::Failed {
                                reason,
                                until: Instant::now() + wait,
                                failures,
                            });
                        }
                    }
                }
            });
        match handle {
            Ok(handle) => Notifier {
                tx: Some(tx),
                shared,
                handle: Some(handle),
            },
            Err(_) => {
                shared.set(State::Failed {
                    reason: "the notification thread could not be started",
                    until: Instant::now() + Duration::from_secs(u64::from(u32::MAX)),
                    failures: usize::MAX,
                });
                Notifier {
                    tx: None,
                    shared,
                    handle: None,
                }
            }
        }
    }

    /// Queues a notice (never blocks).
    pub fn send(&self, notice: Notice) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(notice);
        }
    }

    /// The reason notifications cannot be sent now, if any.
    pub fn unavailable(&self) -> Option<Unavailable> {
        self.shared.unavailable()
    }

    /// Notifications delivered successfully so far.
    pub fn delivered(&self) -> u64 {
        self.shared.delivered.load(Ordering::SeqCst)
    }
}

impl Drop for Notifier {
    fn drop(&mut self) {
        // Queued notices are not sent after the window closed; a running child is
        // killed rather than waited for.
        self.shared.stop.store(true, Ordering::SeqCst);
        drop(self.tx.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// The arguments for one notice (ADR-0009 §1). `--` ends option parsing.
pub fn arguments(notice: &Notice) -> Vec<String> {
    vec![
        "--app-name=SilentWire".to_string(),
        "--icon=silentwire".to_string(),
        format!(
            "--urgency={}",
            if notice.critical {
                "critical"
            } else {
                "normal"
            }
        ),
        "--expire-time=10000".to_string(),
        "--".to_string(),
        notice.title.to_string(),
        notice.body.clone(),
    ]
}

/// Runs the program once. `Ok(true)`: delivered; `Ok(false)`: stopped; `Err(None)`:
/// the program is missing; `Err(Some(reason))`: it failed or hung.
fn run(program: &PathBuf, notice: &Notice, stop: &AtomicBool) -> Result<bool, Option<Unavailable>> {
    let env: Vec<(&str, OsString)> = PASSED_ENV
        .iter()
        .filter_map(|name| std::env::var_os(name).map(|v| (*name, v)))
        .collect();
    let mut child = Command::new(program)
        .args(arguments(notice))
        .env_clear()
        .envs(env)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| match err.kind() {
            io::ErrorKind::NotFound => None,
            _ => Some("notify-send could not be started (retrying later)"),
        })?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(true),
            Ok(Some(_)) => return Err(Some("notify-send reported an error (retrying later)")),
            Ok(None) if stop.load(Ordering::SeqCst) => {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(false);
            }
            Ok(None) if started.elapsed() < CHILD_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Some("notify-send did not respond (retrying later)"));
            }
        }
    }
}

/// Notification state for the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyStatus {
    On,
    /// Turned off in the window.
    Off,
    /// `--no-notifications`.
    Disabled,
    Unavailable(Unavailable),
}

impl NotifyStatus {
    /// Status line text.
    pub fn text(self) -> String {
        match self {
            NotifyStatus::On => "Notifications: on".to_string(),
            NotifyStatus::Off => "Notifications: off".to_string(),
            NotifyStatus::Disabled => "Notifications: off (--no-notifications)".to_string(),
            NotifyStatus::Unavailable(reason) => format!("Notifications unavailable: {reason}"),
        }
    }
}

/// What the window needs: the status and how many notifications were delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotifyView {
    pub status: NotifyStatus,
    pub sent: u64,
}

/// Policy and notifier on the collector thread.
pub struct Notifications {
    policy: Policy,
    notifier: Option<Notifier>,
    enabled: bool,
}

impl Notifications {
    /// `--no-notifications`: no program is ever run.
    pub fn disabled() -> Self {
        Notifications {
            policy: Policy::default(),
            notifier: None,
            enabled: false,
        }
    }

    /// Notifications through the installed `notify-send`.
    pub fn installed() -> Self {
        Self::with(Notifier::installed())
    }

    /// Notifications through `notifier`.
    pub fn with(notifier: Notifier) -> Self {
        Notifications {
            policy: Policy::default(),
            notifier: Some(notifier),
            enabled: true,
        }
    }

    /// Turns notifications on or off for this run (the window's checkbox).
    pub fn set_enabled(&mut self, enabled: bool) {
        if self.notifier.is_some() {
            self.enabled = enabled;
        }
    }

    /// Decides on a snapshot (after detection and history) and sends if due. `now` is
    /// monotonic seconds.
    pub fn process(&mut self, snapshot: &Snapshot, now: i64) {
        let active = self.enabled
            && self
                .notifier
                .as_ref()
                .is_some_and(|n| n.unavailable().is_none());
        if let Some(notice) = self.policy.decide(snapshot, now, active)
            && let Some(notifier) = &self.notifier
        {
            notifier.send(notice);
        }
    }

    /// Status and count for the window.
    pub fn view(&self) -> NotifyView {
        let (status, sent) = match &self.notifier {
            None => (NotifyStatus::Disabled, 0),
            Some(n) => (
                match n.unavailable() {
                    Some(reason) => NotifyStatus::Unavailable(reason),
                    None if self.enabled => NotifyStatus::On,
                    None => NotifyStatus::Off,
                },
                n.delivered(),
            ),
        };
        NotifyView { status, sent }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use silentwire_core::{
        Finding, IpFamily, Owner, ProcessScan, Processes, Protocol, Socket, State,
    };
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::time::{SystemTime, UNIX_EPOCH};

    const T0: i64 = 1_796_000_000;

    fn finding(rule: Rule, severity: Severity, text: &str) -> Finding {
        Finding {
            rule,
            severity,
            explanation: text.into(),
        }
    }

    fn warn(text: &str) -> Finding {
        finding(Rule::Det006, Severity::Warning, text)
    }

    fn snapshot(findings: Vec<Finding>) -> Snapshot {
        Snapshot {
            sockets: vec![Socket {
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

    /// A policy past its first (silent) snapshot.
    fn started() -> Policy {
        let mut policy = Policy::default();
        assert_eq!(policy.decide(&snapshot(vec![]), T0 - 1000, true), None);
        policy
    }

    #[test]
    fn only_warnings_and_first_seen_findings_are_notifiable() {
        assert!(notifiable(Rule::Det006, Severity::Warning));
        assert!(notifiable(Rule::Det001, Severity::Warning));
        assert!(notifiable(Rule::Det010, Severity::Info));
        assert!(notifiable(Rule::Det011, Severity::Info));
        assert!(!notifiable(Rule::Det003, Severity::Info));
        assert!(!notifiable(Rule::Det004, Severity::Info));
        let mut policy = started();
        let info = snapshot(vec![finding(Rule::Det003, Severity::Info, "listener")]);
        assert_eq!(policy.decide(&info, T0, true), None);
    }

    #[test]
    fn findings_present_at_start_are_not_notified() {
        let mut policy = Policy::default();
        assert_eq!(policy.decide(&snapshot(vec![warn("old")]), T0, true), None);
        assert_eq!(
            policy.decide(&snapshot(vec![warn("old")]), T0 + 20, true),
            None
        );
        let notice = policy
            .decide(&snapshot(vec![warn("old"), warn("new")]), T0 + 40, true)
            .unwrap();
        assert_eq!(notice.body, "DET-006: new");
    }

    #[test]
    fn one_finding_gives_a_warning_notice() {
        let mut policy = started();
        let notice = policy
            .decide(&snapshot(vec![warn("shell")]), T0, true)
            .unwrap();
        assert_eq!(
            notice,
            Notice {
                title: TITLE_WARNING,
                body: "DET-006: shell".into(),
                critical: true,
            }
        );
        let mut policy = started();
        let new = finding(Rule::Det010, Severity::Info, "new program");
        let notice = policy.decide(&snapshot(vec![new]), T0, true).unwrap();
        assert_eq!(notice.title, TITLE_NEW);
        assert!(!notice.critical);
    }

    #[test]
    fn several_findings_are_grouped_most_severe_first() {
        let mut policy = started();
        let notice = policy
            .decide(
                &snapshot(vec![
                    finding(Rule::Det011, Severity::Info, "a listener"),
                    warn("shell"),
                    finding(Rule::Det010, Severity::Info, "a program"),
                ]),
                T0,
                true,
            )
            .unwrap();
        assert_eq!(notice.title, TITLE_WARNING);
        assert_eq!(notice.body, "3 new findings. DET-006: shell");
    }

    #[test]
    fn repeats_are_suppressed_for_an_hour() {
        let mut policy = started();
        assert!(
            policy
                .decide(&snapshot(vec![warn("x")]), T0, true)
                .is_some()
        );
        // Still present: not again. Gone and back within the hour: not again.
        assert_eq!(
            policy.decide(&snapshot(vec![warn("x")]), T0 + 20, true),
            None
        );
        assert_eq!(policy.decide(&snapshot(vec![]), T0 + 40, true), None);
        assert_eq!(
            policy.decide(&snapshot(vec![warn("x")]), T0 + 60, true),
            None
        );
        assert_eq!(policy.decide(&snapshot(vec![]), T0 + 80, true), None);
        // Exactly an hour later: not yet ("more than one hour").
        assert_eq!(policy.decide(&snapshot(vec![]), T0 + 3500, true), None);
        assert_eq!(
            policy.decide(&snapshot(vec![warn("x")]), T0 + REPEAT_AFTER_SECS, true),
            None
        );
        assert_eq!(policy.decide(&snapshot(vec![]), T0 + 3602, true), None);
        // Back after more than an hour: notified again.
        assert!(
            policy
                .decide(&snapshot(vec![warn("x")]), T0 + REPEAT_AFTER_SECS + 1, true)
                .is_some()
        );
    }

    #[test]
    fn a_changing_det005_count_is_the_same_finding() {
        let many = |pid: u32, n: usize| {
            finding(
                Rule::Det005,
                Severity::Warning,
                &format!(
                    "Process `chrome` (PID {pid}) is connected to {n} different remote addresses."
                ),
            )
        };
        let mut policy = started();
        let notice = policy
            .decide(&snapshot(vec![many(10047, 68)]), T0, true)
            .unwrap();
        assert_eq!(
            notice.body,
            "DET-005: Process `chrome` (PID 10047) is connected to 68 different remote addresses."
        );
        // The count changes every snapshot (the reported case): no new notification.
        for (i, n) in [67, 66, 64, 65, 55].into_iter().enumerate() {
            let at = T0 + 20 * (i as i64 + 1);
            assert_eq!(
                policy.decide(&snapshot(vec![many(10047, n)]), at, true),
                None
            );
        }
        // Gone and back with another count within the hour: still the same finding.
        assert_eq!(policy.decide(&snapshot(vec![]), T0 + 200, true), None);
        assert_eq!(
            policy.decide(&snapshot(vec![many(10047, 51)]), T0 + 220, true),
            None
        );
        // Another process is another finding.
        let notice = policy
            .decide(
                &snapshot(vec![many(10047, 51), many(2222, 60)]),
                T0 + 240,
                true,
            )
            .unwrap();
        assert!(notice.body.contains("(PID 2222) is connected to 60"));
    }

    #[test]
    fn a_held_det005_finding_is_sent_once_with_its_latest_count() {
        let many = |n: usize| {
            finding(
                Rule::Det005,
                Severity::Warning,
                &format!(
                    "Process `chrome` (PID 7) is connected to {n} different remote addresses."
                ),
            )
        };
        let mut policy = started();
        assert!(
            policy
                .decide(&snapshot(vec![warn("a")]), T0, true)
                .is_some()
        );
        // Held by the 10 s spacing while its count changes.
        assert_eq!(
            policy.decide(&snapshot(vec![warn("a"), many(60)]), T0 + 2, true),
            None
        );
        assert_eq!(
            policy.decide(&snapshot(vec![warn("a"), many(61)]), T0 + 4, true),
            None
        );
        let notice = policy
            .decide(&snapshot(vec![warn("a"), many(63)]), T0 + 10, true)
            .unwrap();
        assert_eq!(
            notice.body,
            "DET-005: Process `chrome` (PID 7) is connected to 63 different remote addresses."
        );
        assert_eq!(
            policy.decide(&snapshot(vec![warn("a"), many(64)]), T0 + 30, true),
            None
        );
    }

    #[test]
    fn spacing_holds_findings_and_sends_them_later() {
        let mut policy = started();
        assert!(
            policy
                .decide(&snapshot(vec![warn("a")]), T0, true)
                .is_some()
        );
        // Appears 2 s later and is gone again: held, not lost.
        assert_eq!(
            policy.decide(&snapshot(vec![warn("a"), warn("b")]), T0 + 2, true),
            None
        );
        assert_eq!(policy.decide(&snapshot(vec![]), T0 + 4, true), None);
        let notice = policy
            .decide(&snapshot(vec![]), T0 + MIN_SPACING_SECS, true)
            .unwrap();
        assert_eq!(notice.body, "DET-006: b");
    }

    fn new_listener(i: usize) -> Finding {
        finding(Rule::Det011, Severity::Info, &format!("listener {i}"))
    }

    #[test]
    fn the_hourly_limit_holds_warnings_and_sends_one_note_per_hour() {
        let mut policy = started();
        let mut now = T0;
        for i in 0..MAX_PER_HOUR {
            let notice = policy.decide(&snapshot(vec![warn(&format!("w{i}"))]), now, true);
            assert!(notice.is_some(), "{i}");
            now += 100; // spread out: entries expire one by one later
        }
        // Full: a new Warning is held, and one note is sent.
        let note = policy
            .decide(&snapshot(vec![warn("held")]), now, true)
            .unwrap();
        assert_eq!(note.title, TITLE_LEFT_OUT);
        now += MIN_SPACING_SECS;
        assert_eq!(policy.decide(&snapshot(vec![]), now, true), None);
        // The oldest entry expires: the held Warning goes out (it vanished meanwhile).
        let notice = policy
            .decide(&snapshot(vec![]), T0 + RATE_WINDOW_SECS, true)
            .unwrap();
        assert_eq!(notice.body, "DET-006: held");
        // Full again right away; another Warning is held, but no second note within
        // the hour of the first one.
        let mut later = T0 + RATE_WINDOW_SECS + MIN_SPACING_SECS;
        for i in 0..30 {
            let decided = policy.decide(&snapshot(vec![warn(&format!("x{i}"))]), later, true);
            assert!(
                decided.is_none() || decided.as_ref().unwrap().title != TITLE_LEFT_OUT,
                "only one note per rolling hour"
            );
            later += MIN_SPACING_SECS;
        }
    }

    #[test]
    fn first_seen_findings_cannot_use_up_the_budget_for_warnings() {
        let mut policy = started();
        let mut now = T0;
        let mut info_sent = 0;
        for i in 0..40 {
            if policy
                .decide(&snapshot(vec![new_listener(i)]), now, true)
                .is_some_and(|n| n.title == TITLE_NEW)
            {
                info_sent += 1;
            }
            now += MIN_SPACING_SECS;
        }
        assert_eq!(info_sent, MAX_INFO_PER_HOUR);
        // Warnings still get through.
        let notice = policy.decide(&snapshot(vec![warn("shell")]), now, true);
        assert_eq!(notice.map(|n| n.title), Some(TITLE_WARNING));
    }

    #[test]
    fn a_flood_keeps_memory_bounded() {
        let mut policy = started();
        let mut now = T0;
        for round in 0..2000 {
            let flood: Vec<Finding> = (0..300).map(|i| new_listener(round * 1000 + i)).collect();
            let _ = policy.decide(&snapshot(flood), now, true);
            now += 2;
        }
        assert!(policy.notified.len() <= MAX_PER_HOUR * MAX_PENDING);
        assert!(policy.pending.len() <= MAX_PENDING);
    }

    #[test]
    fn a_full_queue_makes_room_for_warnings() {
        let mut policy = started();
        let _ = policy.decide(&snapshot(vec![warn("first")]), T0, true);
        let flood: Vec<Finding> = (0..MAX_PENDING + 10).map(new_listener).collect();
        let _ = policy.decide(&snapshot(flood.clone()), T0 + 2, true);
        let mut with_warning = flood;
        with_warning.push(warn("late"));
        let _ = policy.decide(&snapshot(with_warning), T0 + 4, true);
        let notice = policy
            .decide(&snapshot(vec![]), T0 + MIN_SPACING_SECS, true)
            .unwrap();
        assert_eq!(notice.title, TITLE_WARNING);
        assert!(notice.body.contains("DET-006: late"), "{}", notice.body);
    }

    #[test]
    fn order_does_not_depend_on_text_other_programs_choose() {
        let mut policy = started();
        let notice = policy
            .decide(
                &snapshot(vec![
                    finding(Rule::Det007, Severity::Warning, "!decoy relay"),
                    warn("real shell"),
                ]),
                T0,
                true,
            )
            .unwrap();
        assert_eq!(
            notice.body,
            "2 new findings (2 Warnings). DET-006: real shell"
        );
    }

    #[test]
    fn off_sends_nothing_and_nothing_old_when_switched_on() {
        let mut policy = started();
        assert_eq!(policy.decide(&snapshot(vec![warn("a")]), T0, false), None);
        assert_eq!(
            policy.decide(&snapshot(vec![warn("a")]), T0 + 20, true),
            None
        );
        assert!(
            policy
                .decide(&snapshot(vec![warn("a"), warn("b")]), T0 + 40, true)
                .is_some()
        );
    }

    #[test]
    fn bodies_are_cleaned_escaped_and_bounded() {
        assert_eq!(
            clean_body("<b>x</b> & y\u{1b}[2J\u{202e}z"),
            "&lt;b&gt;x&lt;/b&gt; &amp; y[2Jz"
        );
        let long = clean_body(&"é".repeat(500));
        assert_eq!(long.chars().count(), MAX_BODY_CHARS + 1);
        assert!(long.ends_with('…'));
        let amps = clean_body(&"&".repeat(500));
        assert!(amps.ends_with("&amp;…"), "entities are never cut");
    }

    #[test]
    fn arguments_end_options_before_the_texts() {
        let notice = Notice {
            title: TITLE_WARNING,
            body: "--help".into(),
            critical: true,
        };
        assert_eq!(
            arguments(&notice),
            vec![
                "--app-name=SilentWire",
                "--icon=silentwire",
                "--urgency=critical",
                "--expire-time=10000",
                "--",
                TITLE_WARNING,
                "--help",
            ]
        );
    }

    fn private_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!(
            "silentwire-notify-{label}-{}-{nanos:09}",
            std::process::id()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    fn script(dir: &std::path::Path, body: &str) -> PathBuf {
        let path = dir.join("fake-notify-send");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn wait_for(mut condition: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            if condition() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        condition()
    }

    fn notice() -> Notice {
        Notice {
            title: TITLE_WARNING,
            body: "DET-006: $(touch pwned) `id`; x".into(),
            critical: true,
        }
    }

    #[test]
    fn the_program_gets_the_arguments_and_a_minimal_environment() {
        let dir = private_dir("args");
        let out = dir.join("out");
        let program = script(
            &dir,
            &format!(
                "printf '%s\\n' \"$@\" > {0}.tmp; env >> {0}.tmp; mv {0}.tmp {0}",
                out.display()
            ),
        );
        let notifier = Notifier::start(program);
        notifier.send(notice());
        assert!(wait_for(|| out.exists()));
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.starts_with(
            "--app-name=SilentWire\n--icon=silentwire\n--urgency=critical\n\
             --expire-time=10000\n--\nSilentWire: Warning\nDET-006: $(touch pwned) `id`; x\n"
        ));
        assert!(text.contains("PATH=/usr/bin:/bin"));
        assert!(!text.contains("CARGO"), "environment is cleared:\n{text}");
        assert!(!dir.join("pwned").exists(), "no shell interpretation");
        drop(notifier);
        assert_eq!(
            Notifications::with(Notifier::start(dir.join("x")))
                .view()
                .status,
            NotifyStatus::Unavailable("notify-send is not installed")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failures_make_notifications_unavailable() {
        let dir = private_dir("fail");
        let failing = Notifier::start(script(&dir, "exit 3"));
        assert_eq!(failing.unavailable(), None);
        failing.send(notice());
        assert!(wait_for(|| failing.unavailable().is_some()));
        assert_eq!(
            failing.unavailable(),
            Some("notify-send reported an error (retrying later)")
        );
        assert_eq!(failing.delivered(), 0, "only delivered notices count");
        drop(failing);

        let missing = Notifier::start(dir.join("missing"));
        assert_eq!(missing.unavailable(), Some("notify-send is not installed"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hanging_program_is_killed() {
        let dir = private_dir("hang");
        let hanging = Notifier::start(script(&dir, "exec sleep 30"));
        let started = Instant::now();
        hanging.send(notice());
        assert!(wait_for(|| hanging.unavailable().is_some()));
        assert_eq!(
            hanging.unavailable(),
            Some("notify-send did not respond (retrying later)")
        );
        assert!(started.elapsed() < Duration::from_secs(8));
        drop(hanging);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn closing_does_not_wait_for_a_hanging_program() {
        let dir = private_dir("close");
        let pid_file = dir.join("pid");
        let program = script(
            &dir,
            &format!("echo $$ > {}; exec sleep 30", pid_file.display()),
        );
        let notifier = Notifier::start(program);
        notifier.send(notice());
        notifier.send(notice());
        assert!(wait_for(|| pid_file.exists()));
        let started = Instant::now();
        drop(notifier);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "killed, not waited for"
        );
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        assert!(
            !std::path::Path::new(&format!("/proc/{}", pid.trim())).exists(),
            "child killed and reaped"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn notifications_status_and_switching() {
        let disabled = Notifications::disabled();
        assert_eq!(disabled.view().status, NotifyStatus::Disabled);
        assert_eq!(
            NotifyStatus::Disabled.text(),
            "Notifications: off (--no-notifications)"
        );
        let dir = private_dir("switch");
        let out = dir.join("count");
        let program = script(&dir, &format!("echo x >> {}", out.display()));
        let mut on = Notifications::with(Notifier::start(program));
        assert_eq!(on.view().status, NotifyStatus::On);
        on.process(&snapshot(vec![]), T0);
        on.set_enabled(false);
        assert_eq!(on.view().status, NotifyStatus::Off);
        on.process(&snapshot(vec![warn("a")]), T0 + 20);
        assert_eq!(on.view().sent, 0);
        on.set_enabled(true);
        on.process(&snapshot(vec![warn("a"), warn("b")]), T0 + 40);
        assert!(wait_for(|| on.view().sent == 1), "counted when delivered");
        assert!(out.exists());
        drop(on);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
