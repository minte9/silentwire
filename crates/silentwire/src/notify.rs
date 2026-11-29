//! Desktop notifications (FR-007, ADR-0009).
//!
//! [`Policy`] is pure: it decides on each snapshot (on the collector thread) whether a
//! notification is due and builds its text. [`Notifier`] owns a thread that runs
//! `/usr/bin/notify-send` with a fixed argument list and a minimal environment, waits
//! for it, and kills it if it hangs. [`Notifications`] combines both for the worker.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use silentwire_core::text::strip_invisible;
use silentwire_core::{Rule, Severity, Snapshot};

/// The notification program (package `libnotify-bin`).
pub const NOTIFY_SEND: &str = "/usr/bin/notify-send";
/// A finding is notified again only this long after its last notification.
pub const REPEAT_AFTER_SECS: i64 = 60 * 60;
/// Least time between two notifications.
pub const MIN_SPACING_SECS: i64 = 10;
/// Most notifications per rolling hour (plus one "left out" note).
pub const MAX_PER_HOUR: usize = 20;
/// Longest notification body, in characters.
pub const MAX_BODY_CHARS: usize = 300;
/// Most findings waiting for the next allowed notification.
const MAX_PENDING: usize = 200;
/// A hanging `notify-send` is killed after this long.
const CHILD_TIMEOUT: Duration = Duration::from_secs(5);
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
/// Title and body of the note sent once when the hourly limit is reached.
pub const TITLE_LEFT_OUT: &str = "SilentWire: more findings";
const BODY_LEFT_OUT: &str = "More findings were not notified (limit of 20 per hour). \
They are shown in the SilentWire window and in History.";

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

type Key = (Rule, Arc<str>);

/// Decides which findings are notified (FR-007).
#[derive(Debug, Default)]
pub struct Policy {
    /// Last notification time per finding.
    notified: HashMap<Key, i64>,
    /// Notifiable findings present in the previous snapshot.
    present: HashSet<Key>,
    /// Findings that appeared but were not notified yet (spacing), in order.
    pending: Vec<(Key, Severity)>,
    /// Times of regular notifications in the last hour (the hourly limit).
    sent: VecDeque<i64>,
    /// Time of the last notification of any kind (the spacing).
    last: Option<i64>,
    /// The "left out" note was sent in the current full hour.
    left_out_noted: bool,
    started: bool,
}

impl Policy {
    /// Decides on one snapshot. With `enabled` false, nothing is sent and nothing is
    /// kept for later.
    pub fn decide(&mut self, snapshot: &Snapshot, now: i64, enabled: bool) -> Option<Notice> {
        let mut current: HashMap<Key, Severity> = HashMap::new();
        for finding in snapshot.sockets.iter().flat_map(|s| &s.findings) {
            if notifiable(finding.rule, finding.severity) {
                current
                    .entry((finding.rule, Arc::from(finding.explanation.as_str())))
                    .or_insert(finding.severity);
            }
        }
        self.notified
            .retain(|_, at| now.saturating_sub(*at) < REPEAT_AFTER_SECS);
        if !self.started {
            // Findings present at start are visible in the window; not notified.
            self.started = true;
            self.present = current.into_keys().collect();
            return None;
        }
        let mut appeared: Vec<(Key, Severity)> = current
            .iter()
            .filter(|(key, _)| !self.present.contains(*key) && !self.notified.contains_key(*key))
            .map(|(key, severity)| (key.clone(), *severity))
            .collect();
        appeared.sort_by(|a, b| a.0.1.cmp(&b.0.1));
        self.present = current.into_keys().collect();
        if !enabled {
            self.pending.clear();
            return None;
        }
        for (key, severity) in appeared {
            if self.pending.len() < MAX_PENDING && !self.pending.iter().any(|(k, _)| *k == key) {
                self.pending.push((key, severity));
            }
        }
        if self.pending.is_empty() {
            return None;
        }

        while self
            .sent
            .front()
            .is_some_and(|at| now.saturating_sub(*at) >= REPEAT_AFTER_SECS)
        {
            self.sent.pop_front();
        }
        if self.sent.len() < MAX_PER_HOUR {
            self.left_out_noted = false;
        }
        if self
            .last
            .is_some_and(|at| now.saturating_sub(at) < MIN_SPACING_SECS)
        {
            return None; // kept in `pending` for a later snapshot
        }
        let pending = std::mem::take(&mut self.pending);
        for (key, _) in &pending {
            self.notified.insert(key.clone(), now);
        }
        if self.sent.len() >= MAX_PER_HOUR {
            if self.left_out_noted {
                return None;
            }
            // The note does not count toward the limit, so regular notifications
            // resume as soon as the oldest one is an hour old.
            self.left_out_noted = true;
            self.last = Some(now);
            return Some(Notice {
                title: TITLE_LEFT_OUT,
                body: clean_body(BODY_LEFT_OUT),
                critical: false,
            });
        }
        self.sent.push_back(now);
        self.last = Some(now);
        Some(build_notice(pending))
    }
}

/// One notice for the findings of one decision, most severe first.
fn build_notice(mut findings: Vec<(Key, Severity)>) -> Notice {
    // Stable: keeps the order of appearance within a severity.
    findings.sort_by_key(|(_, severity)| std::cmp::Reverse(*severity));
    let critical = findings
        .first()
        .is_some_and(|(_, s)| *s == Severity::Warning);
    let first = findings
        .first()
        .map(|((rule, text), _)| format!("{}: {text}", rule.id()))
        .unwrap_or_default();
    let body = match findings.len() {
        0 | 1 => first,
        n => format!("{n} new findings. {first}"),
    };
    Notice {
        title: if critical { TITLE_WARNING } else { TITLE_NEW },
        body: clean_body(&body),
        critical,
    }
}

/// Why notifications cannot be sent.
pub type Unavailable = &'static str;

/// Runs `notify-send` on its own thread.
pub struct Notifier {
    tx: Option<Sender<Notice>>,
    unavailable: Arc<Mutex<Option<Unavailable>>>,
    handle: Option<JoinHandle<()>>,
}

impl Notifier {
    /// Notifier for the installed `notify-send`.
    pub fn installed() -> Notifier {
        Notifier::start(PathBuf::from(NOTIFY_SEND))
    }

    /// Notifier for `program` (tests use a stand-in).
    pub fn start(program: PathBuf) -> Notifier {
        let unavailable = Arc::new(Mutex::new(None));
        if !program.is_file() {
            *unavailable.lock().unwrap_or_else(PoisonError::into_inner) =
                Some("notify-send is not installed");
        }
        let (tx, rx) = mpsc::channel::<Notice>();
        let state = Arc::clone(&unavailable);
        let handle = std::thread::Builder::new()
            .name("silentwire-notifier".into())
            .spawn(move || {
                for notice in rx {
                    if state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .is_some()
                    {
                        continue;
                    }
                    if let Err(reason) = run(&program, &notice) {
                        *state.lock().unwrap_or_else(PoisonError::into_inner) = Some(reason);
                    }
                }
            });
        match handle {
            Ok(handle) => Notifier {
                tx: Some(tx),
                unavailable,
                handle: Some(handle),
            },
            Err(_) => {
                *unavailable.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some("the notification thread could not be started");
                Notifier {
                    tx: None,
                    unavailable,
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

    /// The reason notifications cannot be sent, if any.
    pub fn unavailable(&self) -> Option<Unavailable> {
        *self
            .unavailable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Notifier {
    fn drop(&mut self) {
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

/// Runs the program once, waiting at most [`CHILD_TIMEOUT`].
fn run(program: &PathBuf, notice: &Notice) -> Result<(), Unavailable> {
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
            io::ErrorKind::NotFound => "notify-send is not installed",
            _ => "notify-send could not be started",
        })?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(_)) => return Err("notify-send reported an error"),
            Ok(None) if started.elapsed() < CHILD_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("notify-send did not respond");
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

/// What the window needs: the status and how many notifications were sent.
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
    sent: u64,
}

impl Notifications {
    /// `--no-notifications`: no program is ever run.
    pub fn disabled() -> Self {
        Notifications {
            policy: Policy::default(),
            notifier: None,
            enabled: false,
            sent: 0,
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
            sent: 0,
        }
    }

    /// Turns notifications on or off for this run (the window's checkbox).
    pub fn set_enabled(&mut self, enabled: bool) {
        if self.notifier.is_some() {
            self.enabled = enabled;
        }
    }

    /// Decides on a snapshot (after detection and history) and sends if due.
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
            self.sent += 1;
        }
    }

    /// Status and count for the window.
    pub fn view(&self) -> NotifyView {
        let status = match &self.notifier {
            None => NotifyStatus::Disabled,
            Some(n) => match n.unavailable() {
                Some(reason) => NotifyStatus::Unavailable(reason),
                None if self.enabled => NotifyStatus::On,
                None => NotifyStatus::Off,
            },
        };
        NotifyView {
            status,
            sent: self.sent,
        }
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
        // Back after more than an hour: notified again.
        assert!(
            policy
                .decide(&snapshot(vec![warn("x")]), T0 + REPEAT_AFTER_SECS, true)
                .is_some()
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

    #[test]
    fn the_hourly_limit_sends_one_note_then_resumes() {
        let mut policy = started();
        let mut now = T0;
        for i in 0..MAX_PER_HOUR {
            let notice = policy.decide(&snapshot(vec![warn(&format!("w{i}"))]), now, true);
            assert!(notice.is_some(), "{i}");
            now += MIN_SPACING_SECS;
        }
        let note = policy
            .decide(&snapshot(vec![warn("over 1")]), now, true)
            .unwrap();
        assert_eq!(note.title, TITLE_LEFT_OUT);
        now += MIN_SPACING_SECS;
        assert_eq!(
            policy.decide(&snapshot(vec![warn("over 2")]), now, true),
            None
        );
        // An hour after the first notification, room again.
        let later = T0 + REPEAT_AFTER_SECS;
        let notice = policy
            .decide(&snapshot(vec![warn("after")]), later, true)
            .unwrap();
        assert_eq!(notice.body, "DET-006: after");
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
        assert_eq!(failing.unavailable(), Some("notify-send reported an error"));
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
        assert_eq!(hanging.unavailable(), Some("notify-send did not respond"));
        assert!(started.elapsed() < Duration::from_secs(8));
        drop(hanging);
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
        assert_eq!(on.view().sent, 1);
        assert!(wait_for(|| out.exists()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
