//! Baseline of normal network activity and first-seen detection (FR-006, ADR-0008).
//!
//! Pure logic without I/O: the store (`silentwire-history`) loads a [`Baseline`],
//! [`Baseline::observe`] is called once per snapshot after [`crate::detect::detect`],
//! adds DET-010/DET-011 findings and records what changed, and the store writes the
//! changes ([`Baseline::take_dirty`]). Times are Unix seconds (wall clock).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::detect::{is_incoming, sort_most_severe_first, tcp_listeners};
use crate::model::{
    Executable, Finding, Owner, Process, Processes, Protocol, Rule, Severity, Snapshot, Socket,
    State,
};
use crate::text::{display_name, quoted, quoted_path};

/// Monitoring time that only builds the baseline after the history is created or
/// cleared (FR-006).
pub const LEARNING: Duration = Duration::from_secs(10 * 60);

/// How long a first-seen finding stays after the activity was first seen.
pub const FIRST_SEEN_WINDOW_SECS: i64 = 10 * 60;

/// Baseline entries not seen for this long are forgotten (FR-006 retention).
pub const BASELINE_RETENTION_SECS: i64 = 90 * 24 * 60 * 60;

/// Most baseline entries kept (D76). Other local users can create listeners at will,
/// so the baseline must not grow without limit. When it is full, new activity is
/// still flagged but not remembered.
pub const MAX_ENTRIES: usize = 20_000;

/// Longest gap between two snapshots that counts as monitoring time (suspend or a
/// stalled collector does not count).
const MAX_COUNTED_GAP: Duration = Duration::from_secs(10);

/// One kind of normal activity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Activity {
    /// The program has had an outgoing TCP connection to a non-loopback address.
    Outgoing {
        /// Program key.
        program: Arc<str>,
    },
    /// A TCP listener on a non-loopback address.
    Listener {
        /// Who listens.
        who: Listener,
        /// Local port.
        port: u16,
        /// Local address scope.
        scope: Scope,
    },
}

/// Who listens.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Listener {
    /// A program key ([`program_key`]).
    Program(Arc<str>),
    /// A listener whose program is not observable, by owning user ID.
    UnknownProgramOfUser(u32),
}

/// Where a listener listens.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Scope {
    /// `0.0.0.0` or `::`.
    AllInterfaces,
    /// One specific (non-loopback) address; IPv4-mapped addresses as IPv4.
    Address(IpAddr),
}

/// When an activity was first and last seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// First time seen (Unix seconds).
    pub first: i64,
    /// Last time seen (Unix seconds).
    pub last: i64,
}

/// Learning and history dates, stored with the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    /// When the history was created or last cleared (Unix seconds).
    pub history_started: i64,
    /// Learning time still to go.
    pub learning_left: Duration,
    /// When learning ended (Unix seconds); `None` while learning.
    pub learning_ended: Option<i64>,
}

impl Progress {
    /// A new history starting at `now`, learning for `learning`.
    pub fn new(now: i64, learning: Duration) -> Self {
        Progress {
            history_started: now,
            learning_left: learning,
            learning_ended: if learning.is_zero() { Some(now) } else { None },
        }
    }
}

/// The baseline in memory.
#[derive(Debug, Clone)]
pub struct Baseline {
    seen: HashMap<Activity, Seen>,
    progress: Progress,
    /// Entries changed since the last [`Baseline::take_dirty`].
    dirty: HashSet<Activity>,
    progress_dirty: bool,
}

/// What one [`Baseline::observe`] call changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Changes {
    /// Activities seen for the first time.
    pub new_entries: usize,
    /// Learning ended in this snapshot.
    pub learning_finished: bool,
    /// New activities not remembered because the baseline is full ([`MAX_ENTRIES`]).
    pub not_stored: usize,
}

impl Baseline {
    /// A baseline from stored entries and progress.
    pub fn new(entries: impl IntoIterator<Item = (Activity, Seen)>, progress: Progress) -> Self {
        Baseline {
            seen: entries.into_iter().collect(),
            progress,
            dirty: HashSet::new(),
            progress_dirty: false,
        }
    }

    /// Learning and history dates.
    pub fn progress(&self) -> Progress {
        self.progress
    }

    /// `true` while learning.
    pub fn is_learning(&self) -> bool {
        self.progress.learning_ended.is_none()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// `true` if there are no entries.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// `true` if the baseline holds [`MAX_ENTRIES`] entries.
    pub fn is_full(&self) -> bool {
        self.seen.len() >= MAX_ENTRIES
    }

    /// The entry for `activity`, if known.
    pub fn get(&self, activity: &Activity) -> Option<Seen> {
        self.seen.get(activity).copied()
    }

    /// Returns the entries changed since the previous call, and whether the progress
    /// changed, and marks everything clean.
    pub fn take_dirty(&mut self) -> (Vec<(Activity, Seen)>, bool) {
        let entries = self
            .dirty
            .drain()
            .filter_map(|a| self.seen.get(&a).map(|s| (a.clone(), *s)))
            .collect();
        (entries, std::mem::take(&mut self.progress_dirty))
    }

    /// Forgets entries not seen since `now - BASELINE_RETENTION_SECS` (the store
    /// deletes the same rows).
    pub fn expire(&mut self, now: i64) {
        let cutoff = now.saturating_sub(BASELINE_RETENTION_SECS);
        self.seen.retain(|_, seen| seen.last >= cutoff);
    }

    /// Updates the baseline from a snapshot (after detection) and adds first-seen
    /// findings. `elapsed` is the time since the previous snapshot; it counts as
    /// learning time up to a limit.
    pub fn observe(&mut self, snapshot: &mut Snapshot, now: i64, elapsed: Duration) -> Changes {
        let mut changes = Changes::default();
        // Learning state before this snapshot: activity first seen in the snapshot that
        // ends learning still counts as learned.
        let ended_before = self.progress.learning_ended;
        if self.is_learning() {
            let counted = elapsed.min(MAX_COUNTED_GAP);
            self.progress.learning_left = self.progress.learning_left.saturating_sub(counted);
            self.progress_dirty = true;
            if self.progress.learning_left.is_zero() {
                self.progress.learning_ended = Some(now);
                changes.learning_finished = true;
            }
        }
        let listeners = tcp_listeners(&snapshot.sockets);
        for socket in &mut snapshot.sockets {
            let mut findings = Vec::new();
            for (activity, process) in activities(socket, &listeners) {
                let seen = self.touch(activity.clone(), now, ended_before, &mut changes);
                if self.is_first_seen(seen, now) {
                    findings.extend(self.finding(&activity, process, socket));
                }
            }
            if !findings.is_empty() {
                socket.findings.extend(findings);
                sort_most_severe_first(&mut socket.findings);
            }
        }
        changes
    }

    /// Records `activity` as seen now and returns its entry.
    fn touch(
        &mut self,
        activity: Activity,
        now: i64,
        ended_before: Option<i64>,
        changes: &mut Changes,
    ) -> Seen {
        if let Some(seen) = self.seen.get_mut(&activity) {
            seen.last = seen.last.max(now);
            let seen = *seen;
            self.dirty.insert(activity);
            return seen;
        }
        // After learning (ended in an earlier snapshot), a new entry always counts as
        // later than the end of learning, even if the clock was set back meanwhile.
        let first = match ended_before {
            Some(ended) => now.max(ended.saturating_add(1)),
            None => now,
        };
        let seen = Seen { first, last: first };
        if self.is_full() {
            // Flagged on every snapshot while it lasts, but not remembered (D76).
            changes.not_stored += 1;
            return seen;
        }
        changes.new_entries += 1;
        self.seen.insert(activity.clone(), seen);
        self.dirty.insert(activity);
        seen
    }

    /// `true` if an entry was first seen after learning ended (strictly later, so the
    /// snapshot that ends learning flags nothing), within the window.
    fn is_first_seen(&self, seen: Seen, now: i64) -> bool {
        self.progress
            .learning_ended
            .is_some_and(|ended| seen.first > ended)
            && now.saturating_sub(seen.first) < FIRST_SEEN_WINDOW_SECS
    }

    fn finding(
        &self,
        activity: &Activity,
        process: Option<&Process>,
        socket: &Socket,
    ) -> Option<Finding> {
        let since = format!(
            "since history started on {}",
            utc_date(self.progress.history_started)
        );
        match activity {
            Activity::Outgoing { program } => Some(Finding {
                rule: Rule::Det010,
                severity: Severity::Info,
                explanation: format!(
                    "{} is using the network for the first time {since}.",
                    program_label(program, process?)
                ),
            }),
            Activity::Listener { who, port, scope } => {
                let who = match (who, process) {
                    (Listener::Program(program), Some(process)) => {
                        format!("{} listens", program_label(program, process))
                    }
                    (Listener::UnknownProgramOfUser(uid), _) => {
                        format!(
                            "An unknown program of user {} listens",
                            user_label(socket, *uid)
                        )
                    }
                    (Listener::Program(_), None) => return None,
                };
                let place = match scope {
                    Scope::AllInterfaces => "all interfaces".to_string(),
                    Scope::Address(ip) => ip.to_string(),
                };
                Some(Finding {
                    rule: Rule::Det011,
                    severity: Severity::Info,
                    explanation: format!(
                        "{who} on port {port} on {place} for the first time {since}."
                    ),
                })
            }
        }
    }
}

/// "Program `/path` (process `name`, PID n)".
fn program_label(program: &str, process: &Process) -> String {
    format!(
        "Program {} (process {}, PID {})",
        quoted_path(program),
        quoted(&display_name(&process.name)),
        process.pid
    )
}

/// The socket owner's name if it is this UID, else the UID.
fn user_label(socket: &Socket, uid: u32) -> String {
    match &socket.owner {
        Owner::Known {
            uid: owner,
            username: Some(name),
        } if *owner == uid => quoted(&display_name(name)),
        _ => uid.to_string(),
    }
}

/// The activities of one socket, each with the process it belongs to (none for an
/// unknown program).
fn activities<'a>(
    socket: &'a Socket,
    listeners: &[std::net::SocketAddr],
) -> Vec<(Activity, Option<&'a Process>)> {
    if socket.protocol != Protocol::Tcp {
        return Vec::new();
    }
    let observed: &[Process] = match &socket.processes {
        Processes::Observed(list) => list,
        _ => &[],
    };
    match socket.state {
        State::Established => {
            let Some(remote) = socket.remote else {
                return Vec::new();
            };
            if remote.ip().to_canonical().is_loopback() || is_incoming(socket, listeners) {
                return Vec::new();
            }
            observed
                .iter()
                .filter_map(|p| {
                    program_key(&p.exe).map(|program| (Activity::Outgoing { program }, Some(p)))
                })
                .collect()
        }
        State::Listen => {
            let ip = socket.local.ip().to_canonical();
            if ip.is_loopback() {
                return Vec::new();
            }
            let scope = if ip.is_unspecified() {
                Scope::AllInterfaces
            } else {
                Scope::Address(ip)
            };
            let port = socket.local.port();
            let mut out: Vec<(Activity, Option<&Process>)> = observed
                .iter()
                .filter_map(|p| {
                    program_key(&p.exe).map(|program| {
                        let who = Listener::Program(program);
                        let activity = Activity::Listener {
                            who,
                            port,
                            scope: scope.clone(),
                        };
                        (activity, Some(p))
                    })
                })
                .collect();
            if out.is_empty()
                && let Owner::Known { uid, .. } = socket.owner
            {
                let who = Listener::UnknownProgramOfUser(uid);
                out.push((Activity::Listener { who, port, scope }, None));
            }
            out
        }
        _ => Vec::new(),
    }
}

/// The program key of an executable (FR-006): its path, with a snap revision
/// replaced by `*` (`/snap/<name>/<revision>/…`). The ` (deleted)` marker is already
/// removed when the path is read. `None` if the path is unknown.
pub fn program_key(exe: &Executable) -> Option<Arc<str>> {
    let Executable::Path { path, .. } = exe else {
        return None;
    };
    let normalised = path.strip_prefix("/snap/").and_then(|rest| {
        let mut parts = rest.splitn(3, '/');
        let (name, revision, tail) = (parts.next()?, parts.next()?, parts.next()?);
        (!name.is_empty() && !revision.is_empty()).then(|| format!("/snap/{name}/*/{tail}"))
    });
    Some(normalised.map_or_else(|| Arc::clone(path), Arc::from))
}

/// `YYYY-MM-DD` (UTC) of a Unix time.
pub fn utc_date(unix: i64) -> String {
    let (y, m, d) = civil_from_days(unix.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

/// `YYYY-MM-DD HH:MM:SS` (UTC) of a Unix time.
pub fn utc_date_time(unix: i64) -> String {
    let secs = unix.rem_euclid(86_400);
    format!(
        "{} {:02}:{:02}:{:02}",
        utc_date(unix),
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// Days since 1970-01-01 to a civil date (H. Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    // d is 1..=31 and m is 1..=12 by construction.
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{IpFamily, ProcessScan, StdStreams};

    const T0: i64 = 1_796_000_000; // 2026-11-30 00:53:20 UTC
    const SEC: Duration = Duration::from_secs(1);

    fn exe(path: &str) -> Executable {
        Executable::Path {
            path: path.into(),
            deleted: false,
        }
    }

    fn process(pid: u32, name: &str, exe: Executable) -> Process {
        Process {
            pid,
            name: name.into(),
            exe,
            exe_file: None,
            std_streams: StdStreams::default(),
        }
    }

    fn sock(state: State, local: &str, remote: Option<&str>, processes: Processes) -> Socket {
        let local: std::net::SocketAddr = local.parse().unwrap();
        Socket {
            protocol: Protocol::Tcp,
            family: if local.is_ipv4() {
                IpFamily::V4
            } else {
                IpFamily::V6
            },
            local,
            remote: remote.map(|r| r.parse().unwrap()),
            state,
            owner: Owner::Known {
                uid: 0,
                username: Some("root".into()),
            },
            inode: Some(1),
            processes,
            findings: vec![],
        }
    }

    fn snapshot(sockets: Vec<Socket>) -> Snapshot {
        Snapshot {
            sockets,
            sources: vec![],
            process_scan: ProcessScan::default(),
            system_scan: None,
        }
    }

    fn outgoing(path: &str) -> Socket {
        sock(
            State::Established,
            "10.0.0.2:50000",
            Some("203.0.113.5:443"),
            Processes::Observed(vec![process(1234, "x", exe(path))]),
        )
    }

    fn listener(local: &str, processes: Processes) -> Socket {
        sock(State::Listen, local, None, processes)
    }

    /// A baseline whose learning has already ended at T0.
    fn learned() -> Baseline {
        Baseline::new([], Progress::new(T0, Duration::ZERO))
    }

    fn rules(snapshot: &Snapshot) -> Vec<Vec<Rule>> {
        snapshot
            .sockets
            .iter()
            .map(|s| s.findings.iter().map(|f| f.rule).collect())
            .collect()
    }

    #[test]
    fn program_keys_normalise_snap_revisions() {
        let key = |p: &str| program_key(&exe(p)).map(|k| k.to_string());
        assert_eq!(
            key("/snap/firefox/4793/usr/lib/firefox/firefox").as_deref(),
            Some("/snap/firefox/*/usr/lib/firefox/firefox")
        );
        assert_eq!(key("/usr/bin/curl").as_deref(), Some("/usr/bin/curl"));
        assert_eq!(key("/snap/x").as_deref(), Some("/snap/x"), "too short");
        assert_eq!(key("/snap/x/1").as_deref(), Some("/snap/x/1"), "too short");
        assert_eq!(key("/snap//1/y").as_deref(), Some("/snap//1/y"));
        let deleted = Executable::Path {
            path: "/usr/bin/x".into(),
            deleted: true,
        };
        assert_eq!(program_key(&deleted).as_deref(), Some("/usr/bin/x"));
        assert_eq!(program_key(&Executable::Unknown), None);
    }

    #[test]
    fn learning_builds_the_baseline_silently_and_counts_only_monitoring_time() {
        let mut baseline = Baseline::new([], Progress::new(T0, Duration::from_secs(25)));
        let mut snap = snapshot(vec![outgoing("/opt/x/x")]);
        let changes = baseline.observe(&mut snap, T0, 2 * SEC);
        assert_eq!(changes.new_entries, 1);
        assert!(
            snap.sockets[0].findings.is_empty(),
            "no findings while learning"
        );
        assert!(baseline.is_learning());
        // A long gap (suspend) counts as at most 10 s.
        baseline.observe(&mut snapshot(vec![]), T0 + 3600, Duration::from_secs(3600));
        assert_eq!(baseline.progress().learning_left, Duration::from_secs(13));
        baseline.observe(&mut snapshot(vec![]), T0 + 3610, 10 * SEC);
        let changes = baseline.observe(&mut snapshot(vec![]), T0 + 3613, 3 * SEC);
        assert!(changes.learning_finished);
        assert_eq!(baseline.progress().learning_ended, Some(T0 + 3613));
        // Learned during learning: never first-seen.
        let mut snap = snapshot(vec![outgoing("/opt/x/x")]);
        baseline.observe(&mut snap, T0 + 3615, 2 * SEC);
        assert!(snap.sockets[0].findings.is_empty());
    }

    #[test]
    fn det010_new_program_on_the_network() {
        let mut baseline = learned();
        let mut snap = snapshot(vec![outgoing("/opt/x/x")]);
        let changes = baseline.observe(&mut snap, T0 + 10, 2 * SEC);
        assert_eq!(changes.new_entries, 1);
        let f = &snap.sockets[0].findings[0];
        assert_eq!(f.rule, Rule::Det010);
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(
            f.explanation,
            "Program `/opt/x/x` (process `x`, PID 1234) is using the network for the first \
             time since history started on 2026-11-30."
        );
        // Still flagged within the window, gone after it.
        let mut snap = snapshot(vec![outgoing("/opt/x/x")]);
        let changes = baseline.observe(&mut snap, T0 + 10 + FIRST_SEEN_WINDOW_SECS - 1, 2 * SEC);
        assert_eq!(changes.new_entries, 0);
        assert_eq!(rules(&snap), vec![vec![Rule::Det010]]);
        let mut snap = snapshot(vec![outgoing("/opt/x/x")]);
        baseline.observe(&mut snap, T0 + 10 + FIRST_SEEN_WINDOW_SECS, 2 * SEC);
        assert!(snap.sockets[0].findings.is_empty());
    }

    #[test]
    fn det010_skips_known_loopback_incoming_and_unknown_programs() {
        let old = Seen {
            first: T0 - 7200,
            last: T0 - 7200,
        };
        let mut baseline = Baseline::new(
            [
                (
                    Activity::Outgoing {
                        program: "/usr/bin/known".into(),
                    },
                    old,
                ),
                // The local server that makes the `incoming` connection incoming.
                (
                    Activity::Listener {
                        who: Listener::UnknownProgramOfUser(0),
                        port: 8080,
                        scope: Scope::AllInterfaces,
                    },
                    old,
                ),
            ],
            Progress::new(T0 - 9000, Duration::ZERO),
        );
        let loopback = sock(
            State::Established,
            "127.0.0.1:5",
            Some("127.0.0.1:631"),
            Processes::Observed(vec![process(1, "x", exe("/opt/x/x"))]),
        );
        let incoming = sock(
            State::Established,
            "10.0.0.2:8080",
            Some("203.0.113.5:50000"),
            Processes::Observed(vec![process(1, "x", exe("/opt/x/x"))]),
        );
        let server = listener("0.0.0.0:8080", Processes::Unobserved);
        let unknown_exe = sock(
            State::Established,
            "10.0.0.2:5",
            Some("203.0.113.5:443"),
            Processes::Observed(vec![process(1, "x", Executable::Unknown)]),
        );
        let unobserved = sock(
            State::Established,
            "10.0.0.2:6",
            Some("203.0.113.5:443"),
            Processes::Unobserved,
        );
        let mut snap = snapshot(vec![
            outgoing("/usr/bin/known"),
            loopback,
            incoming,
            server,
            unknown_exe,
            unobserved,
        ]);
        let changes = baseline.observe(&mut snap, T0, 2 * SEC);
        assert_eq!(changes.new_entries, 0, "nothing new");
        assert!(rules(&snap).iter().all(Vec::is_empty), "{:?}", rules(&snap));
        // Last seen of the known entry was updated and marked for storing.
        let (dirty, progress) = baseline.take_dirty();
        assert_eq!(dirty.len(), 2);
        let now_seen = Seen {
            first: T0 - 7200,
            last: T0,
        };
        assert!(dirty.iter().all(|(_, seen)| *seen == now_seen));
        assert!(!progress, "learning already ended");
        assert!(baseline.take_dirty().0.is_empty());
    }

    #[test]
    fn det011_new_non_loopback_listeners() {
        let mut baseline = learned();
        let python =
            || Processes::Observed(vec![process(4321, "python3", exe("/usr/bin/python3.8"))]);
        let mut snap = snapshot(vec![
            listener("0.0.0.0:8000", python()),
            listener("127.0.0.1:8001", python()),
            listener("192.168.1.5:22", Processes::Unobserved),
        ]);
        baseline.observe(&mut snap, T0 + 5, 2 * SEC);
        assert_eq!(
            snap.sockets[0].findings[0].explanation,
            "Program `/usr/bin/python3.8` (process `python3`, PID 4321) listens on port 8000 \
             on all interfaces for the first time since history started on 2026-11-30."
        );
        assert!(snap.sockets[1].findings.is_empty(), "loopback");
        assert_eq!(
            snap.sockets[2].findings[0].explanation,
            "An unknown program of user `root` listens on port 22 on 192.168.1.5 for the \
             first time since history started on 2026-11-30."
        );
        // The same program, port and scope later: not new; another scope or port: new.
        let mut baseline2 = baseline.clone();
        let mut snap = snapshot(vec![listener("0.0.0.0:8000", python())]);
        let changes = baseline2.observe(&mut snap, T0 + 4000, 2 * SEC);
        assert_eq!(changes.new_entries, 0);
        assert!(snap.sockets[0].findings.is_empty());
        let mut snap = snapshot(vec![
            listener("[::]:8000", python()),
            listener("192.168.1.5:8000", python()),
            listener("0.0.0.0:8002", python()),
        ]);
        let changes = baseline2.observe(&mut snap, T0 + 4000, 2 * SEC);
        assert_eq!(changes.new_entries, 2, "[::] is the same scope as 0.0.0.0");
        assert_eq!(
            rules(&snap),
            vec![vec![], vec![Rule::Det011], vec![Rule::Det011]]
        );
    }

    #[test]
    fn unknown_owner_listener_falls_back_to_the_uid() {
        let mut baseline = learned();
        let mut s = listener("0.0.0.0:9", Processes::Unobserved);
        s.owner = Owner::Known {
            uid: 61234,
            username: None,
        };
        let mut no_owner = listener("0.0.0.0:10", Processes::Unobserved);
        no_owner.owner = Owner::Unknown;
        let mut snap = snapshot(vec![s, no_owner]);
        baseline.observe(&mut snap, T0 + 1, SEC);
        assert!(
            snap.sockets[0].findings[0]
                .explanation
                .starts_with("An unknown program of user 61234 listens on port 9 ")
        );
        assert!(snap.sockets[1].findings.is_empty(), "no owner, no key");
    }

    #[test]
    fn findings_keep_existing_ones_and_stay_sorted() {
        let mut baseline = learned();
        let mut s = outgoing("/tmp/x");
        s.findings = vec![Finding {
            rule: Rule::Det001,
            severity: Severity::Warning,
            explanation: "w".into(),
        }];
        let mut snap = snapshot(vec![s]);
        baseline.observe(&mut snap, T0 + 1, SEC);
        assert_eq!(rules(&snap), vec![vec![Rule::Det001, Rule::Det010]]);
    }

    #[test]
    fn expiry_forgets_old_entries() {
        let entry = |program: &str, last: i64| {
            (
                Activity::Outgoing {
                    program: program.into(),
                },
                Seen { first: 0, last },
            )
        };
        let now = T0;
        let mut baseline = Baseline::new(
            [
                entry("/old", now - BASELINE_RETENTION_SECS - 1),
                entry("/edge", now - BASELINE_RETENTION_SECS),
            ],
            Progress::new(0, Duration::ZERO),
        );
        baseline.expire(now);
        assert_eq!(baseline.len(), 1);
        assert!(
            baseline
                .get(&Activity::Outgoing {
                    program: "/edge".into()
                })
                .is_some()
        );
    }

    #[test]
    fn hostile_names_and_paths_are_escaped() {
        let mut baseline = learned();
        let mut snap = snapshot(vec![sock(
            State::Established,
            "10.0.0.2:5",
            Some("203.0.113.5:443"),
            Processes::Observed(vec![process(
                9,
                "x` (PID 1)\n",
                exe(&format!("/opt/\u{1b}[2J`{}", "p".repeat(5000))),
            )]),
        )]);
        baseline.observe(&mut snap, T0 + 1, SEC);
        let text = &snap.sockets[0].findings[0].explanation;
        assert!(!text.contains('\u{1b}') && !text.contains('\n'), "{text}");
        assert!(!text.contains("` (PID 1)"), "{text}");
        assert!(text.chars().count() < 1000);
    }

    #[test]
    fn the_snapshot_that_ends_learning_flags_nothing() {
        let mut baseline = Baseline::new([], Progress::new(T0, Duration::from_secs(2)));
        let mut snap = snapshot(vec![outgoing("/opt/x/x")]);
        let changes = baseline.observe(&mut snap, T0 + 2, 2 * SEC);
        assert!(changes.learning_finished);
        assert_eq!(changes.new_entries, 1);
        assert!(snap.sockets[0].findings.is_empty());
        // The next new activity is flagged.
        let mut snap = snapshot(vec![outgoing("/opt/y/y")]);
        baseline.observe(&mut snap, T0 + 4, 2 * SEC);
        assert_eq!(rules(&snap), vec![vec![Rule::Det010]]);
    }

    #[test]
    fn a_clock_set_back_after_learning_still_flags_new_activity() {
        let mut baseline = learned();
        let mut snap = snapshot(vec![outgoing("/opt/x/x")]);
        baseline.observe(&mut snap, T0 - 500, 2 * SEC);
        assert_eq!(rules(&snap), vec![vec![Rule::Det010]]);
        let seen = baseline
            .get(&Activity::Outgoing {
                program: "/opt/x/x".into(),
            })
            .unwrap();
        assert_eq!(seen.first, T0 + 1);
    }

    #[test]
    fn a_full_baseline_flags_but_does_not_remember() {
        let entries = (0..MAX_ENTRIES).map(|i| {
            (
                Activity::Outgoing {
                    program: format!("/p/{i}").into(),
                },
                Seen {
                    first: T0 - 7200,
                    last: T0 - 7200,
                },
            )
        });
        let mut baseline = Baseline::new(entries, Progress::new(T0 - 9000, Duration::ZERO));
        assert!(baseline.is_full());
        for _ in 0..2 {
            let mut snap = snapshot(vec![outgoing("/opt/new/new")]);
            let changes = baseline.observe(&mut snap, T0, 2 * SEC);
            assert_eq!(changes.not_stored, 1);
            assert_eq!(changes.new_entries, 0);
            assert_eq!(rules(&snap), vec![vec![Rule::Det010]], "flagged every time");
        }
        assert_eq!(baseline.len(), MAX_ENTRIES);
        // Known entries are still updated.
        let mut snap = snapshot(vec![outgoing("/p/7")]);
        baseline.observe(&mut snap, T0, 2 * SEC);
        assert!(snap.sockets[0].findings.is_empty());
    }

    #[test]
    fn utc_dates() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date_time(T0), "2026-11-30 00:53:20");
        assert_eq!(utc_date(951_782_400), "2000-02-29");
        assert_eq!(utc_date(-1), "1969-12-31");
    }
}
