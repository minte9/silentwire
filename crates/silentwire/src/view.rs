//! Presentation: converts a snapshot into display rows and status text.
//!
//! Pure functions without any GUI dependency. [`prepare`] runs on the collector
//! thread, once per snapshot, so the UI thread only draws. Everything is unit-tested
//! without a window. All untrusted text (usernames, process names, error messages) is
//! escaped with the core's shared escaping function.

use std::collections::HashSet;
use std::time::Duration;

use silentwire_core::filter::{Filter, FilterKey, StateCategory};
use silentwire_core::known;
use silentwire_core::text::{display_name, escape_text};
use silentwire_core::{
    Finding, Owner, Process, Processes, Severity, Snapshot, Socket, SourceOutcome,
};

/// Shown when a socket has no remote endpoint (listening or unconnected).
pub const NO_REMOTE: &str = "—";

/// Processes shown in a cell; the rest are summarised and listed on hover.
pub const MAX_PROCESSES_SHOWN: usize = 3;

/// Processes listed in the hover text of a cell.
pub const MAX_PROCESSES_IN_HINT: usize = 20;

/// A snapshot older than this (or no snapshot this long after start) is reported.
pub const STALE_AFTER: Duration = Duration::from_secs(6);

pub const HINT_USER_NO_NAME: &str =
    "This user ID has no entry in /etc/passwd, so only the number is shown.";
pub const HINT_USER_NONE: &str =
    "A closing connection kept by the kernel (TIME-WAIT or similar). It no longer has an owner.";
pub const HINT_PROCESS_UNKNOWN: &str = "Held by a process of another user or by a protected process, \
     which cannot be read without elevated privileges, or the socket changed during the scan.";
pub const HINT_PROCESS_NONE: &str = "No process holds this socket: it is handled by the kernel \
     alone (a connection that is closing or still being established).";

/// A table cell: text plus an optional explanation or full text shown on hover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub text: String,
    pub hint: Option<String>,
}

impl Cell {
    fn with_hint(text: impl Into<String>, hint: impl Into<String>) -> Cell {
        Cell {
            text: text.into(),
            hint: Some(hint.into()),
        }
    }
}

/// One table row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Most severe finding, for colouring the FLAG cell (`None`: not flagged).
    pub severity: Option<Severity>,
    /// "Warning", "Info" or empty; the hover lists every finding (FR-003).
    pub flag: Cell,
    pub protocol: &'static str,
    pub state: String,
    pub local: String,
    pub remote: String,
    pub user: Cell,
    pub process: Cell,
}

/// Status line content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Process scan summary (the window adds "N of M connections shown").
    pub summary: String,
    /// Shown prominently; empty when the snapshot is complete.
    pub warnings: Vec<String>,
    /// Number of connections with at least one finding.
    pub flagged: usize,
}

/// Everything the UI needs for one snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub rows: Vec<Row>,
    /// One filter key per row, in the same order (FR-002).
    pub keys: Vec<FilterKey>,
    pub status: Status,
}

/// Converts a snapshot for display (runs on the collector thread).
pub fn prepare(snapshot: &Snapshot) -> Prepared {
    let sockets = sorted(snapshot);
    // Expected-file identities are looked up at most once per path and snapshot.
    let mut files = known::FileIds::new();
    Prepared {
        rows: sockets.iter().map(|s| row(s, &mut files)).collect(),
        keys: sockets.iter().map(|s| FilterKey::from_socket(s)).collect(),
        status: status(snapshot),
    }
}

/// Builds the table rows in a stable order (protocol, local address, remote address,
/// then inode), so rows do not jump between refreshes.
#[cfg(test)]
pub fn rows(snapshot: &Snapshot) -> Vec<Row> {
    let mut files = known::FileIds::new();
    sorted(snapshot)
        .into_iter()
        .map(|s| row(s, &mut files))
        .collect()
}

fn sorted(snapshot: &Snapshot) -> Vec<&Socket> {
    let mut sockets: Vec<&Socket> = snapshot.sockets.iter().collect();
    sockets.sort_by_key(|s| (s.protocol.name(), s.local, s.remote, s.inode));
    sockets
}

/// Indices of the rows that pass the filter, in table order.
pub fn visible_rows(keys: &[FilterKey], filter: &Filter) -> Vec<usize> {
    keys.iter()
        .enumerate()
        .filter(|(_, key)| filter.matches(key))
        .map(|(i, _)| i)
        .collect()
}

/// Visible row indices, cached for one snapshot and one filter state.
#[derive(Debug, Default)]
pub struct VisibleRows {
    indices: Vec<usize>,
    computed_for: Option<(u64, Filter)>,
}

impl VisibleRows {
    /// Recomputes the indices only if the snapshot (`sequence`) or the filter changed.
    /// Returns `true` if a recomputation happened.
    pub fn update(&mut self, sequence: u64, keys: &[FilterKey], filter: &Filter) -> bool {
        let unchanged = self
            .computed_for
            .as_ref()
            .is_some_and(|(seq, f)| *seq == sequence && f == filter);
        if unchanged {
            return false;
        }
        self.indices = visible_rows(keys, filter);
        self.computed_for = Some((sequence, filter.clone()));
        true
    }

    pub fn indices(&self) -> &[usize] {
        &self.indices
    }
}

/// "N of M connections shown".
pub fn counts_text(shown: usize, total: usize) -> String {
    format!(
        "{shown} of {total} {} shown",
        if total == 1 {
            "connection"
        } else {
            "connections"
        }
    )
}

/// Label of the state filter menu: "State: all", "State: none" or "State: N of 12".
pub fn state_menu_text(filter: &Filter) -> String {
    let shown = filter.states_shown();
    let all = StateCategory::ALL.len();
    match shown {
        n if n == all => "State: all".to_string(),
        0 => "State: none".to_string(),
        n => format!("State: {n} of {all}"),
    }
}

fn row(socket: &Socket, files: &mut known::FileIds) -> Row {
    Row {
        severity: socket.findings.iter().map(|f| f.severity).max(),
        flag: flag_cell(&socket.findings),
        protocol: socket.protocol.name(),
        state: socket.state.label(),
        local: socket.local.to_string(),
        remote: socket
            .remote
            .map_or_else(|| NO_REMOTE.to_string(), |r| r.to_string()),
        user: user_cell(&socket.owner),
        process: process_cell(&socket.processes, files),
    }
}

/// The FLAG cell: the most severe finding's level, with the findings on hover as
/// "DET-001 (Warning): explanation" (at most [`MAX_FINDINGS_IN_HINT`]). Explanations
/// arrive escaped from the core (`detect`). Wording is "flagged for review", never a
/// verdict.
pub fn flag_cell(findings: &[Finding]) -> Cell {
    let Some(severity) = findings.iter().map(|f| f.severity).max() else {
        return Cell {
            text: String::new(),
            hint: None,
        };
    };
    let mut details = findings
        .iter()
        .take(MAX_FINDINGS_IN_HINT)
        .map(|f| {
            format!(
                "{} ({}): {}",
                f.rule.id(),
                f.severity.label(),
                f.explanation
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    if findings.len() > MAX_FINDINGS_IN_HINT {
        details.push_str(&format!(
            "\n\nand {} more findings",
            findings.len() - MAX_FINDINGS_IN_HINT
        ));
    }
    Cell::with_hint(
        severity.label(),
        format!("Flagged for review.\n\n{details}"),
    )
}

/// Findings listed in the FLAG hover; further ones are counted.
pub const MAX_FINDINGS_IN_HINT: usize = 10;

/// "N flagged for review".
pub fn flagged_text(flagged: usize) -> String {
    format!("{flagged} flagged for review")
}

/// `name (uid)`, the UID alone if the name is unknown, or `none` for a socket without
/// an owner (kernel-held, such as TIME-WAIT; FR-001, D93), like the Process column.
pub fn user_cell(owner: &Owner) -> Cell {
    match owner {
        Owner::Known {
            uid,
            username: Some(name),
        } => {
            let name = display_name(name);
            Cell::with_hint(
                format!("{name} ({uid})"),
                format!("User: {name}\nUser ID: {uid}"),
            )
        }
        Owner::Known {
            uid,
            username: None,
        } => Cell::with_hint(uid.to_string(), HINT_USER_NO_NAME),
        Owner::Unknown => Cell::with_hint("none", HINT_USER_NONE),
    }
}

/// `name (pid)` for up to [`MAX_PROCESSES_SHOWN`] processes (the full list on hover),
/// `unknown`, or `none`.
pub fn process_cell(processes: &Processes, files: &mut known::FileIds) -> Cell {
    match processes {
        Processes::Observed(list) => {
            let shown: Vec<String> = list
                .iter()
                .take(MAX_PROCESSES_SHOWN)
                .map(|p| format!("{} ({})", display_name(&p.name), p.pid))
                .collect();
            let mut text = shown.join(", ");
            if list.len() > MAX_PROCESSES_SHOWN {
                text.push_str(&format!(" and {} more", list.len() - MAX_PROCESSES_SHOWN));
            }
            Cell::with_hint(text, process_hint(list, files))
        }
        Processes::Unobserved => Cell::with_hint("unknown", HINT_PROCESS_UNKNOWN),
        Processes::NotAttributable => Cell::with_hint("none", HINT_PROCESS_NONE),
    }
}

/// One line per process ("PID 812: sshd"), so the PID is unambiguous even if a name
/// imitates the "name (pid)" format. Below, after an empty line, the descriptions of
/// known processes (FR-005), each distinct text once, at most
/// [`MAX_DESCRIPTIONS_IN_HINT`]. Unexpected locations and different files are
/// collected from all processes, not only the listed ones, and come first, so neither
/// cap can hide them behind plain descriptions.
fn process_hint(list: &[Process], files: &mut known::FileIds) -> String {
    let listed = list.get(..MAX_PROCESSES_IN_HINT).unwrap_or(list);
    let mut lines: Vec<String> = listed
        .iter()
        .map(|p| format!("PID {}: {}", p.pid, display_name(&p.name)))
        .collect();
    if list.len() > MAX_PROCESSES_IN_HINT {
        lines.push(format!("and {} more", list.len() - MAX_PROCESSES_IN_HINT));
    }
    // Rank 0: unexpected location, 1: other not-verified files, 2: descriptions of
    // listed processes. Only what can be shown is kept; the rest is counted, so a
    // long process list costs linear time and bounded memory.
    let mut seen: HashSet<String> = HashSet::new();
    let mut ranked: [Vec<String>; 3] = Default::default();
    let mut distinct = 0;
    for (i, process) in list.iter().enumerate() {
        let Some(recognition) = known::recognize(process, files) else {
            continue;
        };
        let rank = match recognition {
            known::Recognition::UnexpectedPath { .. } => 0,
            known::Recognition::DifferentFile(_) | known::Recognition::Replaced(_) => 1,
            _ if i >= MAX_PROCESSES_IN_HINT => continue,
            _ => 2,
        };
        let text = known::explanation(&recognition);
        if seen.contains(&text) {
            continue;
        }
        seen.insert(text.clone());
        distinct += 1;
        if let Some(bucket) = ranked.get_mut(rank)
            && bucket.len() < MAX_DESCRIPTIONS_IN_HINT
        {
            bucket.push(text);
        }
    }
    if distinct > 0 {
        let blocks: Vec<String> = ranked
            .into_iter()
            .flatten()
            .take(MAX_DESCRIPTIONS_IN_HINT)
            .collect();
        let omitted = distinct - blocks.len();
        lines.push(String::new());
        lines.extend(blocks);
        if omitted > 0 {
            lines.push(format!("and {omitted} more descriptions or warnings"));
        }
    }
    lines.join("\n")
}

/// Distinct known-process descriptions in the hover text of a process cell (FR-005).
pub const MAX_DESCRIPTIONS_IN_HINT: usize = 5;

/// Status line for a snapshot.
pub fn status(snapshot: &Snapshot) -> Status {
    let scan = &snapshot.process_scan;
    let summary = match &snapshot.system_scan {
        // FR-004: the helper's scan covers all users.
        Some(system) => {
            let mut summary = format!(
                "processes: all users, {} of {} readable (administrator access active)",
                system.readable, system.processes
            );
            if system.inaccessible > 0 {
                summary.push_str(&format!("; {} still unreadable", system.inaccessible));
            }
            summary
        }
        None => {
            let mut summary = format!(
                "processes: {} of {} readable",
                scan.readable, scan.processes
            );
            if scan.inaccessible > 0 {
                summary.push_str(&format!(
                    "; connections of the other {} (other users or protected processes) show \"unknown\"",
                    scan.inaccessible
                ));
            }
            summary
        }
    };

    let mut warnings = Vec::new();
    for source in &snapshot.sources {
        let file = format!("/proc/net/{}", source.file.file_name());
        match &source.outcome {
            SourceOutcome::Failed(reason) => warnings.push(format!(
                "Warning: could not read {file}: {}. Its connections are missing.",
                escape_text(reason)
            )),
            SourceOutcome::Truncated { sockets, .. } => warnings.push(format!(
                "Warning: {file} is too large; only its first {sockets} connections are shown."
            )),
            SourceOutcome::Read { .. } | SourceOutcome::Absent => {}
        }
    }
    if let Some(failure) = &scan.failure {
        warnings.push(format!(
            "Warning: process scan incomplete: {}. Some processes may show \"unknown\".",
            escape_text(failure)
        ));
    }
    if let Some(failure) = snapshot
        .system_scan
        .as_ref()
        .and_then(|s| s.failure.as_ref())
    {
        // Text from the helper: untrusted, escaped like all other collected text.
        warnings.push(format!(
            "Warning: the helper's process scan is incomplete: {}.",
            escape_text(failure)
        ));
    }
    let flagged = snapshot
        .sockets
        .iter()
        .filter(|s| !s.findings.is_empty())
        .count();
    Status {
        summary,
        warnings,
        flagged,
    }
}

/// "updated N s ago".
pub fn updated_text(age: Duration) -> String {
    format!("updated {} s ago", age.as_secs())
}

/// A problem with monitoring itself, if any, in order of severity.
///
/// - `start_error`: the collector could not be started;
/// - `running`: whether the collector thread is alive;
/// - `since_start`: time since the application started;
/// - `last_update_age`: age of the snapshot shown, `None` before the first one.
pub fn monitoring_problem(
    start_error: Option<&str>,
    running: bool,
    since_start: Duration,
    last_update_age: Option<Duration>,
) -> Option<String> {
    if let Some(error) = start_error {
        return Some(format!(
            "Error: could not start monitoring: {}",
            escape_text(error)
        ));
    }
    if !running {
        return Some(
            "Error: monitoring stopped unexpectedly. The list below is no longer updated."
                .to_string(),
        );
    }
    match last_update_age {
        None if since_start > STALE_AFTER => Some(format!(
            "Warning: no data received yet after {} seconds.",
            since_start.as_secs()
        )),
        Some(age) if age > STALE_AFTER => {
            Some(format!("Warning: no update for {} seconds.", age.as_secs()))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use silentwire_core::{IpFamily, ProcessScan, Protocol, SourceFile, SourceStatus, State};

    fn socket(protocol: Protocol, local: &str, remote: Option<&str>, inode: u64) -> Socket {
        Socket {
            protocol,
            family: IpFamily::V4,
            local: local.parse().unwrap(),
            remote: remote.map(|r| r.parse().unwrap()),
            state: State::Established,
            owner: Owner::Known {
                uid: 1000,
                username: Some("alice".into()),
            },
            inode: Some(inode),
            processes: Processes::Unobserved,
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

    fn procs(list: &[(u32, &str)]) -> Processes {
        Processes::Observed(
            list.iter()
                .map(|&(pid, name)| Process {
                    pid,
                    name: name.into(),
                    std_streams: Default::default(),
                    exe_file: None,
                    exe: silentwire_core::Executable::Unknown,
                })
                .collect(),
        )
    }

    #[test]
    fn rows_are_ordered_by_protocol_then_local_then_remote() {
        let snap = snapshot(vec![
            socket(Protocol::Udp, "10.0.0.1:53", None, 1),
            socket(Protocol::Tcp, "10.0.0.2:80", Some("192.0.2.1:9"), 2),
            socket(Protocol::Tcp, "10.0.0.1:443", Some("192.0.2.2:9"), 3),
            socket(Protocol::Tcp, "10.0.0.1:443", Some("192.0.2.1:9"), 4),
        ]);
        let order: Vec<(String, String)> = rows(&snap)
            .into_iter()
            .map(|r| (r.local, r.remote))
            .collect();
        assert_eq!(
            order,
            vec![
                ("10.0.0.1:443".into(), "192.0.2.1:9".into()),
                ("10.0.0.1:443".into(), "192.0.2.2:9".into()),
                ("10.0.0.2:80".into(), "192.0.2.1:9".into()),
                ("10.0.0.1:53".into(), NO_REMOTE.into()),
            ]
        );
    }

    #[test]
    fn order_does_not_depend_on_input_order() {
        let a = socket(Protocol::Tcp, "10.0.0.1:1", None, 1);
        let b = socket(Protocol::Tcp, "10.0.0.1:2", None, 2);
        assert_eq!(
            rows(&snapshot(vec![a.clone(), b.clone()])),
            rows(&snapshot(vec![b, a]))
        );
    }

    #[test]
    fn row_shows_protocol_state_and_addresses() {
        let r = &rows(&snapshot(vec![socket(
            Protocol::Tcp,
            "192.0.2.10:44321",
            Some("198.51.100.7:443"),
            1,
        )]))[0];
        assert_eq!(r.protocol, "tcp");
        assert_eq!(r.state, "ESTAB");
        assert_eq!(r.local, "192.0.2.10:44321");
        assert_eq!(r.remote, "198.51.100.7:443");
    }

    #[test]
    fn user_cell_variants() {
        assert_eq!(
            user_cell(&Owner::Known {
                uid: 1000,
                username: Some("alice".into())
            }),
            Cell::with_hint("alice (1000)", "User: alice\nUser ID: 1000")
        );
        assert_eq!(
            user_cell(&Owner::Known {
                uid: 61234,
                username: None
            }),
            Cell::with_hint("61234", HINT_USER_NO_NAME)
        );
        assert_eq!(
            user_cell(&Owner::Unknown),
            Cell::with_hint("none", HINT_USER_NONE)
        );
    }

    #[test]
    fn process_cell_variants() {
        assert_eq!(
            cell_of(&procs(&[(200, "server"), (201, "server")])),
            Cell::with_hint(
                "server (200), server (201)",
                "PID 200: server\nPID 201: server"
            )
        );
        assert_eq!(
            cell_of(&Processes::Unobserved),
            Cell::with_hint("unknown", HINT_PROCESS_UNKNOWN)
        );
        assert_eq!(
            cell_of(&Processes::NotAttributable),
            Cell::with_hint("none", HINT_PROCESS_NONE)
        );
    }

    #[test]
    fn long_process_lists_are_capped_with_full_list_on_hover() {
        let many: Vec<(u32, &str)> = (1..=25).map(|pid| (pid, "w")).collect();
        let cell = cell_of(&procs(&many));
        assert_eq!(cell.text, "w (1), w (2), w (3) and 22 more");
        let hint = cell.hint.unwrap();
        assert_eq!(hint.lines().count(), MAX_PROCESSES_IN_HINT + 1);
        assert!(hint.starts_with("PID 1: w\n"));
        assert!(hint.ends_with("PID 20: w\nand 5 more"));
    }

    const FILE: silentwire_core::FileId = silentwire_core::FileId { dev: 2049, ino: 7 };

    /// Process cell with every expected path "existing" as file [`FILE`].
    fn cell_of(processes: &Processes) -> Cell {
        process_cell(processes, &mut known::FileIds::with_lookup(|_| Some(FILE)))
    }

    fn proc_at(pid: u32, name: &str, exe: Option<&str>) -> Process {
        Process {
            pid,
            name: name.into(),
            std_streams: Default::default(),
            exe_file: Some(FILE),
            exe: match exe {
                Some(path) => silentwire_core::Executable::Path {
                    path: path.into(),
                    deleted: false,
                },
                None => silentwire_core::Executable::Unknown,
            },
        }
    }

    #[test]
    fn known_processes_get_a_description_below_the_pid_lines() {
        let list = vec![
            proc_at(1269, "avahi-daemon", Some("/usr/sbin/avahi-daemon")),
            proc_at(1270, "avahi-daemon", Some("/usr/sbin/avahi-daemon")),
            proc_at(1300, "my-tool", Some("/usr/bin/my-tool")),
        ];
        let hint = cell_of(&Processes::Observed(list)).hint.unwrap();
        let lines: Vec<&str> = hint.lines().collect();
        assert_eq!(lines.len(), 5, "{hint}");
        assert_eq!(
            lines[..4],
            [
                "PID 1269: avahi-daemon",
                "PID 1270: avahi-daemon",
                "PID 1300: my-tool",
                ""
            ]
        );
        assert!(lines[4].starts_with("avahi-daemon: Local network discovery"));
    }

    #[test]
    fn name_only_and_unexpected_path_are_marked() {
        let list = vec![
            proc_at(5, "cupsd", None),
            proc_at(6, "sshd", Some("/tmp/sshd")),
        ];
        let hint = cell_of(&Processes::Observed(list)).hint.unwrap();
        assert!(hint.contains("\ncupsd (identified by name only, not verified): Printing"));
        assert!(hint.contains("\nsshd: unexpected location `/tmp/sshd`"));
        assert!(!hint.contains("OpenSSH"));
    }

    #[test]
    fn unlisted_processes_keep_their_hover_text() {
        let hint = cell_of(&procs(&[(1, "my-tool")])).hint.unwrap();
        assert_eq!(hint, "PID 1: my-tool");
    }

    #[test]
    fn descriptions_are_capped_but_unexpected_locations_come_first() {
        let names = [
            "sshd", "cupsd", "smbd", "nmbd", "snapd", "dockerd", "chronyd",
        ];
        let mut list: Vec<Process> = names
            .iter()
            .enumerate()
            .map(|(i, n)| proc_at(i as u32 + 1, n, None))
            .collect();
        list.push(proc_at(99, "rpcbind", Some("/tmp/rpcbind")));
        let hint = cell_of(&Processes::Observed(list)).hint.unwrap();
        let lines: Vec<&str> = hint.lines().collect();
        assert_eq!(lines.len(), 8 + 1 + MAX_DESCRIPTIONS_IN_HINT + 1, "{hint}");
        assert!(lines[9].starts_with("rpcbind: unexpected location `/tmp/rpcbind`"));
        assert_eq!(
            *lines.last().unwrap(),
            "and 3 more descriptions or warnings"
        );
    }

    #[test]
    fn replaced_program_file_is_noted() {
        let mut p = proc_at(3, "sshd", None);
        p.exe = silentwire_core::Executable::Path {
            path: "/usr/sbin/sshd".into(),
            deleted: true,
        };
        let hint = cell_of(&Processes::Observed(vec![p])).hint.unwrap();
        assert!(hint.contains("\nsshd (not verified: its program file was replaced"));
        assert!(hint.contains("OpenSSH server"));
    }

    #[test]
    fn different_file_comes_before_descriptions() {
        let mut container_sshd = proc_at(9, "sshd", Some("/usr/sbin/sshd"));
        container_sshd.exe_file = Some(silentwire_core::FileId { dev: 99, ino: 1 });
        let list = vec![proc_at(5, "cupsd", Some("/usr/sbin/cupsd")), container_sshd];
        let hint = cell_of(&Processes::Observed(list)).hint.unwrap();
        let lines: Vec<&str> = hint.lines().collect();
        assert!(
            lines[3].starts_with("sshd (not verified: it runs a different file"),
            "{hint}"
        );
        assert!(lines[4].starts_with("cupsd: Printing system"), "{hint}");
    }

    #[test]
    fn many_distinct_warnings_are_counted_not_listed() {
        let list: Vec<Process> = (1..=2000)
            .map(|pid| proc_at(pid, "sshd", Some(&format!("/tmp/{pid}"))))
            .collect();
        let hint = cell_of(&Processes::Observed(list)).hint.unwrap();
        let warnings = hint
            .lines()
            .filter(|l| l.starts_with("sshd: unexpected"))
            .count();
        assert_eq!(warnings, MAX_DESCRIPTIONS_IN_HINT);
        assert!(
            hint.ends_with("\nand 1995 more descriptions or warnings"),
            "{hint}"
        );
    }

    #[test]
    fn replaced_and_different_files_of_unlisted_processes_are_shown() {
        let mut list: Vec<Process> = (1..=25).map(|pid| proc_at(pid, "w", None)).collect();
        let mut replaced = proc_at(30, "cupsd", None);
        replaced.exe = silentwire_core::Executable::Path {
            path: "/usr/sbin/cupsd".into(),
            deleted: true,
        };
        let mut different = proc_at(31, "sshd", Some("/usr/sbin/sshd"));
        different.exe_file = Some(silentwire_core::FileId { dev: 99, ino: 1 });
        list.extend([replaced, different]);
        let hint = cell_of(&Processes::Observed(list)).hint.unwrap();
        assert!(
            hint.contains("\ncupsd (not verified: its program file was replaced"),
            "{hint}"
        );
        assert!(
            hint.contains("\nsshd (not verified: it runs a different file"),
            "{hint}"
        );
    }

    #[test]
    fn warnings_of_unlisted_processes_are_shown() {
        let mut list: Vec<Process> = (1..=25).map(|pid| proc_at(pid, "w", None)).collect();
        list.push(proc_at(30, "sshd", Some("/tmp/sshd")));
        list.push(proc_at(31, "cupsd", None)); // plain description of an unlisted process
        let hint = cell_of(&Processes::Observed(list)).hint.unwrap();
        assert!(
            hint.contains("\nsshd: unexpected location `/tmp/sshd`"),
            "{hint}"
        );
        assert!(!hint.contains("cupsd"), "{hint}");
    }

    #[test]
    fn hostile_unexpected_path_stays_escaped_and_bounded() {
        let path = format!("/tmp/\u{1b}[2J\u{202E}{}", "x".repeat(5000));
        let hint = cell_of(&Processes::Observed(vec![proc_at(4, "sshd", Some(&path))]))
            .hint
            .unwrap();
        assert!(!hint.contains('\u{1b}') && !hint.contains('\u{202E}'));
        assert!(hint.len() < 1000, "{} bytes", hint.len());
    }

    #[test]
    fn names_keep_spaces_but_escape_controls_invisibles_and_commas() {
        let cell = cell_of(&procs(&[(7, "Isolated Web Co")]));
        assert_eq!(cell.text, "Isolated Web Co (7)");
        let evil = cell_of(&procs(&[(7, "fire\u{202E}fox\u{1b}[2J")]));
        assert_eq!(evil.text, "fire\\u{202e}fox\\u{1b}[2J (7)");
        // A comma cannot fake a second list entry.
        let fake = cell_of(&procs(&[(6666, "x (1), sshd")]));
        assert_eq!(fake.text, "x (1)\\u{2c} sshd (6666)");
        assert_eq!(fake.hint.unwrap(), "PID 6666: x (1)\\u{2c} sshd");
        let user = user_cell(&Owner::Known {
            uid: 1,
            username: Some("a\u{200B}b".into()),
        });
        assert_eq!(user.text, "a\\u{200b}b (1)");
    }

    #[test]
    fn status_summarises_counts_and_explains_unknown_processes() {
        let mut snap = snapshot(vec![socket(Protocol::Tcp, "10.0.0.1:1", None, 1)]);
        snap.process_scan = ProcessScan {
            processes: 450,
            readable: 125,
            inaccessible: 325,
            vanished: 0,
            failure: None,
        };
        let s = status(&snap);
        assert_eq!(
            s.summary,
            "processes: 125 of 450 readable; \
             connections of the other 325 (other users or protected processes) show \"unknown\""
        );
        assert!(s.warnings.is_empty());
    }

    #[test]
    fn status_with_helper_reports_all_users_and_escapes_its_failure_text() {
        let mut snap = snapshot(vec![]);
        snap.process_scan = ProcessScan {
            processes: 450,
            readable: 125,
            inaccessible: 325,
            vanished: 0,
            failure: None,
        };
        snap.system_scan = Some(ProcessScan {
            processes: 452,
            readable: 450,
            inaccessible: 2,
            vanished: 0,
            failure: Some("tcp6: x\u{1b}[2J".into()),
        });
        let s = status(&snap);
        assert_eq!(
            s.summary,
            "processes: all users, 450 of 452 readable (administrator access active); \
             2 still unreadable"
        );
        assert_eq!(
            s.warnings,
            vec![
                "Warning: the helper's process scan is incomplete: tcp6: x\\u{1b}[2J.".to_string()
            ]
        );
    }

    #[test]
    fn incomplete_snapshots_produce_warnings() {
        let mut snap = snapshot(vec![]);
        snap.sources = vec![
            SourceStatus {
                file: SourceFile::Tcp,
                outcome: SourceOutcome::Failed("read failed: x\ny".into()),
            },
            SourceStatus {
                file: SourceFile::Tcp6,
                outcome: SourceOutcome::Absent,
            },
            SourceStatus {
                file: SourceFile::Udp,
                outcome: SourceOutcome::Truncated {
                    sockets: 12,
                    parse_errors: 0,
                    limit: 100,
                },
            },
        ];
        snap.process_scan.failure = Some("cannot list /proc".into());
        assert_eq!(
            status(&snap).warnings,
            vec![
                "Warning: could not read /proc/net/tcp: read failed: x\\u{a}y. Its connections are missing.".to_string(),
                "Warning: /proc/net/udp is too large; only its first 12 connections are shown.".to_string(),
                "Warning: process scan incomplete: cannot list /proc. Some processes may show \"unknown\".".to_string(),
            ]
        );
    }

    #[test]
    fn prepare_combines_rows_and_status() {
        let snap = snapshot(vec![socket(Protocol::Tcp, "10.0.0.1:1", None, 1)]);
        let prepared = prepare(&snap);
        assert_eq!(prepared.rows, rows(&snap));
        assert_eq!(prepared.status, status(&snap));
    }

    #[test]
    fn filter_keys_follow_row_order() {
        let mut a = socket(Protocol::Tcp, "10.0.0.2:1", None, 1);
        a.processes = procs(&[(1, "zeta")]);
        let mut b = socket(Protocol::Tcp, "10.0.0.1:1", None, 2);
        b.processes = procs(&[(2, "alpha")]);
        let prepared = prepare(&snapshot(vec![a, b]));
        let mut filter = Filter::default();
        filter.set_search("alpha");
        // "alpha" belongs to 10.0.0.1, which sorts first.
        assert_eq!(visible_rows(&prepared.keys, &filter), vec![0]);
        assert_eq!(prepared.rows[0].local, "10.0.0.1:1");
        assert_eq!(prepared.keys.len(), prepared.rows.len());
    }

    #[test]
    fn visible_rows_keeps_table_order_and_default_shows_all() {
        let prepared = prepare(&snapshot(vec![
            socket(Protocol::Udp, "10.0.0.1:53", None, 1),
            socket(Protocol::Tcp, "10.0.0.1:80", None, 2),
            socket(Protocol::Tcp, "127.0.0.1:631", None, 3),
        ]));
        assert_eq!(
            visible_rows(&prepared.keys, &Filter::default()),
            vec![0, 1, 2]
        );
        let mut filter = Filter::default();
        filter.udp = false;
        filter.show_loopback = false;
        assert_eq!(visible_rows(&prepared.keys, &filter), vec![0]);
        assert_eq!(prepared.rows[0].local, "10.0.0.1:80");
    }

    #[test]
    fn visible_rows_are_recomputed_only_when_snapshot_or_filter_changes() {
        let prepared = prepare(&snapshot(vec![
            socket(Protocol::Udp, "10.0.0.1:53", None, 1),
            socket(Protocol::Tcp, "10.0.0.1:80", None, 2),
        ]));
        let mut cache = VisibleRows::default();
        let mut filter = Filter::default();
        assert!(cache.update(1, &prepared.keys, &filter));
        assert_eq!(cache.indices(), &[0, 1]);
        assert!(!cache.update(1, &prepared.keys, &filter), "nothing changed");
        filter.udp = false;
        assert!(cache.update(1, &prepared.keys, &filter), "filter changed");
        assert_eq!(cache.indices(), &[0]);
        assert!(cache.update(2, &prepared.keys, &filter), "new snapshot");
        assert!(!cache.update(2, &prepared.keys, &filter));
    }

    #[test]
    fn counts_and_state_menu_texts() {
        assert_eq!(counts_text(14, 112), "14 of 112 connections shown");
        assert_eq!(counts_text(0, 1), "0 of 1 connection shown");
        let mut filter = Filter::default();
        assert_eq!(state_menu_text(&filter), "State: all");
        filter.set_state_shown(StateCategory::Listen, false);
        assert_eq!(state_menu_text(&filter), "State: 11 of 12");
        for category in StateCategory::ALL {
            filter.set_state_shown(category, false);
        }
        assert_eq!(state_menu_text(&filter), "State: none");
    }

    #[test]
    fn updated_text_shows_whole_seconds() {
        assert_eq!(updated_text(Duration::from_millis(1900)), "updated 1 s ago");
    }

    #[test]
    fn monitoring_problems_in_order_of_severity() {
        let s = Duration::from_secs;
        assert_eq!(
            monitoring_problem(Some("no threads"), false, s(1), None),
            Some("Error: could not start monitoring: no threads".into())
        );
        assert_eq!(
            monitoring_problem(None, false, s(100), Some(s(100))),
            Some(
                "Error: monitoring stopped unexpectedly. The list below is no longer updated."
                    .into()
            )
        );
        assert_eq!(monitoring_problem(None, true, s(1), None), None);
        assert_eq!(
            monitoring_problem(None, true, s(7), None),
            Some("Warning: no data received yet after 7 seconds.".into())
        );
        assert_eq!(monitoring_problem(None, true, s(60), Some(s(6))), None);
        assert_eq!(
            monitoring_problem(None, true, s(60), Some(s(7))),
            Some("Warning: no update for 7 seconds.".into())
        );
    }

    #[test]
    fn flag_cell_shows_most_severe_level_and_escaped_explanations() {
        assert_eq!(flag_cell(&[]).text, "");
        assert_eq!(flag_cell(&[]).hint, None);
        let findings = vec![
            Finding {
                rule: silentwire_core::Rule::Det001,
                severity: Severity::Warning,
                explanation: "Process `x\\u{1b}[2J` (PID 1) runs from `/tmp/x`.".into(),
            },
            Finding {
                rule: silentwire_core::Rule::Det004,
                severity: Severity::Info,
                explanation: "A process is connected to 203.0.113.5 on port 4444.".into(),
            },
        ];
        let cell = flag_cell(&findings);
        assert_eq!(cell.text, "Warning");
        assert_eq!(
            cell.hint.unwrap(),
            "Flagged for review.\n\n\
             DET-001 (Warning): Process `x\\u{1b}[2J` (PID 1) runs from `/tmp/x`.\n\n\
             DET-004 (Info): A process is connected to 203.0.113.5 on port 4444."
        );
        let info_only = flag_cell(&findings[1..]);
        assert_eq!(info_only.text, "Info");
        assert_eq!(flagged_text(3), "3 flagged for review");
    }

    #[test]
    fn rows_carry_severity_and_status_counts_flagged_connections() {
        let mut flagged = socket(Protocol::Tcp, "10.0.0.1:1", None, 1);
        flagged.findings = vec![Finding {
            rule: silentwire_core::Rule::Det003,
            severity: Severity::Info,
            explanation: "x".into(),
        }];
        let snap = snapshot(vec![flagged, socket(Protocol::Tcp, "10.0.0.1:2", None, 2)]);
        let prepared = prepare(&snap);
        assert_eq!(prepared.rows[0].severity, Some(Severity::Info));
        assert_eq!(prepared.rows[1].severity, None);
        assert_eq!(prepared.status.flagged, 1);
    }
}
