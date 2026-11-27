//! Presentation: converts a snapshot into display rows and status text.
//!
//! Pure functions without any GUI dependency, computed once per snapshot and
//! unit-tested without a window. All untrusted text (usernames, process names, error
//! messages) is escaped with the core's shared escaping functions.

use silentwire_core::text::{escape_field, escape_text};
use silentwire_core::{Owner, Processes, Snapshot, Socket, SourceOutcome};

/// Shown when a socket has no remote endpoint (listening or unconnected).
pub const NO_REMOTE: &str = "—";

pub const HINT_USER_NO_NAME: &str =
    "This user ID has no entry in /etc/passwd, so only the number is shown.";
pub const HINT_USER_UNKNOWN: &str =
    "A closing connection kept by the kernel (TIME-WAIT or similar). It no longer has an owner.";
pub const HINT_PROCESS_UNKNOWN: &str = "Held by a process of another user or by a protected process, \
     which cannot be read without elevated privileges, or the socket changed during the scan.";
pub const HINT_PROCESS_NONE: &str =
    "No process holds this socket: it is a closing connection kept by the kernel.";

/// A table cell: text plus an optional explanation shown on hover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub text: String,
    pub hint: Option<&'static str>,
}

impl Cell {
    fn plain(text: String) -> Cell {
        Cell { text, hint: None }
    }

    fn explained(text: impl Into<String>, hint: &'static str) -> Cell {
        Cell {
            text: text.into(),
            hint: Some(hint),
        }
    }
}

/// One table row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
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
    pub summary: String,
    /// Shown prominently; empty when the snapshot is complete.
    pub warnings: Vec<String>,
}

/// Builds the table rows in a stable order (protocol, local address, remote address,
/// then inode), so rows do not jump between refreshes.
pub fn rows(snapshot: &Snapshot) -> Vec<Row> {
    let mut sockets: Vec<&Socket> = snapshot.sockets.iter().collect();
    sockets.sort_by_key(|s| (s.protocol.name(), s.local, s.remote, s.inode));
    sockets.into_iter().map(row).collect()
}

fn row(socket: &Socket) -> Row {
    Row {
        protocol: socket.protocol.name(),
        state: socket.state.label(),
        local: socket.local.to_string(),
        remote: socket
            .remote
            .map_or_else(|| NO_REMOTE.to_string(), |r| r.to_string()),
        user: user_cell(&socket.owner),
        process: process_cell(&socket.processes),
    }
}

/// `name (uid)`, the UID alone if the name is unknown, or `unknown` without an owner.
pub fn user_cell(owner: &Owner) -> Cell {
    match owner {
        Owner::Known {
            uid,
            username: Some(name),
        } => Cell::plain(format!("{} ({uid})", escape_field(name))),
        Owner::Known {
            uid,
            username: None,
        } => Cell::explained(uid.to_string(), HINT_USER_NO_NAME),
        Owner::Unknown => Cell::explained("unknown", HINT_USER_UNKNOWN),
    }
}

/// `name (pid)` for each observable process, `unknown`, or `none`.
pub fn process_cell(processes: &Processes) -> Cell {
    match processes {
        Processes::Observed(list) => Cell::plain(
            list.iter()
                .map(|p| format!("{} ({})", escape_field(&p.name), p.pid))
                .collect::<Vec<_>>()
                .join(", "),
        ),
        Processes::Unobserved => Cell::explained("unknown", HINT_PROCESS_UNKNOWN),
        Processes::NotAttributable => Cell::explained("none", HINT_PROCESS_NONE),
    }
}

/// Status line for a snapshot.
pub fn status(snapshot: &Snapshot) -> Status {
    let scan = &snapshot.process_scan;
    let mut summary = format!(
        "{} connections · updated every 2 seconds · processes: {} of {} readable",
        snapshot.sockets.len(),
        scan.readable,
        scan.processes
    );
    if scan.inaccessible > 0 {
        summary.push_str(&format!(
            "; connections of the other {} (other users or protected processes) show \"unknown\"",
            scan.inaccessible
        ));
    }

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
    Status { summary, warnings }
}

#[cfg(test)]
mod tests {
    use super::*;
    use silentwire_core::{
        IpFamily, Process, ProcessScan, Protocol, SourceFile, SourceStatus, State,
    };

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
        }
    }

    fn snapshot(sockets: Vec<Socket>) -> Snapshot {
        Snapshot {
            sockets,
            sources: vec![],
            process_scan: ProcessScan::default(),
        }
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
            Cell::plain("alice (1000)".into())
        );
        assert_eq!(
            user_cell(&Owner::Known {
                uid: 61234,
                username: None
            }),
            Cell::explained("61234", HINT_USER_NO_NAME)
        );
        assert_eq!(
            user_cell(&Owner::Unknown),
            Cell::explained("unknown", HINT_USER_UNKNOWN)
        );
    }

    #[test]
    fn process_cell_variants() {
        let two = Processes::Observed(vec![
            Process {
                pid: 200,
                name: "server".into(),
            },
            Process {
                pid: 201,
                name: "server".into(),
            },
        ]);
        assert_eq!(
            process_cell(&two),
            Cell::plain("server (200), server (201)".into())
        );
        assert_eq!(
            process_cell(&Processes::Unobserved),
            Cell::explained("unknown", HINT_PROCESS_UNKNOWN)
        );
        assert_eq!(
            process_cell(&Processes::NotAttributable),
            Cell::explained("none", HINT_PROCESS_NONE)
        );
    }

    #[test]
    fn untrusted_names_are_escaped() {
        let evil = Processes::Observed(vec![Process {
            pid: 7,
            name: "fire\u{202E}fox\u{1b}[2J".into(),
        }]);
        assert_eq!(process_cell(&evil).text, "fire\\u{202e}fox\\u{1b}[2J (7)");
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
            "1 connections · updated every 2 seconds · processes: 125 of 450 readable; \
             connections of the other 325 (other users or protected processes) show \"unknown\""
        );
        assert!(s.warnings.is_empty());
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
        let warnings = status(&snap).warnings;
        assert_eq!(
            warnings,
            vec![
                "Warning: could not read /proc/net/tcp: read failed: x\\u{a}y. Its connections are missing.".to_string(),
                "Warning: /proc/net/udp is too large; only its first 12 connections are shown.".to_string(),
                "Warning: process scan incomplete: cannot list /proc. Some processes may show \"unknown\".".to_string(),
            ]
        );
    }
}
