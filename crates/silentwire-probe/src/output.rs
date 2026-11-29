//! Text rendering of snapshots.
//!
//! Output is one socket per line with whitespace-separated columns, so it can be
//! processed with standard tools. Every column is guaranteed to contain no whitespace.
//! Lines starting with `#` are comments (source status).

use std::fmt::Write as _;

use silentwire_core::{Owner, Processes, Snapshot, Socket, SourceOutcome};

/// Column header line.
pub const HEADER: &str = "PROTO STATE LOCAL REMOTE UID USER INODE PROCESS FLAGS";

// Escaping of untrusted text is shared with the desktop application.
pub use silentwire_core::text::{escape_field as sanitize_field, escape_text as sanitize_text};

/// Renders one socket as a line of columns.
pub fn socket_line(socket: &Socket) -> String {
    let remote = socket
        .remote
        .map_or_else(|| "*".to_string(), |addr| addr.to_string());
    let uid = match socket.owner {
        Owner::Known { uid, .. } => uid.to_string(),
        Owner::Unknown => "unknown".to_string(),
    };
    let inode = socket
        .inode
        .map_or_else(|| "-".to_string(), |inode| inode.to_string());
    format!(
        "{} {} {} {} {} {} {} {} {}",
        socket.protocol.name(),
        socket.state.label(),
        socket.local,
        remote,
        uid,
        sanitize_field(&socket.owner.display_name()),
        inode,
        processes_field(&socket.processes),
        flags_field(socket)
    )
}

/// Renders the FLAGS column: detection rule IDs (FR-003) separated by commas, or `-`.
pub fn flags_field(socket: &Socket) -> String {
    if socket.findings.is_empty() {
        return "-".to_string();
    }
    socket
        .findings
        .iter()
        .map(|f| f.rule.id())
        .collect::<Vec<_>>()
        .join(",")
}

/// Renders the PROCESS column: `-` if not attributable, `unknown` if unobserved,
/// otherwise `name/pid` entries separated by commas. Commas and slashes in names are
/// escaped, so a name such as `sshd/1` cannot be read as a different PID.
pub fn processes_field(processes: &Processes) -> String {
    match processes {
        Processes::NotAttributable => "-".to_string(),
        Processes::Unobserved => "unknown".to_string(),
        Processes::Observed(list) => list
            .iter()
            .map(|p| {
                format!(
                    "{}/{}",
                    sanitize_field(&p.name)
                        .replace(',', "\\u{2c}")
                        .replace('/', "\\u{2f}"),
                    p.pid
                )
            })
            .collect::<Vec<_>>()
            .join(","),
    }
}

/// Renders the full snapshot: header, sockets and source status comments.
pub fn render(snapshot: &Snapshot) -> String {
    let mut out = String::new();
    out.push_str(HEADER);
    out.push('\n');
    for socket in &snapshot.sockets {
        out.push_str(&socket_line(socket));
        out.push('\n');
    }
    out.push_str(&render_sources(snapshot));
    out
}

/// Renders one `#` comment line per source table, plus the process scan summary.
pub fn render_sources(snapshot: &Snapshot) -> String {
    let mut out = String::new();
    let scan = &snapshot.process_scan;
    let _ = writeln!(
        out,
        "# processes: {} found, {} readable, {} inaccessible, {} vanished",
        scan.processes, scan.readable, scan.inaccessible, scan.vanished
    );
    if let Some(failure) = &scan.failure {
        let _ = writeln!(out, "# processes: FAILED: {}", sanitize_text(failure));
    }
    for source in &snapshot.sources {
        let name = source.file.file_name();
        let _ = match &source.outcome {
            SourceOutcome::Read {
                sockets,
                parse_errors,
            } => writeln!(
                out,
                "# source {name}: read, {sockets} sockets, {parse_errors} parse errors"
            ),
            SourceOutcome::Truncated {
                sockets,
                parse_errors,
                limit,
            } => writeln!(
                out,
                "# source {name}: TRUNCATED at {limit} bytes, {sockets} sockets, {parse_errors} parse errors"
            ),
            SourceOutcome::Absent => writeln!(out, "# source {name}: absent"),
            SourceOutcome::Failed(reason) => {
                writeln!(out, "# source {name}: FAILED: {}", sanitize_text(reason))
            }
        };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use silentwire_core::{
        IpFamily, Process, ProcessScan, Protocol, SourceFile, SourceStatus, State,
    };

    fn socket(owner: Owner, remote: Option<&str>, inode: Option<u64>) -> Socket {
        Socket {
            protocol: Protocol::Tcp,
            family: IpFamily::V6,
            local: "[::1]:631".parse().unwrap(),
            remote: remote.map(|r| r.parse().unwrap()),
            state: State::Listen,
            owner,
            inode,
            processes: match inode {
                None => Processes::NotAttributable,
                Some(_) => Processes::Unobserved,
            },
            findings: vec![],
        }
    }

    #[test]
    fn known_owner_with_username() {
        let line = socket_line(&socket(
            Owner::Known {
                uid: 0,
                username: Some("root".into()),
            },
            None,
            Some(48505),
        ));
        assert_eq!(line, "tcp LISTEN [::1]:631 * 0 root 48505 unknown -");
    }

    #[test]
    fn unresolved_username_shows_uid() {
        let line = socket_line(&socket(
            Owner::Known {
                uid: 61234,
                username: None,
            },
            Some("[2001:db8::2]:443"),
            Some(1),
        ));
        assert_eq!(
            line,
            "tcp LISTEN [::1]:631 [2001:db8::2]:443 61234 61234 1 unknown -"
        );
    }

    #[test]
    fn unknown_owner_and_missing_inode_are_explicit() {
        let line = socket_line(&socket(Owner::Unknown, None, None));
        assert_eq!(line, "tcp LISTEN [::1]:631 * unknown unknown - - -");
    }

    #[test]
    fn every_column_is_free_of_whitespace() {
        let line = socket_line(&socket(
            Owner::Known {
                uid: 5,
                username: Some("evil name\n\u{1b}".into()),
            },
            None,
            None,
        ));
        assert_eq!(line.split(' ').count(), 9, "{line}");
        assert!(!line.contains('\n'));
    }

    #[test]
    fn sources_are_rendered_as_comments() {
        let snapshot = Snapshot {
            process_scan: ProcessScan {
                processes: 10,
                readable: 4,
                inaccessible: 5,
                vanished: 1,
                failure: None,
            },
            sockets: vec![],
            sources: vec![
                SourceStatus {
                    file: SourceFile::Tcp,
                    outcome: SourceOutcome::Read {
                        sockets: 3,
                        parse_errors: 1,
                    },
                },
                SourceStatus {
                    file: SourceFile::Tcp6,
                    outcome: SourceOutcome::Absent,
                },
                SourceStatus {
                    file: SourceFile::Udp,
                    outcome: SourceOutcome::Failed("read failed: x\ny".into()),
                },
                SourceStatus {
                    file: SourceFile::Udp6,
                    outcome: SourceOutcome::Truncated {
                        sockets: 2,
                        parse_errors: 0,
                        limit: 100,
                    },
                },
            ],
            system_scan: None,
        };
        assert_eq!(
            render(&snapshot),
            "PROTO STATE LOCAL REMOTE UID USER INODE PROCESS FLAGS\n\
             # processes: 10 found, 4 readable, 5 inaccessible, 1 vanished\n\
             # source tcp: read, 3 sockets, 1 parse errors\n\
             # source tcp6: absent\n\
             # source udp: FAILED: read failed: x\\u{a}y\n\
             # source udp6: TRUNCATED at 100 bytes, 2 sockets, 0 parse errors\n"
        );
    }

    #[test]
    fn processes_column_lists_observed_processes_and_escapes_names() {
        let observed = Processes::Observed(vec![
            Process {
                pid: 200,
                name: "server".into(),
                std_streams: Default::default(),
                exe_file: None,
                exe: silentwire_core::Executable::Unknown,
            },
            Process {
                pid: 201,
                name: "Web Content,x".into(),
                std_streams: Default::default(),
                exe_file: None,
                exe: silentwire_core::Executable::Unknown,
            },
        ]);
        assert_eq!(
            processes_field(&observed),
            "server/200,Web\\u{20}Content\\u{2c}x/201"
        );
        let spoof = Processes::Observed(vec![Process {
            pid: 4321,
            name: "sshd/1".into(),
            std_streams: Default::default(),
            exe_file: None,
            exe: silentwire_core::Executable::Unknown,
        }]);
        assert_eq!(processes_field(&spoof), "sshd\\u{2f}1/4321");
        assert_eq!(processes_field(&Processes::Unobserved), "unknown");
        assert_eq!(processes_field(&Processes::NotAttributable), "-");
    }

    #[test]
    fn process_scan_failure_is_rendered_escaped() {
        let snapshot = Snapshot {
            sockets: vec![],
            sources: vec![],
            process_scan: ProcessScan {
                failure: Some("x\ny".into()),
                ..ProcessScan::default()
            },
            system_scan: None,
        };
        assert_eq!(
            render_sources(&snapshot),
            "# processes: 0 found, 0 readable, 0 inaccessible, 0 vanished\n\
             # processes: FAILED: x\\u{a}y\n"
        );
    }

    #[test]
    fn flags_column_lists_rule_ids() {
        let mut s = socket(Owner::Unknown, None, None);
        assert_eq!(flags_field(&s), "-");
        s.findings = vec![
            silentwire_core::Finding {
                rule: silentwire_core::Rule::Det001,
                severity: silentwire_core::Severity::Warning,
                explanation: "a".into(),
            },
            silentwire_core::Finding {
                rule: silentwire_core::Rule::Det003,
                severity: silentwire_core::Severity::Info,
                explanation: "b".into(),
            },
        ];
        assert_eq!(flags_field(&s), "DET-001,DET-003");
    }
}
