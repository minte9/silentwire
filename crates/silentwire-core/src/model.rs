//! Domain model for socket snapshots.

use std::fmt;
use std::net::SocketAddr;

/// Transport protocol of a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// Transmission Control Protocol.
    Tcp,
    /// User Datagram Protocol.
    Udp,
}

impl Protocol {
    /// Lower-case name as used by `ss` (`tcp`, `udp`).
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

/// Socket family: the kernel table the socket was read from.
///
/// IPv4-mapped addresses (`::ffff:192.0.2.1`) in IPv6 sockets keep [`IpFamily::V6`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpFamily {
    /// Read from `/proc/net/tcp` or `/proc/net/udp`.
    V4,
    /// Read from `/proc/net/tcp6` or `/proc/net/udp6`.
    V6,
}

/// Socket state as reported by the kernel.
///
/// UDP sockets use the same codes: `Established` for connected sockets and `Close`
/// for unconnected ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum State {
    /// `TCP_ESTABLISHED` (1).
    Established,
    /// `TCP_SYN_SENT` (2).
    SynSent,
    /// `TCP_SYN_RECV` (3).
    SynRecv,
    /// `TCP_FIN_WAIT1` (4).
    FinWait1,
    /// `TCP_FIN_WAIT2` (5).
    FinWait2,
    /// `TCP_TIME_WAIT` (6).
    TimeWait,
    /// `TCP_CLOSE` (7); for UDP, an unconnected socket.
    Close,
    /// `TCP_CLOSE_WAIT` (8).
    CloseWait,
    /// `TCP_LAST_ACK` (9).
    LastAck,
    /// `TCP_LISTEN` (10).
    Listen,
    /// `TCP_CLOSING` (11).
    Closing,
    /// `TCP_NEW_SYN_RECV` (12).
    NewSynRecv,
    /// A code this version does not recognise.
    Unknown(u8),
}

impl State {
    /// Maps a kernel state code to a [`State`].
    pub fn from_code(code: u8) -> State {
        match code {
            1 => State::Established,
            2 => State::SynSent,
            3 => State::SynRecv,
            4 => State::FinWait1,
            5 => State::FinWait2,
            6 => State::TimeWait,
            7 => State::Close,
            8 => State::CloseWait,
            9 => State::LastAck,
            10 => State::Listen,
            11 => State::Closing,
            12 => State::NewSynRecv,
            other => State::Unknown(other),
        }
    }

    /// State label as printed by `ss` (for example `ESTAB`, `UNCONN`, `TIME-WAIT`).
    ///
    /// Unrecognised codes are rendered as `UNKNOWN(<code>)`.
    pub fn label(self) -> String {
        let label = match self {
            State::Established => "ESTAB",
            State::SynSent => "SYN-SENT",
            State::SynRecv | State::NewSynRecv => "SYN-RECV",
            State::FinWait1 => "FIN-WAIT-1",
            State::FinWait2 => "FIN-WAIT-2",
            State::TimeWait => "TIME-WAIT",
            State::Close => "UNCONN",
            State::CloseWait => "CLOSE-WAIT",
            State::LastAck => "LAST-ACK",
            State::Listen => "LISTEN",
            State::Closing => "CLOSING",
            State::Unknown(code) => return format!("UNKNOWN({code})"),
        };
        label.to_string()
    }
}

/// The user owning a socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// The kernel reported an owning UID.
    Known {
        /// Numeric user ID.
        uid: u32,
        /// Username from `/etc/passwd`, or `None` if the UID is not listed there.
        /// Consumers display the numeric UID in that case (ADR-0006).
        username: Option<String>,
    },
    /// The owner cannot be determined: kernel timewait minisockets (TIME_WAIT and
    /// orphaned FIN-WAIT-2 sockets) have no owner.
    Unknown,
}

impl Owner {
    /// Owner name for display: the username, else the numeric UID, else `unknown`.
    pub fn display_name(&self) -> String {
        match self {
            Owner::Known {
                username: Some(name),
                ..
            } => name.clone(),
            Owner::Known {
                uid,
                username: None,
            } => uid.to_string(),
            Owner::Unknown => "unknown".to_string(),
        }
    }
}

/// One observed socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    /// Transport protocol.
    pub protocol: Protocol,
    /// Socket family (source table).
    pub family: IpFamily,
    /// Local address and port.
    pub local: SocketAddr,
    /// Remote address and port; `None` when not connected (listening or unconnected).
    pub remote: Option<SocketAddr>,
    /// Kernel state.
    pub state: State,
    /// Owning user.
    pub owner: Owner,
    /// Kernel socket inode; `None` when the kernel reports 0, meaning the socket
    /// cannot be attributed to a process.
    pub inode: Option<u64>,
    /// Processes holding this socket, as far as they are observable.
    pub processes: Processes,
    /// Detection findings for this socket (FR-003); empty if none.
    pub findings: Vec<Finding>,
}

/// The executable file of a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Executable {
    /// Not readable (other users' or protected processes) or not collected.
    Unknown,
    /// Path of the executable as reported by the kernel. Untrusted: display layers
    /// must escape it.
    Path {
        /// The path, without the kernel's ` (deleted)` marker. Bytes that are not valid
        /// UTF-8 are replaced (U+FFFD); the path is kept. Shared between all sockets of
        /// the process.
        path: std::sync::Arc<str>,
        /// `true` if the file was deleted (or never existed on disk, e.g. memfd)
        /// while the process runs.
        deleted: bool,
    },
}

/// Severity of a detection finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing; often legitimate.
    Info,
    /// Worth checking.
    Warning,
}

impl Severity {
    /// "Info" or "Warning".
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Warning => "Warning",
        }
    }
}

/// Detection rules (FR-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    /// Executable in a temporary directory.
    Det001,
    /// Executable deleted while running.
    Det002,
    /// TCP listener on all interfaces.
    Det003,
    /// Uncommon port on a public remote address.
    Det004,
    /// Connections to many distinct remote addresses.
    Det005,
    /// Network connection on a standard stream (remote shell).
    Det006,
    /// Shell or relay tool with a non-loopback connection or listener.
    Det007,
    /// Executable in a hidden directory of a home folder.
    Det008,
    /// Known program name at an unexpected path.
    Det009,
    /// Program using the network for the first time (FR-006).
    Det010,
    /// New listener on a non-loopback address (FR-006).
    Det011,
}

impl Rule {
    /// Identifier as shown to the user, e.g. `DET-001`.
    pub fn id(self) -> &'static str {
        match self {
            Rule::Det001 => "DET-001",
            Rule::Det002 => "DET-002",
            Rule::Det003 => "DET-003",
            Rule::Det004 => "DET-004",
            Rule::Det005 => "DET-005",
            Rule::Det006 => "DET-006",
            Rule::Det007 => "DET-007",
            Rule::Det008 => "DET-008",
            Rule::Det009 => "DET-009",
            Rule::Det010 => "DET-010",
            Rule::Det011 => "DET-011",
        }
    }
}

/// One detection result for a socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The rule that fired.
    pub rule: Rule,
    /// Its severity.
    pub severity: Severity,
    /// Plain-language explanation with the concrete values (raw; escape for display).
    pub explanation: String,
}

impl Finding {
    /// The text that identifies this finding together with its rule, for repeat
    /// suppression of notifications (FR-007) and for the event log (FR-006): the
    /// explanation without values that change while the finding lasts. For DET-005
    /// that is the process label without the address count (D85), so a changing
    /// count does not make a new finding; for every other rule the whole explanation.
    pub fn identity(&self) -> &str {
        match self.rule {
            Rule::Det005 => self
                .explanation
                .rfind(crate::detect::DET005_COUNT_INTRO)
                .and_then(|end| self.explanation.get(..end))
                .unwrap_or(&self.explanation),
            _ => &self.explanation,
        }
    }
}

/// A process holding a socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    /// Process ID.
    pub pid: u32,
    /// Process name from `/proc/<pid>/comm` (at most 15 bytes, chosen by the process
    /// itself). Untrusted: display layers must escape it.
    pub name: String,
    /// The executable file (DET-001/DET-002).
    pub exe: Executable,
    /// Identity of the running executable file (`stat` of `/proc/<pid>/exe`, which
    /// works across mount namespaces), so FR-005 can check that it is the very file
    /// found at the expected path on this system. `None` if not readable.
    pub exe_file: Option<FileId>,
    /// Standard streams (descriptors 0, 1, 2) on which this process holds this socket
    /// (DET-006).
    pub std_streams: StdStreams,
}

/// Which standard streams of a process refer to a socket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StdStreams {
    /// Descriptor 0.
    pub stdin: bool,
    /// Descriptor 1.
    pub stdout: bool,
    /// Descriptor 2.
    pub stderr: bool,
}

impl StdStreams {
    /// `true` if any standard stream refers to the socket.
    pub fn any(self) -> bool {
        self.stdin || self.stdout || self.stderr
    }

    /// Marks the stream for descriptor number `fd` (0, 1 or 2; others are ignored).
    pub fn mark(&mut self, fd: &str) {
        match fd {
            "0" => self.stdin = true,
            "1" => self.stdout = true,
            "2" => self.stderr = true,
            _ => {}
        }
    }

    /// Bit mask: bit 0 stdin, bit 1 stdout, bit 2 stderr (helper protocol).
    pub fn bits(self) -> u8 {
        u8::from(self.stdin) | u8::from(self.stdout) << 1 | u8::from(self.stderr) << 2
    }

    /// Inverse of [`StdStreams::bits`]; `None` above 7.
    pub fn from_bits(bits: u8) -> Option<Self> {
        (bits <= 7).then_some(StdStreams {
            stdin: bits & 1 != 0,
            stdout: bits & 2 != 0,
            stderr: bits & 4 != 0,
        })
    }
}

/// Identity of a file: device and inode number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId {
    /// Device number (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
}

/// Which processes hold a socket (FR-001: zero, one or multiple; never duplicated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Processes {
    /// The socket has no inode (timewait minisockets, request and orphaned sockets),
    /// so no process can hold it.
    NotAttributable,
    /// No observable process holds the socket: its processes belong to other users or
    /// are protected, or it was closed or passed on during the scan. Display as unknown.
    Unobserved,
    /// One or more observable processes hold the socket, sorted by PID, no duplicates.
    Observed(Vec<Process>),
}

/// Statistics of the process scan, so consumers can explain unknown processes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessScan {
    /// Process directories found in `/proc`.
    pub processes: usize,
    /// Processes whose open sockets were read.
    pub readable: usize,
    /// Processes whose file descriptors or process information could not be read or
    /// parsed (mostly other users' and protected processes).
    pub inaccessible: usize,
    /// Processes that exited, or whose PID was reused, during the scan.
    pub vanished: usize,
    /// Set when the scan could not be performed completely (for example, the process
    /// directory could not be listed); process information is then incomplete.
    pub failure: Option<String>,
}

/// Processes holding network sockets, as seen by one process scan: the input that a
/// privileged helper provides to the collector (FR-004, ADR-0007).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemProcesses {
    /// Socket inode → processes holding it, sorted by PID, without duplicates.
    pub by_inode: std::collections::HashMap<u64, Vec<Process>>,
    /// Statistics of that scan.
    pub scan: ProcessScan,
}

/// A kernel socket table read by the collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceFile {
    /// `/proc/net/tcp`.
    Tcp,
    /// `/proc/net/tcp6`.
    Tcp6,
    /// `/proc/net/udp`.
    Udp,
    /// `/proc/net/udp6`.
    Udp6,
}

impl SourceFile {
    /// All sources in collection order.
    pub const ALL: [SourceFile; 4] = [
        SourceFile::Tcp,
        SourceFile::Tcp6,
        SourceFile::Udp,
        SourceFile::Udp6,
    ];

    /// File name inside `/proc/net`.
    pub fn file_name(self) -> &'static str {
        match self {
            SourceFile::Tcp => "tcp",
            SourceFile::Tcp6 => "tcp6",
            SourceFile::Udp => "udp",
            SourceFile::Udp6 => "udp6",
        }
    }

    /// Protocol of the sockets in this table.
    pub fn protocol(self) -> Protocol {
        match self {
            SourceFile::Tcp | SourceFile::Tcp6 => Protocol::Tcp,
            SourceFile::Udp | SourceFile::Udp6 => Protocol::Udp,
        }
    }

    /// Family of the sockets in this table.
    pub fn family(self) -> IpFamily {
        match self {
            SourceFile::Tcp | SourceFile::Udp => IpFamily::V4,
            SourceFile::Tcp6 | SourceFile::Udp6 => IpFamily::V6,
        }
    }
}

/// Result of reading one source table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceOutcome {
    /// The table was read; `parse_errors` malformed lines were skipped.
    Read {
        /// Number of unique sockets taken from this table.
        sockets: usize,
        /// Number of malformed lines skipped.
        parse_errors: usize,
    },
    /// The table exceeded the size limit; only the sockets in its first `limit`
    /// bytes were read. The snapshot is incomplete.
    Truncated {
        /// Number of unique sockets taken from the part read before the limit.
        sockets: usize,
        /// Number of malformed lines skipped.
        parse_errors: usize,
        /// The size limit in bytes.
        limit: u64,
    },
    /// The IPv6 table does not exist (IPv6 disabled).
    Absent,
    /// The table exists but could not be read.
    Failed(String),
}

/// Status of one source table in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceStatus {
    /// Which table.
    pub file: SourceFile,
    /// What happened when reading it.
    pub outcome: SourceOutcome,
}

/// A complete collection cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// All sockets read, in source order.
    pub sockets: Vec<Socket>,
    /// One entry per source table, in [`SourceFile::ALL`] order.
    pub sources: Vec<SourceStatus>,
    /// Statistics of the process scan.
    pub process_scan: ProcessScan,
    /// Statistics of the privileged helper's scan, when its processes were merged in
    /// (FR-004); `None` when only the user's own processes were scanned.
    pub system_scan: Option<ProcessScan>,
}

impl Snapshot {
    /// `true` if any source table failed or was truncated, or the process scan failed,
    /// i.e. the snapshot is incomplete.
    pub fn has_failures(&self) -> bool {
        self.process_scan.failure.is_some()
            || self.sources.iter().any(|s| {
                matches!(
                    s.outcome,
                    SourceOutcome::Failed(_) | SourceOutcome::Truncated { .. }
                )
            })
    }
}

impl fmt::Display for IpFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IpFamily::V4 => "IPv4",
            IpFamily::V6 => "IPv6",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_state_code_maps_to_ss_label() {
        let expected = [
            (1, "ESTAB"),
            (2, "SYN-SENT"),
            (3, "SYN-RECV"),
            (4, "FIN-WAIT-1"),
            (5, "FIN-WAIT-2"),
            (6, "TIME-WAIT"),
            (7, "UNCONN"),
            (8, "CLOSE-WAIT"),
            (9, "LAST-ACK"),
            (10, "LISTEN"),
            (11, "CLOSING"),
            (12, "SYN-RECV"),
        ];
        for (code, label) in expected {
            assert_eq!(State::from_code(code).label(), label, "code {code}");
        }
    }

    #[test]
    fn unrecognised_state_codes_are_explicit() {
        assert_eq!(State::from_code(0), State::Unknown(0));
        assert_eq!(State::from_code(13), State::Unknown(13));
        assert_eq!(State::from_code(255).label(), "UNKNOWN(255)");
    }

    #[test]
    fn process_scan_failure_alone_makes_snapshot_incomplete() {
        let mut snapshot = Snapshot {
            sockets: vec![],
            sources: vec![SourceStatus {
                file: SourceFile::Tcp,
                outcome: SourceOutcome::Read {
                    sockets: 0,
                    parse_errors: 0,
                },
            }],
            process_scan: ProcessScan::default(),
            system_scan: None,
        };
        assert!(!snapshot.has_failures());
        snapshot.process_scan.failure = Some("cannot list /proc".into());
        assert!(snapshot.has_failures());
    }

    #[test]
    fn owner_display_falls_back_to_uid_then_unknown() {
        let named = Owner::Known {
            uid: 0,
            username: Some("root".into()),
        };
        let unnamed = Owner::Known {
            uid: 61234,
            username: None,
        };
        assert_eq!(named.display_name(), "root");
        assert_eq!(unnamed.display_name(), "61234");
        assert_eq!(Owner::Unknown.display_name(), "unknown");
    }

    #[test]
    fn source_files_cover_both_protocols_and_families() {
        assert_eq!(SourceFile::Tcp6.protocol(), Protocol::Tcp);
        assert_eq!(SourceFile::Tcp6.family(), IpFamily::V6);
        assert_eq!(SourceFile::Udp.protocol(), Protocol::Udp);
        assert_eq!(SourceFile::Udp.family(), IpFamily::V4);
        assert_eq!(SourceFile::Udp6.file_name(), "udp6");
    }
}
