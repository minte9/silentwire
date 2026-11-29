//! Snapshot collection: the only module that reads socket tables from disk.

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::model::{
    IpFamily, Owner, Process, Processes, Protocol, Snapshot, Socket, SourceFile, SourceOutcome,
    SourceStatus, SystemProcesses,
};
use crate::owner::UserDirectory;
use crate::process::{self, RealFs};
use crate::procnet::{RawSocket, parse_table};

/// Upper bound on the bytes read from one socket table (about 400,000 sockets).
const MAX_TABLE_BYTES: u64 = 64 * 1024 * 1024;

/// Why a read failed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadError {
    NotFound,
    TooLarge { limit: u64 },
    Io(io::ErrorKind),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::NotFound => f.write_str("file not found"),
            ReadError::TooLarge { limit } => write!(f, "file exceeds the {limit}-byte limit"),
            ReadError::Io(kind) => write!(f, "read failed: {kind}"),
        }
    }
}

/// Text read from a file, possibly cut short at a size limit.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Prefix {
    pub text: String,
    /// `true` if the file was longer than the limit. `text` then ends at the last
    /// complete line within the limit.
    pub truncated: bool,
}

/// Reads at most `limit` bytes of a file as text.
///
/// Files under `/proc` report a size of 0, so the limit is enforced while reading.
/// Invalid UTF-8 is replaced rather than rejected.
pub(crate) fn read_prefix(path: &Path, limit: u64) -> Result<Prefix, ReadError> {
    let file = File::open(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => ReadError::NotFound,
        kind => ReadError::Io(kind),
    })?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| ReadError::Io(e.kind()))?;
    let truncated = bytes.len() as u64 > limit;
    if truncated {
        // Keep only complete lines within the limit; a partial last line would be a
        // parse error.
        let within = usize::try_from(limit)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let end = bytes
            .get(..within)
            .and_then(|head| head.iter().rposition(|&b| b == b'\n'))
            .map_or(0, |i| i + 1);
        bytes.truncate(end);
    }
    let text = String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    Ok(Prefix { text, truncated })
}

/// Reads a whole file as text, refusing files larger than `limit` bytes.
pub(crate) fn read_bounded(path: &Path, limit: u64) -> Result<String, ReadError> {
    let prefix = read_prefix(path, limit)?;
    if prefix.truncated {
        return Err(ReadError::TooLarge { limit });
    }
    Ok(prefix.text)
}

/// Collects socket snapshots.
///
/// Holds the username cache between snapshots, so one collector should be reused for
/// repeated collection.
#[derive(Debug)]
pub struct Collector {
    proc_root: PathBuf,
    users: UserDirectory,
    table_limit: u64,
}

impl Default for Collector {
    fn default() -> Self {
        Collector::new()
    }
}

impl Collector {
    /// Collector for the live system (`/proc` and `/etc/passwd`).
    pub fn new() -> Self {
        Collector::with_paths("/proc", "/etc/passwd")
    }

    /// Collector reading socket tables from `<proc_root>/net`, processes from
    /// `<proc_root>/<pid>`, and usernames from `passwd_file`. Intended for tests and
    /// diagnostics.
    pub fn with_paths(proc_root: impl Into<PathBuf>, passwd_file: impl Into<PathBuf>) -> Self {
        Collector {
            proc_root: proc_root.into(),
            users: UserDirectory::new(passwd_file.into()),
            table_limit: MAX_TABLE_BYTES,
        }
    }

    /// Reads all socket tables and resolves owners.
    ///
    /// Never fails as a whole. Per table:
    /// - a missing IPv6 table (IPv6 disabled) is [`SourceOutcome::Absent`];
    /// - a missing IPv4 table or any read error is [`SourceOutcome::Failed`];
    /// - a table over the size limit is [`SourceOutcome::Truncated`] and its leading
    ///   sockets are still returned.
    ///
    /// The kernel produces each table across several reads, so a socket can appear
    /// twice under churn; records with the same protocol, family and inode are kept
    /// only once. Records without an inode (timewait minisockets, request sockets,
    /// orphaned sockets) cannot be de-duplicated this way and may rarely appear twice.
    pub fn snapshot(&mut self) -> Snapshot {
        self.snapshot_with(|| None)
    }

    /// Like [`Collector::snapshot`], and additionally merges the processes returned by
    /// `system` (the privileged helper, FR-004) before detection runs. `system` is
    /// called after the user's own process scan; `None` means no helper data.
    ///
    /// Merging fills in processes the user's own scan could not see; for a PID seen
    /// by both, the user's own observation is kept. The helper's statistics are
    /// reported in [`Snapshot::system_scan`].
    pub fn snapshot_with(&mut self, system: impl FnOnce() -> Option<SystemProcesses>) -> Snapshot {
        self.users.refresh();
        let mut sockets = Vec::new();
        let mut sources = Vec::with_capacity(SourceFile::ALL.len());
        let mut seen: HashSet<(Protocol, IpFamily, u64)> = HashSet::new();

        for file in SourceFile::ALL {
            let path = self.proc_root.join("net").join(file.file_name());
            let outcome = match read_prefix(&path, self.table_limit) {
                Ok(prefix) => {
                    let table = parse_table(&prefix.text, file.family());
                    let before = sockets.len();
                    for raw in table.sockets {
                        let socket = self.to_socket(file, raw);
                        let unique = socket.inode.is_none_or(|inode| {
                            seen.insert((socket.protocol, socket.family, inode))
                        });
                        if unique {
                            sockets.push(socket);
                        }
                    }
                    let count = sockets.len() - before;
                    if prefix.truncated {
                        SourceOutcome::Truncated {
                            sockets: count,
                            parse_errors: table.parse_errors,
                            limit: self.table_limit,
                        }
                    } else {
                        SourceOutcome::Read {
                            sockets: count,
                            parse_errors: table.parse_errors,
                        }
                    }
                }
                Err(ReadError::NotFound) if file.family() == IpFamily::V6 => SourceOutcome::Absent,
                Err(err) => SourceOutcome::Failed(err.to_string()),
            };
            sources.push(SourceStatus { file, outcome });
        }

        // Attribute sockets to processes by joining on the inode. The helper's
        // processes are merged in afterwards.
        let wanted: HashSet<u64> = sockets.iter().filter_map(|s| s.inode).collect();
        let attribution = process::scan(&RealFs, &self.proc_root, &wanted);
        for socket in &mut sockets {
            socket.processes = match socket.inode {
                None => Processes::NotAttributable,
                Some(inode) => match attribution.by_inode.get(&inode) {
                    Some(list) => Processes::Observed(list.clone()),
                    None => Processes::Unobserved,
                },
            };
        }
        let system = system();
        if let Some(system) = &system {
            merge(&mut sockets, &system.by_inode);
        }
        let mut snapshot = Snapshot {
            sockets,
            sources,
            process_scan: attribution.scan,
            system_scan: system.map(|s| s.scan),
        };
        // Detection (FR-003) needs the complete, attributed snapshot.
        crate::detect::detect(&mut snapshot);
        snapshot
    }

    fn to_socket(&self, file: SourceFile, raw: RawSocket) -> Socket {
        to_socket(&self.users, file, raw)
    }
}

/// Adds the helper's processes to the sockets' process lists (union by PID; the
/// user's own observation wins for a PID present in both).
fn merge(sockets: &mut [Socket], by_inode: &std::collections::HashMap<u64, Vec<Process>>) {
    for socket in sockets {
        let Some(extra) = socket.inode.and_then(|inode| by_inode.get(&inode)) else {
            continue;
        };
        let mut list = match std::mem::replace(&mut socket.processes, Processes::Unobserved) {
            Processes::Observed(list) => list,
            Processes::Unobserved | Processes::NotAttributable => Vec::new(),
        };
        // Own entries come first; the stable sort keeps them first among equal PIDs,
        // so `dedup` keeps the user's own observation (linear after sorting).
        list.extend(extra.iter().cloned());
        list.sort_by_key(|p| p.pid);
        list.dedup_by_key(|p| p.pid);
        socket.processes = if list.is_empty() {
            Processes::Unobserved
        } else {
            Processes::Observed(list)
        };
    }
}

/// System-wide process attribution for the network sockets in the kernel tables under
/// `<proc_root>/net`: what the privileged helper reports (FR-004, ADR-0007). It reads
/// the same tables and uses the same process scanner as [`Collector`]; with elevated
/// read rights, it sees the processes of all users. Never fails as a whole: a table
/// that cannot be read is reported in the scan's `failure`.
pub fn system_processes(proc_root: &Path) -> SystemProcesses {
    let mut wanted = HashSet::new();
    let mut failures = Vec::new();
    for file in SourceFile::ALL {
        let path = proc_root.join("net").join(file.file_name());
        match read_prefix(&path, MAX_TABLE_BYTES) {
            Ok(prefix) => wanted.extend(
                parse_table(&prefix.text, file.family())
                    .sockets
                    .iter()
                    .filter(|raw| raw.inode != 0)
                    .map(|raw| raw.inode),
            ),
            Err(ReadError::NotFound) if file.family() == IpFamily::V6 => {}
            Err(err) => failures.push(format!("{}: {err}", file.file_name())),
        }
    }
    let attribution = process::scan(&RealFs, proc_root, &wanted);
    let mut scan = attribution.scan;
    if !failures.is_empty() {
        let tables = format!("cannot read socket tables ({})", failures.join(", "));
        scan.failure = Some(match scan.failure {
            Some(other) => format!("{tables}; {other}"),
            None => tables,
        });
    }
    SystemProcesses {
        by_inode: attribution.by_inode,
        scan,
    }
}

fn to_socket(users: &UserDirectory, file: SourceFile, raw: RawSocket) -> Socket {
    // Timewait minisockets (TIME_WAIT and orphaned FIN-WAIT-2) have no owner; the
    // kernel reports UID 0 for them.
    let owner = if raw.timewait {
        Owner::Unknown
    } else {
        Owner::Known {
            uid: raw.uid,
            username: users.username(raw.uid),
        }
    };
    Socket {
        protocol: file.protocol(),
        family: file.family(),
        local: raw.local,
        remote: raw.remote,
        state: raw.state,
        owner,
        inode: (raw.inode != 0).then_some(raw.inode),
        // Filled in after the process scan and detection.
        processes: Processes::Unobserved,
        findings: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::fs;

    /// Creates `<dir>/net` for socket tables.
    fn net(dir: &TempDir) -> PathBuf {
        let net = dir.path().join("net");
        fs::create_dir_all(&net).unwrap();
        net
    }

    const LINE: &str = "   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n";

    #[test]
    fn read_bounded_accepts_file_at_limit_and_rejects_larger() {
        let dir = TempDir::new();
        let path = dir.path().join("f");
        fs::write(&path, "12345").unwrap();
        assert_eq!(read_bounded(&path, 5).as_deref(), Ok("12345"));
        assert_eq!(
            read_bounded(&path, 4),
            Err(ReadError::TooLarge { limit: 4 })
        );
    }

    #[test]
    fn read_prefix_cuts_at_last_complete_line() {
        let dir = TempDir::new();
        let path = dir.path().join("f");
        fs::write(&path, "aa\nbb\ncc\n").unwrap();
        assert_eq!(
            read_prefix(&path, 7),
            Ok(Prefix {
                text: "aa\nbb\n".into(),
                truncated: true
            })
        );
        assert_eq!(
            read_prefix(&path, 9),
            Ok(Prefix {
                text: "aa\nbb\ncc\n".into(),
                truncated: false
            })
        );
    }

    #[test]
    fn read_prefix_never_returns_more_than_the_limit() {
        let dir = TempDir::new();
        let path = dir.path().join("f");
        // Byte limit+1 is a newline: it must not be included.
        fs::write(&path, "aa\nbb\ncc\n").unwrap();
        assert_eq!(
            read_prefix(&path, 8),
            Ok(Prefix {
                text: "aa\nbb\n".into(),
                truncated: true
            })
        );
    }

    #[test]
    fn read_bounded_reports_missing_file() {
        let dir = TempDir::new();
        assert_eq!(
            read_bounded(&dir.path().join("nope"), 10),
            Err(ReadError::NotFound)
        );
    }

    #[test]
    fn read_bounded_reports_other_io_errors() {
        let dir = TempDir::new();
        // Reading a directory fails with an error other than NotFound.
        assert!(matches!(
            read_bounded(dir.path(), 10),
            Err(ReadError::Io(_))
        ));
    }

    #[test]
    fn oversized_table_keeps_leading_sockets_and_is_reported_truncated() {
        let dir = TempDir::new();
        let numbered: String = (1..=10)
            .map(|i| LINE.replace(" 1 1\n", &format!(" {i} 1\n")))
            .collect();
        fs::write(net(&dir).join("tcp"), &numbered).unwrap();
        fs::write(net(&dir).join("udp"), LINE).unwrap();
        let mut collector = Collector::with_paths(dir.path(), dir.path().join("passwd"));
        collector.table_limit = LINE.len() as u64 * 3 + 5;
        let snapshot = collector.snapshot();

        assert!(snapshot.has_failures());
        assert_eq!(
            snapshot.sources[0].outcome,
            SourceOutcome::Truncated {
                sockets: 3,
                parse_errors: 0,
                limit: collector.table_limit
            }
        );
        assert_eq!(
            snapshot.sources[2].outcome,
            SourceOutcome::Read {
                sockets: 1,
                parse_errors: 0
            }
        );
        assert_eq!(snapshot.sockets.len(), 4);
    }

    #[test]
    fn duplicate_inode_within_a_table_is_listed_once() {
        let dir = TempDir::new();
        fs::write(net(&dir).join("tcp"), LINE.repeat(2)).unwrap();
        fs::write(net(&dir).join("udp"), LINE).unwrap();
        let snapshot = Collector::with_paths(dir.path(), dir.path().join("passwd")).snapshot();
        // The UDP socket with the same inode is a different socket (other protocol).
        assert_eq!(snapshot.sockets.len(), 2);
        assert_eq!(
            snapshot.sources[0].outcome,
            SourceOutcome::Read {
                sockets: 1,
                parse_errors: 0
            }
        );
    }

    #[test]
    fn missing_ipv4_table_is_a_failure_but_missing_ipv6_is_absent() {
        let dir = TempDir::new();
        fs::write(net(&dir).join("udp"), LINE).unwrap();
        let snapshot = Collector::with_paths(dir.path(), dir.path().join("passwd")).snapshot();
        assert_eq!(
            snapshot.sources[0].outcome,
            SourceOutcome::Failed("file not found".into())
        );
        assert_eq!(snapshot.sources[1].outcome, SourceOutcome::Absent);
        assert_eq!(snapshot.sources[3].outcome, SourceOutcome::Absent);
        assert!(snapshot.has_failures());
        assert_eq!(snapshot.sockets.len(), 1);
    }

    fn helper_data(inode: u64, processes: Vec<Process>) -> SystemProcesses {
        let mut system = SystemProcesses::default();
        system.by_inode.insert(inode, processes);
        system.scan.processes = 10;
        system.scan.readable = 10;
        system
    }

    fn process(pid: u32, name: &str, path: &str) -> Process {
        Process {
            pid,
            name: name.into(),
            std_streams: Default::default(),
            exe_file: None,
            exe: crate::model::Executable::Path {
                path: path.into(),
                deleted: false,
            },
        }
    }

    #[test]
    fn helper_processes_fill_unknown_sockets_and_are_checked_by_detection() {
        let dir = TempDir::new();
        // LINE: TCP listener on 127.0.0.1:53 with inode 1; no process directories.
        fs::write(net(&dir).join("tcp"), LINE).unwrap();
        fs::write(net(&dir).join("udp"), "").unwrap();
        let mut collector = Collector::with_paths(dir.path(), dir.path().join("passwd"));

        let plain = collector.snapshot();
        assert_eq!(plain.sockets[0].processes, Processes::Unobserved);
        assert_eq!(plain.system_scan, None);

        let system = helper_data(1, vec![process(77, "evil", "/tmp/evil")]);
        let merged = collector.snapshot_with(|| Some(system.clone()));
        assert_eq!(
            merged.sockets[0].processes,
            Processes::Observed(vec![process(77, "evil", "/tmp/evil")])
        );
        assert_eq!(merged.system_scan, Some(system.scan));
        // DET-001 (executable in /tmp) now applies to the helper's process.
        assert!(
            merged.sockets[0]
                .findings
                .iter()
                .any(|f| f.rule == crate::model::Rule::Det001)
        );
    }

    #[test]
    fn merge_keeps_own_observation_and_adds_other_pids_sorted() {
        let mut sockets = vec![Socket {
            protocol: Protocol::Tcp,
            family: IpFamily::V4,
            local: "127.0.0.1:1".parse().unwrap(),
            remote: None,
            state: crate::model::State::Listen,
            owner: Owner::Unknown,
            inode: Some(9),
            processes: Processes::Observed(vec![process(20, "own", "/usr/bin/own")]),
            findings: vec![],
        }];
        let mut by_inode = std::collections::HashMap::new();
        by_inode.insert(
            9,
            vec![
                process(5, "root", "/usr/sbin/root"),
                process(20, "imposter", "/tmp/x"),
            ],
        );
        merge(&mut sockets, &by_inode);
        assert_eq!(
            sockets[0].processes,
            Processes::Observed(vec![
                process(5, "root", "/usr/sbin/root"),
                process(20, "own", "/usr/bin/own"),
            ])
        );
    }

    #[test]
    fn system_processes_reports_unreadable_tables() {
        let dir = TempDir::new();
        fs::write(net(&dir).join("tcp"), LINE).unwrap();
        // udp missing: a failure; tcp6/udp6 missing: IPv6 disabled, not a failure.
        let system = system_processes(dir.path());
        assert!(system.by_inode.is_empty());
        let failure = system.scan.failure.unwrap();
        assert!(failure.contains("udp: file not found"), "{failure}");
        assert!(!failure.contains("tcp6"), "{failure}");

        fs::write(net(&dir).join("udp"), "").unwrap();
        assert_eq!(system_processes(dir.path()).scan.failure, None);
    }
}
