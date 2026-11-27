//! Snapshot collection: the only module that reads socket tables from disk.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::model::{Owner, Snapshot, Socket, SourceFile, SourceOutcome, SourceStatus, State};
use crate::owner::UserDirectory;
use crate::procnet::{RawSocket, parse_table};

/// Upper bound on the size of one socket table (about 400,000 sockets).
const MAX_TABLE_BYTES: u64 = 64 * 1024 * 1024;

/// Why a bounded read failed.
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

/// Reads a whole file as text, refusing files larger than `limit` bytes.
///
/// Files under `/proc` report a size of 0, so the limit is enforced while reading.
/// Invalid UTF-8 is replaced rather than rejected.
pub(crate) fn read_bounded(path: &Path, limit: u64) -> Result<String, ReadError> {
    let file = File::open(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => ReadError::NotFound,
        kind => ReadError::Io(kind),
    })?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| ReadError::Io(e.kind()))?;
    if bytes.len() as u64 > limit {
        return Err(ReadError::TooLarge { limit });
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Collects socket snapshots.
///
/// Holds the username cache between snapshots, so one collector should be reused for
/// repeated collection.
#[derive(Debug)]
pub struct Collector {
    proc_net: PathBuf,
    users: UserDirectory,
    table_limit: u64,
}

impl Default for Collector {
    fn default() -> Self {
        Collector::new()
    }
}

impl Collector {
    /// Collector for the live system (`/proc/net` and `/etc/passwd`).
    pub fn new() -> Self {
        Collector::with_paths("/proc/net", "/etc/passwd")
    }

    /// Collector reading socket tables from `proc_net_dir` and usernames from
    /// `passwd_file`. Intended for tests and diagnostics.
    pub fn with_paths(proc_net_dir: impl Into<PathBuf>, passwd_file: impl Into<PathBuf>) -> Self {
        Collector {
            proc_net: proc_net_dir.into(),
            users: UserDirectory::new(passwd_file.into()),
            table_limit: MAX_TABLE_BYTES,
        }
    }

    /// Reads all socket tables and resolves owners.
    ///
    /// Never fails as a whole: a table that cannot be read is reported in
    /// [`Snapshot::sources`] and the sockets from the other tables are still returned.
    pub fn snapshot(&mut self) -> Snapshot {
        self.users.refresh();
        let mut sockets = Vec::new();
        let mut sources = Vec::with_capacity(SourceFile::ALL.len());

        for file in SourceFile::ALL {
            let outcome =
                match read_bounded(&self.proc_net.join(file.file_name()), self.table_limit) {
                    Ok(text) => {
                        let table = parse_table(&text, file.family());
                        let count = table.sockets.len();
                        sockets.extend(
                            table
                                .sockets
                                .into_iter()
                                .map(|raw| self.to_socket(file, raw)),
                        );
                        SourceOutcome::Read {
                            sockets: count,
                            parse_errors: table.parse_errors,
                        }
                    }
                    Err(ReadError::NotFound) => SourceOutcome::Absent,
                    Err(err) => SourceOutcome::Failed(err.to_string()),
                };
            sources.push(SourceStatus { file, outcome });
        }
        Snapshot { sockets, sources }
    }

    fn to_socket(&self, file: SourceFile, raw: RawSocket) -> Socket {
        // TIME_WAIT sockets are kernel-only remnants; the kernel reports UID 0 for them.
        let owner = if raw.state == State::TimeWait {
            Owner::Unknown
        } else {
            Owner::Known {
                uid: raw.uid,
                username: self.users.username(raw.uid),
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "silentwire-collect-test-{}-{name}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn read_bounded_accepts_file_at_limit_and_rejects_larger() {
        let dir = temp_dir("limit");
        let path = dir.join("f");
        fs::write(&path, "12345").unwrap();
        assert_eq!(read_bounded(&path, 5).as_deref(), Ok("12345"));
        assert_eq!(
            read_bounded(&path, 4),
            Err(ReadError::TooLarge { limit: 4 })
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn read_bounded_reports_missing_file() {
        let dir = temp_dir("missing");
        assert_eq!(
            read_bounded(&dir.join("nope"), 10),
            Err(ReadError::NotFound)
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn read_bounded_reports_other_io_errors() {
        let dir = temp_dir("isdir");
        // Reading a directory fails with an error other than NotFound.
        assert!(matches!(read_bounded(&dir, 10), Err(ReadError::Io(_))));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn oversized_table_is_reported_as_failed_and_others_still_read() {
        let dir = temp_dir("oversized");
        let line = "   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n";
        fs::write(dir.join("tcp"), line.repeat(10)).unwrap();
        fs::write(dir.join("udp"), line).unwrap();
        let mut collector = Collector::with_paths(&dir, dir.join("passwd"));
        collector.table_limit = line.len() as u64 * 2;
        let snapshot = collector.snapshot();
        assert!(snapshot.has_failures());
        assert!(matches!(
            snapshot.sources[0].outcome,
            SourceOutcome::Failed(_)
        ));
        assert_eq!(
            snapshot.sources[2].outcome,
            SourceOutcome::Read {
                sockets: 1,
                parse_errors: 0
            }
        );
        assert_eq!(snapshot.sockets.len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
