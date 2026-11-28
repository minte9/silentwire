//! Process attribution: which observable processes hold which sockets.
//!
//! For every process directory `/proc/<pid>`, the entries of `fd/` are symbolic links
//! whose text is `socket:[<inode>]` for sockets. Reading the link text (`readlink`)
//! neither opens nor follows the link. The kernel only allows this for the user's own,
//! non-protected processes; other processes are counted as inaccessible.
//!
//! PID reuse is guarded by reading the process start time before and after its file
//! descriptors; if it changed, the results for that PID are discarded.
//!
//! For processes holding a wanted socket, the executable link and the mount namespace
//! link (`ns/mnt`, compared with `<proc_root>/self/ns/mnt`) are read inside that guard
//! too. Both are optional: an unreadable link leaves the value unknown.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::model::{Executable, MountNamespace, Process, ProcessScan};

/// Upper bound for small `/proc` files (`stat`, `comm`).
const MAX_SMALL_FILE_BYTES: u64 = 4096;

/// Maximum number of threads used to scan processes in parallel. The scan is
/// dominated by one `readlink` system call per open descriptor of every readable
/// process (several thousand on a typical desktop).
const MAX_SCAN_THREADS: usize = 4;

/// `ESRCH`: the process no longer exists.
const ESRCH: i32 = 3;

/// The file-system operations the scanner needs. A trait so that tests can simulate
/// permission errors, exiting processes and PID reuse.
pub(crate) trait ProcFs {
    /// Names of the entries of a directory.
    fn read_dir_names(&self, path: &Path) -> io::Result<Vec<OsString>>;
    /// Text of a symbolic link, without following it.
    fn read_link(&self, path: &Path) -> io::Result<PathBuf>;
    /// Contents of a small text file, bounded in size.
    fn read_small(&self, path: &Path) -> io::Result<String>;
}

/// The real file system.
pub(crate) struct RealFs;

impl ProcFs for RealFs {
    fn read_dir_names(&self, path: &Path) -> io::Result<Vec<OsString>> {
        Ok(fs::read_dir(path)?
            .filter_map(|entry| entry.ok().map(|e| e.file_name()))
            .collect())
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        fs::read_link(path)
    }

    fn read_small(&self, path: &Path) -> io::Result<String> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_SMALL_FILE_BYTES)
            .read_to_end(&mut bytes)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// Result of a process scan.
#[derive(Debug, Default)]
pub(crate) struct Attribution {
    /// Socket inode → processes holding it, sorted by PID, without duplicates.
    pub by_inode: HashMap<u64, Vec<Process>>,
    pub scan: ProcessScan,
}

/// What happened when reading one process.
#[derive(Debug, PartialEq, Eq)]
enum PidOutcome {
    Read {
        inodes: Vec<u64>,
        name: String,
        exe: Executable,
        mount_ns: MountNamespace,
    },
    Inaccessible,
    Vanished,
}

/// Scans all processes under `proc_root` and records which of the `wanted` socket
/// inodes each one holds. Up to [`MAX_SCAN_THREADS`] threads take processes from a
/// shared queue, so a few processes with many descriptors do not stall one thread
/// while others idle. The result does not depend on the division of work.
pub(crate) fn scan(
    fs: &(impl ProcFs + Sync),
    proc_root: &Path,
    wanted: &HashSet<u64>,
) -> Attribution {
    let entries = match fs.read_dir_names(proc_root) {
        Ok(entries) => entries,
        Err(err) => {
            let mut out = Attribution::default();
            out.scan.failure = Some(format!("cannot list {}: {err}", proc_root.display()));
            return out;
        }
    };
    // The scanner's own mount namespace; unreadable means every process's is unknown.
    let own_ns = fs.read_link(&proc_root.join("self/ns/mnt")).ok();
    let own_ns = own_ns.as_deref();
    let pids: Vec<(u32, OsString)> = entries
        .into_iter()
        .filter_map(|entry| Some((entry.to_str().and_then(parse_pid)?, entry)))
        .collect();
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(MAX_SCAN_THREADS)
        .min(pids.len())
        .max(1);
    let next = AtomicUsize::new(0);

    let mut failure = None;
    let parts: Vec<Attribution> = std::thread::scope(|scope| {
        let worker = || scan_queue(fs, proc_root, own_ns, wanted, &pids, &next);
        let mut handles = Vec::with_capacity(threads);
        for _ in 1..threads {
            // Thread creation can fail (e.g. process limits); continue with fewer.
            match std::thread::Builder::new().spawn_scoped(scope, worker) {
                Ok(handle) => handles.push(handle),
                Err(_) => break,
            }
        }
        // The current thread always takes part, so the queue is drained even if no
        // additional thread could be created.
        let mut parts = vec![worker()];
        for handle in handles {
            match handle.join() {
                Ok(part) => parts.push(part),
                // Workers have no panicking code paths; should one panic anyway, the
                // loss is reported instead of hidden.
                Err(_) => failure = Some("a process scan worker failed".to_string()),
            }
        }
        parts
    });

    let mut out = Attribution::default();
    out.scan.failure = failure;
    for part in parts {
        out.scan.processes += part.scan.processes;
        out.scan.readable += part.scan.readable;
        out.scan.inaccessible += part.scan.inaccessible;
        out.scan.vanished += part.scan.vanished;
        for (inode, processes) in part.by_inode {
            out.by_inode.entry(inode).or_default().extend(processes);
        }
    }
    for processes in out.by_inode.values_mut() {
        processes.sort_by_key(|p| p.pid);
        processes.dedup_by_key(|p| p.pid);
    }
    out
}

/// Takes processes from the shared queue until it is empty.
fn scan_queue(
    fs: &impl ProcFs,
    proc_root: &Path,
    own_ns: Option<&Path>,
    wanted: &HashSet<u64>,
    pids: &[(u32, OsString)],
    next: &AtomicUsize,
) -> Attribution {
    let mut out = Attribution::default();
    while let Some((pid, entry)) = pids.get(next.fetch_add(1, Ordering::Relaxed)) {
        let pid = *pid;
        out.scan.processes += 1;
        match scan_pid(fs, &proc_root.join(entry), own_ns, wanted) {
            PidOutcome::Read {
                inodes,
                name,
                exe,
                mount_ns,
            } => {
                out.scan.readable += 1;
                for inode in inodes {
                    out.by_inode.entry(inode).or_default().push(Process {
                        pid,
                        name: name.clone(),
                        exe: exe.clone(),
                        mount_ns,
                    });
                }
            }
            PidOutcome::Inaccessible => out.scan.inaccessible += 1,
            PidOutcome::Vanished => out.scan.vanished += 1,
        }
    }
    out
}

fn scan_pid(
    fs: &impl ProcFs,
    dir: &Path,
    own_ns: Option<&Path>,
    wanted: &HashSet<u64>,
) -> PidOutcome {
    match try_scan_pid(fs, dir, own_ns, wanted) {
        Ok(outcome) => outcome,
        Err(err) if is_gone(&err) => PidOutcome::Vanished,
        Err(_) => PidOutcome::Inaccessible,
    }
}

fn try_scan_pid(
    fs: &impl ProcFs,
    dir: &Path,
    own_ns: Option<&Path>,
    wanted: &HashSet<u64>,
) -> io::Result<PidOutcome> {
    // List descriptors first: for other users' processes this fails immediately with
    // a permission error, without the cost of reading `stat`.
    let fd_dir = dir.join("fd");
    let fds = fs.read_dir_names(&fd_dir)?;
    // Everything used below (link targets, name) is read between the two start-time
    // reads, so it belongs to the process identified by `started`. Descriptor numbers
    // listed before that are only candidates; a missing one is skipped.
    let started = start_time(fs, dir)?;
    // Each socket is recorded once per process, however many descriptors refer to it.
    let mut inodes = Vec::new();
    let mut seen = HashSet::new();
    for fd in fds {
        let target = match fs.read_link(&fd_dir.join(fd)) {
            Ok(target) => target,
            // A descriptor closed during the scan simply disappears.
            Err(err) if is_gone(&err) => continue,
            // Anything else (e.g. the process became protected) makes the whole
            // process inaccessible rather than silently partial.
            Err(err) => return Err(err),
        };
        if let Some(inode) = target.to_str().and_then(parse_socket_link)
            && wanted.contains(&inode)
            && seen.insert(inode)
        {
            inodes.push(inode);
        }
    }
    let (name, exe, mount_ns) = if inodes.is_empty() {
        (String::new(), Executable::Unknown, MountNamespace::Unknown)
    } else {
        let comm = fs.read_small(&dir.join("comm"))?;
        // The executable link is optional information: an unreadable link (e.g. a
        // protected process) leaves it unknown and does not affect attribution.
        let exe = fs
            .read_link(&dir.join("exe"))
            .map(|target| parse_exe_link(target.as_os_str().as_bytes()))
            .unwrap_or(Executable::Unknown);
        let mount_ns = match (own_ns, fs.read_link(&dir.join("ns/mnt"))) {
            (Some(own), Ok(theirs)) if theirs == own => MountNamespace::Same,
            (Some(_), Ok(_)) => MountNamespace::Other,
            _ => MountNamespace::Unknown,
        };
        (
            comm.strip_suffix('\n').unwrap_or(&comm).to_string(),
            exe,
            mount_ns,
        )
    };
    // If the start time changed, the PID now belongs to a different process.
    if start_time(fs, dir)? != started {
        return Ok(PidOutcome::Vanished);
    }
    Ok(PidOutcome::Read {
        inodes,
        name,
        exe,
        mount_ns,
    })
}

/// Interprets the target of `/proc/<pid>/exe`, as raw bytes. The kernel appends
/// ` (deleted)` when the file no longer exists (also for programs running from memory,
/// e.g. `/memfd:x`). Bytes that are not valid UTF-8 are replaced, never dropped, so an
/// unusual file name cannot hide the path from the rules.
fn parse_exe_link(target: &[u8]) -> Executable {
    let (path, deleted) = match target.strip_suffix(b" (deleted)") {
        Some(path) => (path, true),
        None => (target, false),
    };
    Executable::Path {
        path: String::from_utf8_lossy(path).into(),
        deleted,
    }
}

/// Start time of the process; an unparseable `stat` is an error (counted as
/// inaccessible), not a sign that the process exited.
fn start_time(fs: &impl ProcFs, dir: &Path) -> io::Result<u64> {
    parse_start_time(&fs.read_small(&dir.join("stat"))?)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unparseable stat"))
}

/// `true` for errors meaning the process or descriptor no longer exists.
fn is_gone(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(ESRCH)
}

/// Parses a `/proc` directory name as a PID (decimal digits only).
fn parse_pid(name: &str) -> Option<u32> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    name.parse().ok()
}

/// Extracts the start time (field 22) from `/proc/<pid>/stat`.
///
/// Field 2 is the process name in parentheses and may itself contain spaces and `)`,
/// so fields are counted after the **last** `)`: field 3 is the first one there.
fn parse_start_time(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    let field = rest.split_whitespace().nth(22 - 3)?;
    if !field.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    field.parse().ok()
}

/// Parses descriptor link text of the form `socket:[<inode>]`.
fn parse_socket_link(target: &str) -> Option<u64> {
    let digits = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|&inode| inode != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn parses_socket_links_only() {
        assert_eq!(parse_socket_link("socket:[12345]"), Some(12345));
        for other in [
            "pipe:[12345]",
            "anon_inode:[eventfd]",
            "/dev/null",
            "socket:[]",
            "socket:[0]",
            "socket:[+5]",
            "socket:[12a]",
            "socket:[12345",
            "socket:[18446744073709551616]",
        ] {
            assert_eq!(parse_socket_link(other), None, "{other}");
        }
    }

    #[test]
    fn parses_start_time_after_the_last_parenthesis() {
        let fields_after_comm =
            |start: &str| format!("S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 {start} 20 21");
        assert_eq!(
            parse_start_time(&format!("42 (bash) {}", fields_after_comm("777"))),
            Some(777)
        );
        // A name containing spaces and ") " must not shift the fields.
        assert_eq!(
            parse_start_time(&format!("42 (evil) 1 2 (x) {}", fields_after_comm("888"))),
            Some(888)
        );
        assert_eq!(parse_start_time("42 (short) S 1 2"), None);
        assert_eq!(parse_start_time("no parenthesis"), None);
        assert_eq!(
            parse_start_time(&format!("42 (x) {}", fields_after_comm("-1"))),
            None
        );
    }

    #[test]
    fn parses_pids() {
        assert_eq!(parse_pid("1"), Some(1));
        assert_eq!(parse_pid("4194304"), Some(4_194_304));
        for other in ["self", "", "+1", "1a", "99999999999"] {
            assert_eq!(parse_pid(other), None, "{other}");
        }
    }

    /// Simulated `/proc`: files, directories, links and injected errors. The `stat`
    /// file of a PID can return a sequence of values to simulate PID reuse.
    #[derive(Default)]
    struct FakeFs {
        dirs: HashMap<PathBuf, Vec<OsString>>,
        links: HashMap<PathBuf, PathBuf>,
        files: HashMap<PathBuf, Mutex<Vec<String>>>,
        /// Errors returned on every access of a path.
        errors: HashMap<PathBuf, io::ErrorKind>,
        /// Error returned only on the n-th (1-based) access of a path, as a raw OS
        /// error number.
        fail_on: HashMap<PathBuf, (usize, i32)>,
        /// Every access, in order.
        log: Mutex<Vec<PathBuf>>,
    }

    const EACCES: i32 = 13;
    const ENOENT: i32 = 2;

    fn stat(start: u64) -> String {
        format!("1 (x) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 {start} 20\n")
    }

    impl FakeFs {
        fn process(&mut self, pid: u32, name: &str, links: &[&str]) {
            let dir = PathBuf::from(format!("/proc/{pid}"));
            self.dirs
                .entry(PathBuf::from("/proc"))
                .or_default()
                .push(OsString::from(pid.to_string()));
            self.files
                .insert(dir.join("stat"), Mutex::new(vec![stat(100)]));
            self.files
                .insert(dir.join("comm"), Mutex::new(vec![format!("{name}\n")]));
            let fd_dir = dir.join("fd");
            let mut names = Vec::new();
            for (fd, target) in links.iter().enumerate() {
                names.push(OsString::from(fd.to_string()));
                self.links
                    .insert(fd_dir.join(fd.to_string()), PathBuf::from(target));
            }
            self.dirs.insert(fd_dir, names);
        }

        fn fail(&mut self, path: &str, kind: io::ErrorKind) {
            self.errors.insert(PathBuf::from(path), kind);
        }

        fn fail_on(&mut self, path: &str, nth: usize, errno: i32) {
            self.fail_on.insert(PathBuf::from(path), (nth, errno));
        }

        fn check(&self, path: &Path) -> io::Result<()> {
            let mut log = self.log.lock().unwrap();
            log.push(path.to_path_buf());
            let count = log.iter().filter(|p| p.as_path() == path).count();
            if let Some(kind) = self.errors.get(path) {
                return Err(io::Error::from(*kind));
            }
            match self.fail_on.get(path) {
                Some(&(nth, errno)) if nth == count => Err(io::Error::from_raw_os_error(errno)),
                _ => Ok(()),
            }
        }
    }

    impl ProcFs for FakeFs {
        fn read_dir_names(&self, path: &Path) -> io::Result<Vec<OsString>> {
            self.check(path)?;
            self.dirs
                .get(path)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
        fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
            self.check(path)?;
            self.links
                .get(path)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
        fn read_small(&self, path: &Path) -> io::Result<String> {
            self.check(path)?;
            let cell = self
                .files
                .get(path)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            let mut values = cell.lock().unwrap();
            // Return values in order; the last one repeats.
            Ok(if values.len() > 1 {
                values.remove(0)
            } else {
                values.first().cloned().unwrap_or_default()
            })
        }
    }

    fn wanted(inodes: &[u64]) -> HashSet<u64> {
        inodes.iter().copied().collect()
    }

    fn proc(pid: u32, name: &str) -> Process {
        Process {
            pid,
            name: name.to_string(),
            exe: crate::model::Executable::Unknown,
            mount_ns: MountNamespace::Unknown,
        }
    }

    #[test]
    fn attributes_shared_and_single_sockets_sorted_without_duplicates() {
        let mut fs = FakeFs::default();
        fs.process(201, "server", &["socket:[10]", "socket:[10]", "pipe:[5]"]);
        fs.process(200, "server", &["socket:[10]", "/dev/null"]);
        fs.process(300, "py thon", &["socket:[20]", "socket:[99]"]);
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10, 20]));

        assert_eq!(
            result.by_inode.get(&10),
            Some(&vec![proc(200, "server"), proc(201, "server")])
        );
        assert_eq!(result.by_inode.get(&20), Some(&vec![proc(300, "py thon")]));
        assert_eq!(
            result.by_inode.get(&99),
            None,
            "inodes not wanted are ignored"
        );
        assert_eq!(
            result.scan,
            ProcessScan {
                processes: 3,
                readable: 3,
                inaccessible: 0,
                vanished: 0,
                failure: None
            }
        );
    }

    #[test]
    fn permission_denied_is_inaccessible() {
        let mut fs = FakeFs::default();
        fs.process(1, "systemd", &["socket:[10]"]);
        fs.fail("/proc/1/fd", io::ErrorKind::PermissionDenied);
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
        assert!(result.by_inode.is_empty());
        assert_eq!(result.scan.inaccessible, 1);
    }

    #[test]
    fn exited_process_is_vanished() {
        let mut fs = FakeFs::default();
        fs.process(7, "gone", &["socket:[10]"]);
        fs.fail("/proc/7/fd", io::ErrorKind::NotFound);
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
        assert!(result.by_inode.is_empty());
        assert_eq!(result.scan.vanished, 1);
    }

    #[test]
    fn pid_reused_during_scan_is_discarded() {
        let mut fs = FakeFs::default();
        fs.process(7, "new", &["socket:[10]"]);
        // Start time differs between the first and second read.
        fs.files.insert(
            PathBuf::from("/proc/7/stat"),
            Mutex::new(vec![stat(100), stat(200)]),
        );
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
        assert!(result.by_inode.is_empty());
        assert_eq!(result.scan.vanished, 1);
        assert_eq!(result.scan.readable, 0);
    }

    #[test]
    fn descriptor_closed_during_scan_is_skipped() {
        let mut fs = FakeFs::default();
        fs.process(8, "app", &["socket:[10]", "socket:[20]"]);
        fs.fail("/proc/8/fd/0", io::ErrorKind::NotFound);
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10, 20]));
        assert_eq!(result.by_inode.get(&10), None);
        assert_eq!(result.by_inode.get(&20), Some(&vec![proc(8, "app")]));
        assert_eq!(result.scan.readable, 1);
    }

    #[test]
    fn non_pid_entries_are_ignored() {
        let mut fs = FakeFs::default();
        fs.dirs.insert(
            PathBuf::from("/proc"),
            vec![OsString::from("self"), OsString::from("net")],
        );
        let result = scan(&fs, Path::new("/proc"), &wanted(&[1]));
        assert_eq!(result.scan.processes, 0);
    }

    #[test]
    fn unreadable_proc_root_is_reported_as_failure() {
        let mut fs = FakeFs::default();
        fs.fail("/proc", io::ErrorKind::PermissionDenied);
        let result = scan(&fs, Path::new("/proc"), &wanted(&[1]));
        assert_eq!(result.scan.processes, 0);
        let failure = result.scan.failure.expect("failure must be reported");
        assert!(failure.contains("/proc"), "{failure}");
    }

    #[test]
    fn links_and_name_are_read_between_the_two_start_time_reads() {
        let mut fs = FakeFs::default();
        fs.process(5, "app", &["socket:[10]", "pipe:[1]"]);
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
        assert_eq!(result.by_inode.get(&10), Some(&vec![proc(5, "app")]));

        let log = fs.log.lock().unwrap();
        let positions = |suffix: &str| -> Vec<usize> {
            log.iter()
                .enumerate()
                .filter(|(_, p)| p.starts_with("/proc/5") && p.ends_with(suffix))
                .map(|(i, _)| i)
                .collect()
        };
        let stats = positions("stat");
        assert_eq!(stats.len(), 2, "start time must be read twice: {log:?}");
        let inside = |i: usize| stats[0] < i && i < stats[1];
        for i in positions("comm") {
            assert!(inside(i), "comm read outside the guard: {log:?}");
        }
        let exe_reads = positions("exe");
        assert_eq!(exe_reads.len(), 1, "exe link read once: {log:?}");
        assert!(inside(exe_reads[0]), "exe read outside the guard: {log:?}");
        let ns_reads = positions("ns/mnt");
        assert_eq!(ns_reads.len(), 1, "namespace link read once: {log:?}");
        assert!(
            inside(ns_reads[0]),
            "namespace read outside the guard: {log:?}"
        );
        let links: Vec<usize> = log
            .iter()
            .enumerate()
            .filter(|(_, p)| p.parent() == Some(Path::new("/proc/5/fd")))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(links.len(), 2);
        assert!(
            links.iter().all(|&i| inside(i)),
            "link read outside the guard: {log:?}"
        );
    }

    #[test]
    fn errors_are_classified_by_where_and_how_they_occur() {
        // (path, nth access, errno, expected outcome)
        let cases = [
            ("/proc/5/comm", 1, EACCES, "inaccessible"),
            ("/proc/5/comm", 1, ENOENT, "vanished"),
            ("/proc/5/stat", 2, ENOENT, "vanished"), // second start-time read
            ("/proc/5/stat", 1, ESRCH, "vanished"),
            ("/proc/5/fd/0", 1, EACCES, "inaccessible"), // became protected
        ];
        for (path, nth, errno, expected) in cases {
            let mut fs = FakeFs::default();
            fs.process(5, "app", &["socket:[10]"]);
            fs.fail_on(path, nth, errno);
            let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
            let got = match (result.scan.inaccessible, result.scan.vanished) {
                (1, 0) => "inaccessible",
                (0, 1) => "vanished",
                other => panic!("unexpected counts {other:?} for {path}"),
            };
            assert_eq!(got, expected, "{path} access {nth} errno {errno}");
            assert!(result.by_inode.is_empty(), "{path}");
        }
    }

    #[test]
    fn unparseable_stat_is_inaccessible_not_vanished() {
        let mut fs = FakeFs::default();
        fs.process(5, "app", &["socket:[10]"]);
        fs.files.insert(
            PathBuf::from("/proc/5/stat"),
            Mutex::new(vec!["garbage".to_string()]),
        );
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
        assert_eq!(result.scan.inaccessible, 1);
        assert_eq!(result.scan.vanished, 0);
    }

    #[test]
    fn duplicated_descriptors_record_a_socket_once_per_process() {
        let mut fs = FakeFs::default();
        fs.process(5, "app", &["socket:[10]"; 100]);
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
        assert_eq!(result.by_inode.get(&10), Some(&vec![proc(5, "app")]));
    }

    #[test]
    fn name_without_trailing_newline_and_non_utf8_safe() {
        let mut fs = FakeFs::default();
        fs.process(9, "x", &["socket:[10]"]);
        fs.files.insert(
            PathBuf::from("/proc/9/comm"),
            Mutex::new(vec!["caf\u{FFFD}".to_string()]),
        );
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
        assert_eq!(
            result.by_inode.get(&10),
            Some(&vec![proc(9, "caf\u{FFFD}")])
        );
    }

    #[test]
    fn many_processes_are_split_across_threads_with_identical_result() {
        let mut fs = FakeFs::default();
        for pid in 1..=50u32 {
            // Every process holds the shared socket 1 and its own socket 1000 + pid.
            fs.process(
                pid,
                "p",
                &["socket:[1]", &format!("socket:[{}]", 1000 + pid)],
            );
        }
        let wanted: HashSet<u64> = (1..=1050).collect();
        let result = scan(&fs, Path::new("/proc"), &wanted);
        let shared = result.by_inode.get(&1).unwrap();
        assert_eq!(shared.len(), 50);
        assert!(
            shared.windows(2).all(|w| w[0].pid < w[1].pid),
            "sorted by PID"
        );
        for pid in 1..=50u64 {
            assert_eq!(result.by_inode.get(&(1000 + pid)).unwrap().len(), 1);
        }
        assert_eq!(result.scan.processes, 50);
        assert_eq!(result.scan.readable, 50);
    }

    #[test]
    fn exe_link_parsing() {
        let path = |p: &str, deleted| Executable::Path {
            path: p.into(),
            deleted,
        };
        assert_eq!(parse_exe_link(b"/usr/bin/x"), path("/usr/bin/x", false));
        assert_eq!(
            parse_exe_link(b"/usr/bin/x (deleted)"),
            path("/usr/bin/x", true)
        );
        assert_eq!(
            parse_exe_link(b"/memfd:p (deleted)"),
            path("/memfd:p", true)
        );
        assert_eq!(
            parse_exe_link(b"/a (deleted)/b"),
            path("/a (deleted)/b", false)
        );
        assert_eq!(
            parse_exe_link(b"/x (deleted) (deleted)"),
            path("/x (deleted)", true)
        );
        // Invalid UTF-8 is replaced, the path is kept (DET-001 still sees /tmp/).
        assert_eq!(parse_exe_link(b"/tmp/\xff"), path("/tmp/\u{FFFD}", false));
    }

    #[test]
    fn exe_link_is_collected_and_unreadable_link_keeps_attribution() {
        let mut fs = FakeFs::default();
        fs.process(5, "app", &["socket:[10]"]);
        fs.links.insert(
            PathBuf::from("/proc/5/exe"),
            PathBuf::from("/tmp/app (deleted)"),
        );
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
        let process = &result.by_inode[&10][0];
        assert_eq!(
            process.exe,
            Executable::Path {
                path: "/tmp/app".into(),
                deleted: true
            }
        );

        let mut fs = FakeFs::default();
        fs.process(6, "app", &["socket:[10]"]);
        fs.fail("/proc/6/exe", io::ErrorKind::PermissionDenied);
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
        assert_eq!(result.scan.readable, 1, "attribution unaffected");
        assert_eq!(result.by_inode[&10][0].exe, Executable::Unknown);
    }

    #[test]
    fn mount_namespace_is_compared_with_the_scanners_own() {
        let mut fs = FakeFs::default();
        fs.links.insert(
            PathBuf::from("/proc/self/ns/mnt"),
            PathBuf::from("mnt:[4026531840]"),
        );
        for (pid, inode) in [(5, 10), (6, 20), (7, 30)] {
            fs.process(pid, "app", &[&format!("socket:[{inode}]")]);
        }
        fs.links.insert(
            PathBuf::from("/proc/5/ns/mnt"),
            PathBuf::from("mnt:[4026531840]"),
        );
        fs.links.insert(
            PathBuf::from("/proc/6/ns/mnt"),
            PathBuf::from("mnt:[4026532999]"),
        );
        fs.fail("/proc/7/ns/mnt", io::ErrorKind::PermissionDenied);
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10, 20, 30]));
        assert_eq!(result.scan.readable, 3, "attribution unaffected");
        assert_eq!(result.by_inode[&10][0].mount_ns, MountNamespace::Same);
        assert_eq!(result.by_inode[&20][0].mount_ns, MountNamespace::Other);
        assert_eq!(result.by_inode[&30][0].mount_ns, MountNamespace::Unknown);
    }

    #[test]
    fn unreadable_own_namespace_leaves_every_namespace_unknown() {
        let mut fs = FakeFs::default();
        fs.process(5, "app", &["socket:[10]"]);
        fs.links.insert(
            PathBuf::from("/proc/5/ns/mnt"),
            PathBuf::from("mnt:[4026531840]"),
        );
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
        assert_eq!(result.by_inode[&10][0].mount_ns, MountNamespace::Unknown);
    }

    #[test]
    fn non_utf8_exe_link_keeps_the_path() {
        use std::os::unix::ffi::OsStringExt;
        let mut fs = FakeFs::default();
        fs.process(5, "app", &["socket:[10]"]);
        fs.links.insert(
            PathBuf::from("/proc/5/exe"),
            PathBuf::from(OsString::from_vec(b"/tmp/a\x80".to_vec())),
        );
        let result = scan(&fs, Path::new("/proc"), &wanted(&[10]));
        assert_eq!(
            result.by_inode[&10][0].exe,
            Executable::Path {
                path: "/tmp/a\u{FFFD}".into(),
                deleted: false
            }
        );
    }
}
