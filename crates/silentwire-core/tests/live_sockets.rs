//! Live tests against the running kernel, as the current (unprivileged) user.
//!
//! Each test opens its own loopback sockets on ephemeral ports and checks that the
//! collector reports them. IPv6 tests are skipped with a message if `::1` is unavailable.

// Test code: panicking on unexpected state is the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use silentwire_core::{Collector, IpFamily, Owner, Protocol, Snapshot, Socket, State};

/// Real UID of this process, read from `/proc/self/status` (no `unsafe` needed).
fn current_uid() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("Uid:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// Username for `uid` from `/etc/passwd`, parsed independently of the library.
fn expected_username(uid: u32) -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.len() >= 3 && fields[2] == uid.to_string()).then(|| fields[0].to_string())
    })
}

fn find(
    snapshot: &Snapshot,
    protocol: Protocol,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> Vec<&Socket> {
    snapshot
        .sockets
        .iter()
        .filter(|s| s.protocol == protocol && s.local == local && s.remote == remote)
        .collect()
}

fn find_one(
    snapshot: &Snapshot,
    protocol: Protocol,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> Socket {
    let found = find(snapshot, protocol, local, remote);
    assert_eq!(
        found.len(),
        1,
        "expected exactly one {protocol:?} socket {local} -> {remote:?}, found {found:?}"
    );
    found[0].clone()
}

fn assert_owned_by_me(socket: &Socket) {
    let uid = current_uid();
    assert_eq!(
        socket.owner,
        Owner::Known {
            uid,
            username: expected_username(uid)
        }
    );
    assert!(socket.inode.is_some(), "owned socket must have an inode");
}

fn bind_v6(addr: &str) -> Option<TcpListener> {
    match TcpListener::bind(addr) {
        Ok(l) => Some(l),
        Err(e) => {
            eprintln!("skipping IPv6 test: cannot bind {addr}: {e}");
            None
        }
    }
}

fn check_tcp_listener_and_pair(listener: TcpListener, family: IpFamily) {
    let server_addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(server_addr).unwrap();
    let (_server, accepted_from) = listener.accept().unwrap();
    let client_addr = client.local_addr().unwrap();
    assert_eq!(accepted_from, client_addr);

    let snapshot = Collector::new().snapshot();
    assert!(!snapshot.has_failures(), "{:?}", snapshot.sources);

    let listen = find_one(&snapshot, Protocol::Tcp, server_addr, None);
    assert_eq!(listen.state, State::Listen);
    assert_eq!(listen.family, family);
    assert_owned_by_me(&listen);

    let client_side = find_one(&snapshot, Protocol::Tcp, client_addr, Some(server_addr));
    assert_eq!(client_side.state, State::Established);
    assert_owned_by_me(&client_side);

    let server_side = find_one(&snapshot, Protocol::Tcp, server_addr, Some(client_addr));
    assert_eq!(server_side.state, State::Established);
    assert_owned_by_me(&server_side);
}

#[test]
fn tcp_ipv4_listener_and_connected_pair() {
    check_tcp_listener_and_pair(TcpListener::bind("127.0.0.1:0").unwrap(), IpFamily::V4);
}

#[test]
fn tcp_ipv6_listener_and_connected_pair() {
    if let Some(listener) = bind_v6("[::1]:0") {
        check_tcp_listener_and_pair(listener, IpFamily::V6);
    }
}

#[test]
fn tcp_time_wait_has_unknown_owner_and_no_inode() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(server_addr).unwrap();
    let client_addr = client.local_addr().unwrap();
    let (mut server, _) = listener.accept().unwrap();

    // The side that closes first enters TIME_WAIT.
    drop(client);
    let mut buf = [0u8; 1];
    assert_eq!(server.read(&mut buf).unwrap(), 0, "server should see EOF");
    drop(server);

    let mut collector = Collector::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = collector.snapshot();
        let found = find(&snapshot, Protocol::Tcp, client_addr, Some(server_addr));
        if let Some(socket) = found.iter().find(|s| s.state == State::TimeWait) {
            assert_eq!(socket.owner, Owner::Unknown);
            assert_eq!(socket.inode, None);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "no TIME_WAIT socket for {client_addr} -> {server_addr}; found {found:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn tcp_orphaned_fin_wait_2_has_unknown_owner() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(server_addr).unwrap();
    let client_addr = client.local_addr().unwrap();
    // Keep the server side open: after the client closes, it waits in FIN-WAIT-2 for
    // the server's FIN, as a kernel timewait minisocket (UID 0, inode 0).
    let (_server, _) = listener.accept().unwrap();
    drop(client);

    let mut collector = Collector::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = collector.snapshot();
        let found = find(&snapshot, Protocol::Tcp, client_addr, Some(server_addr));
        if let Some(socket) = found.iter().find(|s| s.state == State::FinWait2) {
            assert_eq!(socket.owner, Owner::Unknown, "{socket:?}");
            assert_eq!(socket.inode, None);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "no FIN-WAIT-2 socket for {client_addr} -> {server_addr}; found {found:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn check_udp(bind: &str, family: IpFamily) {
    let unconnected = UdpSocket::bind(bind).unwrap();
    let peer = UdpSocket::bind(bind).unwrap();
    let connected = UdpSocket::bind(bind).unwrap();
    connected.connect(peer.local_addr().unwrap()).unwrap();

    let snapshot = Collector::new().snapshot();

    let socket = find_one(
        &snapshot,
        Protocol::Udp,
        unconnected.local_addr().unwrap(),
        None,
    );
    assert_eq!(socket.state, State::Close);
    assert_eq!(socket.state.label(), "UNCONN");
    assert_eq!(socket.family, family);
    assert_owned_by_me(&socket);

    let socket = find_one(
        &snapshot,
        Protocol::Udp,
        connected.local_addr().unwrap(),
        Some(peer.local_addr().unwrap()),
    );
    assert_eq!(socket.state, State::Established);
    assert_owned_by_me(&socket);
}

#[test]
fn udp_ipv4_unconnected_and_connected() {
    check_udp("127.0.0.1:0", IpFamily::V4);
}

#[test]
fn udp_ipv6_unconnected_and_connected() {
    if UdpSocket::bind("[::1]:0").is_err() {
        eprintln!("skipping IPv6 test: cannot bind [::1]:0");
        return;
    }
    check_udp("[::1]:0", IpFamily::V6);
}

#[test]
fn live_snapshot_reads_all_tables_without_parse_errors() {
    let snapshot = Collector::new().snapshot();
    for source in &snapshot.sources {
        match &source.outcome {
            silentwire_core::SourceOutcome::Read { parse_errors, .. } => {
                assert_eq!(*parse_errors, 0, "{:?}", source.file)
            }
            silentwire_core::SourceOutcome::Absent => {
                eprintln!("note: {:?} absent on this system", source.file)
            }
            silentwire_core::SourceOutcome::Failed(reason) => {
                panic!("{:?} failed: {reason}", source.file)
            }
            silentwire_core::SourceOutcome::Truncated { .. } => {
                panic!("{:?} unexpectedly truncated", source.file)
            }
        }
    }
}

// ---- M2: process attribution ----

/// The executable of a process, read independently of the library.
fn exe_of(pid: u32) -> silentwire_core::Executable {
    let target = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    let target = target.to_str().unwrap();
    match target.strip_suffix(" (deleted)") {
        Some(path) => silentwire_core::Executable::Path {
            path: path.into(),
            deleted: true,
        },
        None => silentwire_core::Executable::Path {
            path: target.into(),
            deleted: false,
        },
    }
}

/// Identity of the file a path refers to, computed independently of the library.
fn file_id(path: &str) -> Option<silentwire_core::FileId> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|m| silentwire_core::FileId {
            dev: m.dev(),
            ino: m.ino(),
        })
}

fn my_process() -> silentwire_core::Process {
    let name = std::fs::read_to_string("/proc/self/comm").unwrap();
    silentwire_core::Process {
        pid: std::process::id(),
        name: name.trim_end_matches('\n').to_string(),
        std_streams: Default::default(),
        exe_file: None, // the test binary is not a known program (FR-005)
        exe: exe_of(std::process::id()),
    }
}

#[test]
fn own_listener_is_attributed_to_this_process() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let expected = silentwire_core::Processes::Observed(vec![my_process()]);
    // Another test may spawn a child concurrently; between fork and exec that child
    // briefly holds copies of all our descriptors. Retry a few times.
    let mut last = None;
    for _ in 0..20 {
        let snapshot = Collector::new().snapshot();
        let socket = find_one(&snapshot, Protocol::Tcp, addr, None);
        if socket.processes == expected {
            assert!(snapshot.process_scan.readable >= 1);
            return;
        }
        last = Some(socket.processes);
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("expected {expected:?}, last seen {last:?}");
}

/// Kills and reaps a child process when dropped, even if the test panics.
struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn socket_shared_with_child_process_is_listed_once_with_both_processes() {
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // The child inherits a duplicate of the listening socket as its standard input.
    let shared: OwnedFd = listener.try_clone().unwrap().into();
    let child = ChildGuard(
        Command::new("sleep")
            .arg("30")
            .stdin(Stdio::from(shared))
            .spawn()
            .expect("spawn sleep"),
    );

    // Wait until the child has exec'd (its comm becomes "sleep").
    let deadline = Instant::now() + Duration::from_secs(5);
    let child_pid = child.0.id();
    let child_comm = format!("/proc/{child_pid}/comm");
    while std::fs::read_to_string(&child_comm)
        .map(|c| c.trim() != "sleep")
        .unwrap_or(true)
    {
        assert!(Instant::now() < deadline, "child did not start");
        std::thread::sleep(Duration::from_millis(10));
    }

    let child_exe = exe_of(child_pid);
    let snapshot = Collector::new().snapshot();
    drop(child);

    let found = find(&snapshot, Protocol::Tcp, addr, None);
    assert_eq!(found.len(), 1, "socket must be listed once: {found:?}");
    let mut expected = vec![
        my_process(),
        silentwire_core::Process {
            pid: child_pid,
            name: "sleep".to_string(),
            // The shared socket is the child's standard input (DET-006 data).
            std_streams: silentwire_core::StdStreams {
                stdin: true,
                ..Default::default()
            },
            exe_file: None, // `sleep` is not a known program
            exe: child_exe,
        },
    ];
    expected.sort_by_key(|p| p.pid);
    assert_eq!(
        found[0].processes,
        silentwire_core::Processes::Observed(expected)
    );
}

/// FR-005 (D66): a copy of `sleep` mounted over a known program's path inside an
/// unprivileged user and mount namespace (as any user can do on Ubuntu 20.04) shows
/// the known name and path, but its file identity differs from the system file, so
/// it is not verified. The identity is read with `stat` on `/proc/<pid>/exe`, which
/// reaches the running file itself.
#[test]
fn file_mounted_over_a_known_program_is_not_verified() {
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};

    // A known program's path that exists here as a regular file (not a link).
    let candidates = [
        "/usr/sbin/cupsd",
        "/usr/sbin/avahi-daemon",
        "/usr/sbin/NetworkManager",
        "/usr/sbin/sshd",
        "/usr/bin/gnome-shell",
        "/lib/systemd/systemd-resolved",
        "/usr/lib/systemd/systemd-resolved",
    ];
    let Some(target) = candidates.into_iter().find(|p| {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
            && std::fs::canonicalize(p).is_ok_and(|c| c.as_os_str() == *p)
    }) else {
        eprintln!("skipping: no known program installed here");
        return;
    };
    let name = target.rsplit('/').next().unwrap();
    let comm: String = name.chars().take(15).collect();
    let sleep = std::fs::canonicalize("/bin/sleep").unwrap();
    let dir = std::env::temp_dir().join(format!("silentwire-identity-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let copy = dir.join("sleep");
    std::fs::copy(&sleep, &copy).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let shared: OwnedFd = listener.try_clone().unwrap().into();
    let script = format!(
        "mount --bind '{}' '{target}' && exec '{target}' 30",
        copy.display()
    );
    let spawned = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "sh", "-c", &script])
        .stdin(Stdio::from(shared))
        .stderr(Stdio::null())
        .spawn();
    let Ok(child) = spawned else {
        let _ = std::fs::remove_dir_all(&dir);
        eprintln!("skipping: unshare not available");
        return;
    };
    let child = ChildGuard(child);
    let child_pid = child.0.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let now = std::fs::read_to_string(format!("/proc/{child_pid}/comm")).unwrap_or_default();
        if now.trim_end_matches('\n') == comm {
            break;
        }
        if Instant::now() > deadline {
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!("skipping: unprivileged user and mount namespaces are not available");
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let snapshot = Collector::new().snapshot();
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);

    let found = find(&snapshot, Protocol::Tcp, addr, None);
    assert_eq!(found.len(), 1, "{found:?}");
    let silentwire_core::Processes::Observed(processes) = &found[0].processes else {
        panic!("processes expected: {found:?}");
    };
    let theirs = processes.iter().find(|p| p.pid == child_pid);
    let theirs = theirs.unwrap_or_else(|| panic!("child not attributed: {processes:?}"));
    // Name and path text are the known program's ...
    assert_eq!(theirs.name, comm);
    assert_eq!(
        theirs.exe,
        silentwire_core::Executable::Path {
            path: target.into(),
            deleted: false
        }
    );
    // ... but the running file is the copy, not the system file ...
    let running = theirs.exe_file.expect("identity readable for own process");
    assert_ne!(Some(running), file_id(target));
    // ... so the description is not verified.
    let recognition =
        silentwire_core::known::recognize(theirs, &mut silentwire_core::known::FileIds::new());
    assert!(
        matches!(
            recognition,
            Some(silentwire_core::known::Recognition::DifferentFile(_))
        ),
        "{recognition:?}"
    );
}

#[test]
fn root_owned_sockets_are_not_attributed_when_unprivileged() {
    if current_uid() == 0 {
        eprintln!("skipping: running as root");
        return;
    }
    let snapshot = Collector::new().snapshot();
    let root_sockets: Vec<&Socket> = snapshot
        .sockets
        .iter()
        .filter(|s| s.inode.is_some() && matches!(s.owner, Owner::Known { uid: 0, .. }))
        .collect();
    if root_sockets.is_empty() {
        eprintln!("skipping: no root-owned socket on this system");
        return;
    }
    for socket in root_sockets {
        assert_eq!(
            socket.processes,
            silentwire_core::Processes::Unobserved,
            "{socket:?}"
        );
    }
    // With /proc mounted hidepid=2, other users' processes are not even listed, so
    // they cannot be counted as inaccessible; the sockets are still unobserved.
    if snapshot.process_scan.inaccessible == 0 {
        eprintln!("note: no inaccessible processes counted (hidepid?)");
    }
}

#[test]
fn sockets_without_inode_are_not_attributable() {
    let snapshot = Collector::new().snapshot();
    for socket in snapshot.sockets.iter().filter(|s| s.inode.is_none()) {
        assert_eq!(
            socket.processes,
            silentwire_core::Processes::NotAttributable
        );
    }
}

// ---- M5: detection with real processes ----

/// A private copy of `sleep` in a new directory under `/tmp`, removed on drop.
struct TmpSleep {
    dir: std::path::PathBuf,
    exe: std::path::PathBuf,
}

impl TmpSleep {
    fn new(tag: &str) -> TmpSleep {
        use std::os::unix::fs::DirBuilderExt;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::path::PathBuf::from("/tmp")
            .join(format!("silentwire-{tag}-{}-{nanos}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let source = ["/bin/sleep", "/usr/bin/sleep"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
            .unwrap();
        let exe = dir.join("sw-test-sleep");
        std::fs::copy(source, &exe).unwrap();
        TmpSleep { dir, exe }
    }
}

impl Drop for TmpSleep {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts the copied `sleep` holding a duplicate of a new listening socket. Returns
/// `None` (test skipped) if `/tmp` does not allow executing programs.
fn start_holding_listener(tmp: &TmpSleep) -> Option<(ChildGuard, SocketAddr, u32)> {
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let shared: OwnedFd = listener.try_clone().unwrap().into();
    // ETXTBSY (26): another test thread forked while the copy was still open for
    // writing; retry briefly. PermissionDenied: /tmp is mounted noexec; skip.
    let mut attempts = 0;
    let child = loop {
        let spawned = Command::new(&tmp.exe)
            .arg("30")
            .stdin(Stdio::from(shared.try_clone().unwrap()))
            .spawn();
        match spawned {
            Ok(child) => break ChildGuard(child),
            Err(e) if e.raw_os_error() == Some(26) && attempts < 50 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("skipping: cannot run a program from /tmp (noexec?): {e}");
                return None;
            }
            Err(e) => panic!("cannot start the test program: {e}"),
        }
    };
    let pid = child.0.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|c| c.trim() != "sw-test-sleep")
        .unwrap_or(true)
    {
        assert!(Instant::now() < deadline, "child did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(listener); // the child keeps the socket open
    Some((child, addr, pid))
}

fn findings_of(addr: SocketAddr) -> Vec<silentwire_core::Finding> {
    let snapshot = Collector::new().snapshot();
    find_one(&snapshot, Protocol::Tcp, addr, None).findings
}

#[test]
fn det001_flags_a_program_running_from_tmp() {
    let tmp = TmpSleep::new("det001");
    let Some((_child, addr, pid)) = start_holding_listener(&tmp) else {
        return;
    };
    let findings = findings_of(addr);
    let det001 = findings
        .iter()
        .find(|f| f.rule == silentwire_core::Rule::Det001)
        .unwrap_or_else(|| panic!("no DET-001 finding: {findings:?}"));
    assert_eq!(det001.severity, silentwire_core::Severity::Warning);
    assert!(det001.explanation.contains(&format!("(PID {pid})")));
    assert!(det001.explanation.contains(tmp.exe.to_str().unwrap()));
    assert!(
        !findings
            .iter()
            .any(|f| f.rule == silentwire_core::Rule::Det002),
        "file still exists: {findings:?}"
    );
}

#[test]
fn det002_flags_a_program_whose_file_was_deleted() {
    let tmp = TmpSleep::new("det002");
    let Some((_child, addr, _pid)) = start_holding_listener(&tmp) else {
        return;
    };
    std::fs::remove_file(&tmp.exe).unwrap();
    let findings = findings_of(addr);
    let det002 = findings
        .iter()
        .find(|f| f.rule == silentwire_core::Rule::Det002)
        .unwrap_or_else(|| panic!("no DET-002 finding: {findings:?}"));
    assert_eq!(det002.severity, silentwire_core::Severity::Warning);
    assert!(det002.explanation.contains("(deleted)"));
    // It still ran from /tmp, so DET-001 fires as well.
    assert!(
        findings
            .iter()
            .any(|f| f.rule == silentwire_core::Rule::Det001)
    );
}

/// DET-006: a child whose standard input and output are a TCP connection (the shape
/// of a reverse shell, here harmless `sleep` over loopback) is flagged on that
/// connection; the test process holding the same socket on another descriptor is not.
#[test]
fn det006_flags_a_connection_used_as_standard_streams() {
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = listener.local_addr().unwrap();
    let client = TcpStream::connect(server).unwrap();
    let _accepted = listener.accept().unwrap();
    let local = client.local_addr().unwrap();
    let stdin: OwnedFd = client.try_clone().unwrap().into();
    let stdout: OwnedFd = client.try_clone().unwrap().into();
    let child = ChildGuard(
        Command::new("sleep")
            .arg("30")
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::from(stdout))
            .spawn()
            .expect("spawn sleep"),
    );
    let child_pid = child.0.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::fs::read_to_string(format!("/proc/{child_pid}/comm"))
        .map(|c| c.trim() != "sleep")
        .unwrap_or(true)
    {
        assert!(Instant::now() < deadline, "child did not start");
        std::thread::sleep(Duration::from_millis(10));
    }

    let snapshot = Collector::new().snapshot();
    drop(child);
    let socket = find_one(&snapshot, Protocol::Tcp, local, Some(server));
    let det006: Vec<_> = socket
        .findings
        .iter()
        .filter(|f| f.rule == silentwire_core::Rule::Det006)
        .collect();
    assert_eq!(det006.len(), 1, "{:?}", socket.findings);
    assert_eq!(det006[0].severity, silentwire_core::Severity::Warning);
    assert!(
        det006[0].explanation.contains(&format!(
            "Process `sleep` (PID {child_pid}) uses its network connection to {server} \
             as standard input and output."
        )),
        "{}",
        det006[0].explanation
    );
    // `sleep` is not a shell, and loopback is skipped anyway.
    assert!(
        !socket
            .findings
            .iter()
            .any(|f| f.rule == silentwire_core::Rule::Det007)
    );
}
