//! End-to-end collection from synthetic `/proc/net` and `/etc/passwd` fixtures.
//!
//! Fixtures use documentation address ranges only (RFC 5737, RFC 3849), the
//! little-endian word encoding of x86_64, and the kernel's line layouts: 17 fields for
//! full TCP sockets, 12 for timewait minisockets and request sockets, 13 for UDP.

// Test code: panicking on unexpected state is the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;
use std::path::PathBuf;

use common::TempDir;
use silentwire_core::{
    Collector, IpFamily, Owner, Process, ProcessScan, Processes, Protocol, Socket, SourceFile,
    SourceOutcome, SourceStatus, State,
};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn known(uid: u32, name: Option<&str>) -> Owner {
    Owner::Known {
        uid,
        username: name.map(str::to_string),
    }
}

fn alice() -> Owner {
    known(1000, Some("alice"))
}

fn sock(
    protocol: Protocol,
    family: IpFamily,
    endpoints: (&str, Option<&str>),
    state: State,
    owner: Owner,
    inode: Option<u64>,
) -> Socket {
    Socket {
        protocol,
        family,
        local: endpoints.0.parse().unwrap(),
        remote: endpoints.1.map(|r| r.parse().unwrap()),
        state,
        owner,
        inode,
        // Default before attribution; observed processes are set per test.
        processes: match inode {
            None => Processes::NotAttributable,
            Some(_) => Processes::Unobserved,
        },
        findings: vec![],
    }
}

fn observed(list: &[(u32, &str)]) -> Processes {
    Processes::Observed(
        list.iter()
            .map(|&(pid, name)| Process {
                pid,
                name: name.to_string(),
                std_streams: Default::default(),
                exe_file: None,
                exe: silentwire_core::Executable::Unknown,
            })
            .collect(),
    )
}

#[test]
fn collects_every_fixture_socket_with_owners() {
    use IpFamily::{V4, V6};
    use Protocol::{Tcp, Udp};
    let remote = Some("198.51.100.7:443");

    let snapshot =
        Collector::with_paths(fixtures().join("proc"), fixtures().join("passwd")).snapshot();

    let mut expected = vec![
        // tcp
        sock(
            Tcp,
            V4,
            ("127.0.0.1:631", None),
            State::Listen,
            known(0, Some("root")),
            Some(48505),
        ),
        sock(
            Tcp,
            V4,
            ("127.0.0.53:53", None),
            State::Listen,
            known(101, Some("systemd-resolve")),
            Some(38471),
        ),
        sock(
            Tcp,
            V4,
            ("192.0.2.10:44321", remote),
            State::Established,
            alice(),
            Some(777),
        ),
        // Timewait minisockets: no owner, no inode.
        sock(
            Tcp,
            V4,
            ("192.0.2.10:51000", remote),
            State::TimeWait,
            Owner::Unknown,
            None,
        ),
        sock(
            Tcp,
            V4,
            ("192.0.2.10:51001", remote),
            State::FinWait2,
            Owner::Unknown,
            None,
        ),
        // Orphaned full socket keeps its UID; request socket reports the listener's UID.
        sock(
            Tcp,
            V4,
            ("192.0.2.10:51002", remote),
            State::FinWait1,
            alice(),
            None,
        ),
        sock(
            Tcp,
            V4,
            ("192.0.2.10:8080", Some("198.51.100.7:51003")),
            State::SynRecv,
            alice(),
            None,
        ),
        // tcp6
        sock(
            Tcp,
            V6,
            ("[::]:22", None),
            State::Listen,
            known(0, Some("root")),
            Some(100),
        ),
        sock(
            Tcp,
            V6,
            ("[::1]:8080", None),
            State::Listen,
            known(61234, None),
            Some(200),
        ),
        sock(
            Tcp,
            V6,
            ("[::ffff:192.0.2.10]:443", Some("[2001:db8::2]:44322")),
            State::Established,
            alice(),
            Some(300),
        ),
        // udp
        sock(
            Udp,
            V4,
            ("0.0.0.0:5353", None),
            State::Close,
            alice(),
            Some(400),
        ),
        sock(
            Udp,
            V4,
            ("192.0.2.10:45056", Some("198.51.100.7:53")),
            State::Established,
            alice(),
            Some(401),
        ),
        // udp6
        sock(
            Udp,
            V6,
            ("[::]:5353", None),
            State::Close,
            alice(),
            Some(500),
        ),
        sock(
            Udp,
            V6,
            ("[2001:db8::1]:45057", Some("[2001:db8::2]:53")),
            State::Established,
            alice(),
            Some(501),
        ),
    ];
    // Process attribution from fixtures/proc/<pid>/fd (all other inodes: unobserved).
    expected[0].processes = observed(&[(1000, "cupsd")]);
    expected[2].processes = observed(&[(2000, "server"), (2001, "server")]); // shared
    expected[10].processes = observed(&[(3000, "py thon")]);
    expected[11].processes = observed(&[(3000, "py thon")]);
    // Detection (FR-003): the listener on all interfaces (DET-003) and the connection to
    // a public address on an uncommon port (DET-004; 2001:db8::/32 is not excluded).
    expected[7].findings = vec![silentwire_core::Finding {
        rule: silentwire_core::Rule::Det003,
        severity: silentwire_core::Severity::Info,
        explanation: "A program listens on port 22 on all network interfaces. It may be \
                      reachable from other machines on the network, unless a firewall \
                      blocks it."
            .into(),
    }];
    expected[9].findings = vec![silentwire_core::Finding {
        rule: silentwire_core::Rule::Det004,
        severity: silentwire_core::Severity::Info,
        explanation: "A process is connected to 2001:db8::2 on port 44322, which is not a \
                      commonly used service port."
            .into(),
    }];
    assert_eq!(snapshot.sockets, expected);
    assert_eq!(
        snapshot.process_scan,
        ProcessScan {
            processes: 4,
            readable: 4,
            inaccessible: 0,
            vanished: 0,
            failure: None
        }
    );

    let read = |sockets, parse_errors| SourceOutcome::Read {
        sockets,
        parse_errors,
    };
    assert_eq!(
        snapshot.sources,
        vec![
            SourceStatus {
                file: SourceFile::Tcp,
                outcome: read(7, 1)
            },
            SourceStatus {
                file: SourceFile::Tcp6,
                outcome: read(3, 0)
            },
            SourceStatus {
                file: SourceFile::Udp,
                outcome: read(2, 0)
            },
            SourceStatus {
                file: SourceFile::Udp6,
                outcome: read(2, 0)
            },
        ]
    );
    assert!(!snapshot.has_failures());
}

#[test]
fn missing_ipv6_tables_are_reported_absent() {
    let dir = TempDir::new();
    for name in ["tcp", "udp"] {
        fs::create_dir_all(dir.path().join("net")).unwrap();
        fs::copy(
            fixtures().join("proc").join("net").join(name),
            dir.path().join("net").join(name),
        )
        .unwrap();
    }

    let snapshot = Collector::with_paths(dir.path(), fixtures().join("passwd")).snapshot();
    assert_eq!(snapshot.sockets.len(), 9);
    assert_eq!(snapshot.sources[1].outcome, SourceOutcome::Absent);
    assert_eq!(snapshot.sources[3].outcome, SourceOutcome::Absent);
    assert!(!snapshot.has_failures());
}

#[test]
fn missing_passwd_file_shows_uids_without_usernames() {
    let snapshot =
        Collector::with_paths(fixtures().join("proc"), fixtures().join("does-not-exist"))
            .snapshot();
    assert_eq!(snapshot.sockets[0].owner, known(0, None));
    assert_eq!(snapshot.sockets[0].owner.display_name(), "0");
}

#[test]
fn missing_proc_net_directory_is_reported_as_failure() {
    let snapshot =
        Collector::with_paths(fixtures().join("no-such-dir"), fixtures().join("passwd")).snapshot();
    assert!(snapshot.sockets.is_empty());
    assert!(snapshot.has_failures());
    assert!(matches!(
        snapshot.sources[0].outcome,
        SourceOutcome::Failed(_)
    ));
    assert!(matches!(
        snapshot.sources[2].outcome,
        SourceOutcome::Failed(_)
    ));
    assert_eq!(snapshot.sources[1].outcome, SourceOutcome::Absent);
}

#[test]
fn uid_zero_resolves_to_root_with_the_real_password_file() {
    let snapshot = Collector::with_paths(fixtures().join("proc"), "/etc/passwd").snapshot();
    assert_eq!(snapshot.sockets[0].owner, known(0, Some("root")));
}
