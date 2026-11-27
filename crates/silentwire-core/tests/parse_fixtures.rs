//! End-to-end collection from synthetic `/proc/net` and `/etc/passwd` fixtures.
//!
//! Fixtures use documentation address ranges only (RFC 5737, RFC 3849) and the
//! little-endian word encoding of x86_64.

// Test code: panicking on unexpected state is the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::PathBuf;

use silentwire_core::{
    Collector, IpFamily, Owner, Protocol, Socket, SourceFile, SourceOutcome, SourceStatus, State,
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

#[allow(clippy::too_many_arguments)]
fn sock(
    protocol: Protocol,
    family: IpFamily,
    local: &str,
    remote: Option<&str>,
    state: State,
    owner: Owner,
    inode: Option<u64>,
) -> Socket {
    Socket {
        protocol,
        family,
        local: local.parse().unwrap(),
        remote: remote.map(|r| r.parse().unwrap()),
        state,
        owner,
        inode,
    }
}

#[test]
fn collects_every_fixture_socket_with_owners() {
    use IpFamily::{V4, V6};
    use Protocol::{Tcp, Udp};

    let mut collector =
        Collector::with_paths(fixtures().join("proc_net"), fixtures().join("passwd"));
    let snapshot = collector.snapshot();

    let expected = vec![
        // tcp
        sock(
            Tcp,
            V4,
            "127.0.0.1:631",
            None,
            State::Listen,
            known(0, Some("root")),
            Some(48505),
        ),
        sock(
            Tcp,
            V4,
            "127.0.0.53:53",
            None,
            State::Listen,
            known(101, Some("systemd-resolve")),
            Some(38471),
        ),
        sock(
            Tcp,
            V4,
            "192.0.2.10:44321",
            Some("198.51.100.7:443"),
            State::Established,
            known(1000, Some("alice")),
            Some(777),
        ),
        sock(
            Tcp,
            V4,
            "192.0.2.10:51000",
            Some("198.51.100.7:443"),
            State::TimeWait,
            Owner::Unknown,
            None,
        ),
        sock(
            Tcp,
            V4,
            "192.0.2.10:51001",
            Some("198.51.100.7:443"),
            State::FinWait2,
            known(1000, Some("alice")),
            None,
        ),
        // tcp6
        sock(
            Tcp,
            V6,
            "[::]:22",
            None,
            State::Listen,
            known(0, Some("root")),
            Some(100),
        ),
        sock(
            Tcp,
            V6,
            "[::1]:8080",
            None,
            State::Listen,
            known(61234, None),
            Some(200),
        ),
        sock(
            Tcp,
            V6,
            "[::ffff:192.0.2.10]:443",
            Some("[2001:db8::2]:44322"),
            State::Established,
            known(1000, Some("alice")),
            Some(300),
        ),
        // udp
        sock(
            Udp,
            V4,
            "0.0.0.0:5353",
            None,
            State::Close,
            known(1000, Some("alice")),
            Some(400),
        ),
        sock(
            Udp,
            V4,
            "192.0.2.10:45056",
            Some("198.51.100.7:53"),
            State::Established,
            known(1000, Some("alice")),
            Some(401),
        ),
    ];
    assert_eq!(snapshot.sockets, expected);

    assert_eq!(
        snapshot.sources,
        vec![
            SourceStatus {
                file: SourceFile::Tcp,
                outcome: SourceOutcome::Read {
                    sockets: 5,
                    parse_errors: 1
                }
            },
            SourceStatus {
                file: SourceFile::Tcp6,
                outcome: SourceOutcome::Read {
                    sockets: 3,
                    parse_errors: 0
                }
            },
            SourceStatus {
                file: SourceFile::Udp,
                outcome: SourceOutcome::Read {
                    sockets: 2,
                    parse_errors: 0
                }
            },
            SourceStatus {
                file: SourceFile::Udp6,
                outcome: SourceOutcome::Read {
                    sockets: 0,
                    parse_errors: 0
                }
            },
        ]
    );
    assert!(!snapshot.has_failures());
}

#[test]
fn missing_ipv6_tables_are_reported_absent() {
    let dir =
        std::env::temp_dir().join(format!("silentwire-fixture-noipv6-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    for name in ["tcp", "udp"] {
        fs::copy(fixtures().join("proc_net").join(name), dir.join(name)).unwrap();
    }

    let snapshot = Collector::with_paths(&dir, fixtures().join("passwd")).snapshot();
    assert_eq!(snapshot.sockets.len(), 7);
    assert_eq!(snapshot.sources[1].outcome, SourceOutcome::Absent);
    assert_eq!(snapshot.sources[3].outcome, SourceOutcome::Absent);
    assert!(!snapshot.has_failures());

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn missing_passwd_file_shows_uids_without_usernames() {
    let snapshot = Collector::with_paths(
        fixtures().join("proc_net"),
        fixtures().join("does-not-exist"),
    )
    .snapshot();
    assert_eq!(snapshot.sockets[0].owner, known(0, None));
    assert_eq!(snapshot.sockets[0].owner.display_name(), "0");
}

#[test]
fn missing_proc_net_directory_reports_absent_sources_without_panicking() {
    let snapshot =
        Collector::with_paths(fixtures().join("no-such-dir"), fixtures().join("passwd")).snapshot();
    assert!(snapshot.sockets.is_empty());
    assert!(
        snapshot
            .sources
            .iter()
            .all(|s| s.outcome == SourceOutcome::Absent)
    );
}
