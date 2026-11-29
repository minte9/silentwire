//! Live end-to-end check (FR-006): real sockets, the real collector with detection,
//! the baseline and the history file, without a window.

// Test code: panicking on unexpected state is the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::time::Duration;

use silentwire_core::{Collector, Rule, Snapshot};
use silentwire_history::{FILE_NAME, History};

/// This machine's address on the default route, if any (a UDP "connect" sends no
/// packet; 192.0.2.1 is a documentation address).
fn local_address() -> Option<IpAddr> {
    let probe = UdpSocket::bind("0.0.0.0:0").ok()?;
    probe.connect("192.0.2.1:9").ok()?;
    let ip = probe.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

fn rules_at(snapshot: &Snapshot, local: SocketAddr) -> Vec<Rule> {
    snapshot
        .sockets
        .iter()
        .filter(|s| s.local == local)
        .flat_map(|s| s.findings.iter().map(|f| f.rule))
        .collect()
}

#[test]
fn first_seen_listener_and_outgoing_connection_are_flagged_and_recorded() {
    let Some(ip) = local_address() else {
        eprintln!("skipped: no non-loopback address");
        return;
    };
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("silentwire").join(FILE_NAME);
    let now = 1_796_000_000;

    // Learning (zero here, as after learning): nothing is known yet.
    let (mut history, mut baseline) = History::open(&path, now, Duration::ZERO).unwrap();
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = TcpStream::connect((ip, port)).unwrap();
    let _accepted = listener.accept().unwrap();
    let client_local = client.local_addr().unwrap();
    let listen_local = listener.local_addr().unwrap();

    let mut collector = Collector::new();
    let mut snapshot = collector.snapshot();
    let changes = baseline.observe(&mut snapshot, now + 1, Duration::from_secs(2));
    history
        .record(&mut baseline, &snapshot, changes, now + 1)
        .unwrap();

    assert!(
        rules_at(&snapshot, listen_local).contains(&Rule::Det011),
        "{:?}",
        rules_at(&snapshot, listen_local)
    );
    assert!(
        rules_at(&snapshot, client_local).contains(&Rule::Det010),
        "{:?}",
        rules_at(&snapshot, client_local)
    );
    let recorded: Vec<String> = history
        .recent_events(1000)
        .unwrap()
        .into_iter()
        .map(|e| e.rule)
        .collect();
    assert!(recorded.contains(&"DET-010".to_string()), "{recorded:?}");
    assert!(recorded.contains(&"DET-011".to_string()), "{recorded:?}");
    history.flush(&mut baseline, now + 1).unwrap();
    drop(history);

    // After a restart more than an hour later the same activity is normal.
    let later = now + 1000;
    let (mut history, mut baseline) = History::open(&path, later, Duration::ZERO).unwrap();
    let mut snapshot = collector.snapshot();
    let changes = baseline.observe(&mut snapshot, later, Duration::from_secs(2));
    history
        .record(&mut baseline, &snapshot, changes, later)
        .unwrap();
    assert_eq!(changes.new_entries, 0, "nothing new for this program");
    assert!(!rules_at(&snapshot, listen_local).contains(&Rule::Det011));
    assert!(!rules_at(&snapshot, client_local).contains(&Rule::Det010));
    drop(history);
    let _ = std::fs::remove_dir_all(&dir);
}
