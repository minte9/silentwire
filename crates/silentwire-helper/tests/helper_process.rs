//! End-to-end: the real `silentwire-helper` program, started directly as the
//! current user (no pkexec), driven by the window's client. It then sees only this
//! user's processes, but the whole protocol path is exercised.

// Test code: panicking on unexpected state is the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::TcpListener;
use std::process::Command;
use std::time::{Duration, Instant};

use silentwire_core::Processes;
use silentwire_helper::client::{HelperError, HelperProcess};

const HELPER: &str = env!("CARGO_BIN_EXE_silentwire-helper");

fn started() -> HelperProcess {
    let mut helper = HelperProcess::spawn(Command::new(HELPER)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while helper.poll_ready().unwrap().is_none() {
        assert!(Instant::now() < deadline, "helper did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    helper
}

#[test]
fn helper_reports_this_test_process_holding_its_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut helper = started();
    let system = helper.request(Duration::from_secs(10)).unwrap();
    assert!(system.scan.processes > 0 && system.scan.readable > 0);

    // The helper alone must attribute the listener (the window's own scan would
    // also see this process, so check the helper's data before merging).
    assert!(
        system
            .by_inode
            .values()
            .flatten()
            .any(|p| p.pid == std::process::id())
    );
    // Merge into a real snapshot, as the window does, and find the listener.
    let snapshot = silentwire_core::Collector::new().snapshot_with(|| Some(system));
    let socket = snapshot
        .sockets
        .iter()
        .find(|s| s.local.port() == port)
        .expect("listener in snapshot");
    let Processes::Observed(list) = &socket.processes else {
        panic!("listener not attributed: {:?}", socket.processes)
    };
    assert!(list.iter().any(|p| p.pid == std::process::id()));
    assert!(snapshot.system_scan.is_some());

    // Repeated requests keep working.
    assert!(helper.request(Duration::from_secs(10)).is_ok());
}

#[test]
fn helper_rejects_arguments() {
    let status = Command::new(HELPER).arg("--anything").status().unwrap();
    assert_eq!(status.code(), Some(2));
}

#[test]
fn helper_exits_on_unexpected_input() {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"DELETE\n").unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(2));
}

#[test]
fn closing_input_ends_the_real_helper_promptly() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let mut child = Command::new(HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // Wait for the start message, then close input as the client's Drop does.
    let mut first = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut first)
        .unwrap();
    assert!(first.starts_with("SWH1 READY "));
    drop(child.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(0));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "helper did not exit after end of input"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_new_helper_can_be_started_after_the_previous_one() {
    drop(started());
    let mut again = started();
    assert!(!matches!(
        again.request(Duration::from_secs(10)),
        Err(HelperError::Exited(_))
    ));
}
