//! Tests of the history store against real files (FR-006, ADR-0008).

// Test code: panicking on unexpected state is the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use silentwire_core::baseline::{Activity, Baseline, Changes};
use silentwire_core::{
    Finding, IpFamily, Owner, ProcessScan, Processes, Protocol, Rule, Severity, Snapshot, Socket,
    State,
};
use silentwire_history::{
    EVENT_RETENTION_SECS, FILE_NAME, FLUSH_INTERVAL_SECS, History, HistoryError, MAX_EVENTS,
    MAX_NEW_EVENTS_PER_SNAPSHOT, path_from,
};

const T0: i64 = 1_796_000_000;
const LEARN: Duration = Duration::from_secs(600);

/// A fresh, empty directory per test (not yet containing the history folder).
fn scratch() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "history-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn history_path(root: &std::path::Path) -> PathBuf {
    root.join("silentwire").join(FILE_NAME)
}

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn finding(rule: Rule, text: &str) -> Finding {
    Finding {
        rule,
        severity: if rule == Rule::Det006 {
            Severity::Warning
        } else {
            Severity::Info
        },
        explanation: text.into(),
    }
}

fn snapshot(findings: Vec<Finding>) -> Snapshot {
    Snapshot {
        sockets: vec![Socket {
            protocol: Protocol::Tcp,
            family: IpFamily::V4,
            local: "10.0.0.2:5".parse().unwrap(),
            remote: Some("203.0.113.5:443".parse().unwrap()),
            state: State::Established,
            owner: Owner::Unknown,
            inode: Some(1),
            processes: Processes::Unobserved,
            findings,
        }],
        sources: vec![],
        process_scan: ProcessScan::default(),
        system_scan: None,
    }
}

fn open(path: &std::path::Path, now: i64) -> (History, Baseline) {
    History::open(path, now, LEARN).unwrap()
}

#[test]
fn creates_folder_and_file_with_private_permissions_and_schema() {
    let root = scratch();
    let path = history_path(&root);
    let (history, baseline) = open(&path, T0);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    assert_eq!(mode(&path), 0o600);
    assert!(baseline.is_learning());
    assert_eq!(baseline.progress().history_started, T0);
    assert_eq!(baseline.progress().learning_left, LEARN);
    assert_eq!(history.event_count(), 0);
    drop(history);
    let conn = rusqlite::Connection::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 1);
}

#[test]
fn loose_permissions_are_tightened() {
    let root = scratch();
    let path = history_path(&root);
    drop(open(&path, T0));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(
        path.parent().unwrap(),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    drop(open(&path, T0));
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn events_appear_continue_and_reappear() {
    let root = scratch();
    let path = history_path(&root);
    let (mut history, mut baseline) = open(&path, T0);
    let a = finding(Rule::Det006, "shell");
    let b = finding(Rule::Det003, "listener");

    // Appears: written at once. The same finding on two sockets counts once.
    let mut snap = snapshot(vec![a.clone(), a.clone()]);
    snap.sockets.push(snap.sockets[0].clone());
    assert!(
        history
            .record(&mut baseline, &snap, Changes::default(), T0)
            .unwrap()
    );
    assert_eq!(history.event_count(), 1);

    // Continues: last seen is batched, not written every snapshot.
    let changed = history
        .record(
            &mut baseline,
            &snapshot(vec![a.clone()]),
            Changes::default(),
            T0 + 2,
        )
        .unwrap();
    assert!(!changed);
    assert_eq!(history.recent_events(10).unwrap()[0].last_seen, T0);
    history
        .record(
            &mut baseline,
            &snapshot(vec![a.clone()]),
            Changes::default(),
            T0 + FLUSH_INTERVAL_SECS,
        )
        .unwrap();
    assert_eq!(
        history.recent_events(10).unwrap()[0].last_seen,
        T0 + FLUSH_INTERVAL_SECS
    );

    // Disappears, a new one appears; then the first reappears: a new row.
    history
        .record(
            &mut baseline,
            &snapshot(vec![b.clone()]),
            Changes::default(),
            T0 + 100,
        )
        .unwrap();
    history
        .record(
            &mut baseline,
            &snapshot(vec![a.clone(), b.clone()]),
            Changes::default(),
            T0 + 102,
        )
        .unwrap();
    let events = history.recent_events(10).unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].rule, "DET-006");
    assert_eq!(events[0].first_seen, T0 + 102);
    assert_eq!(events[1].rule, "DET-003");
    assert_eq!(events[1].severity, "Info");
    assert_eq!(events[2].explanation, "shell");
    assert_eq!(
        events[2].last_seen,
        T0 + FLUSH_INTERVAL_SECS,
        "closed at its last sighting"
    );
    assert_eq!(history.recent_events(2).unwrap().len(), 2, "limit");
}

#[test]
fn a_changing_det005_count_continues_one_event() {
    let root = scratch();
    let path = history_path(&root);
    let (mut history, mut baseline) = open(&path, T0);
    let many = |n: usize| Finding {
        rule: Rule::Det005,
        severity: Severity::Warning,
        explanation: format!(
            "Process `chrome` (PID 10047) is connected to {n} different remote addresses."
        ),
    };
    for (i, n) in [68, 67, 66, 64].into_iter().enumerate() {
        history
            .record(
                &mut baseline,
                &snapshot(vec![many(n)]),
                Changes::default(),
                T0 + 2 * i as i64,
            )
            .unwrap();
    }
    history.flush(&mut baseline, T0 + 6).unwrap();
    let events = history.recent_events(10).unwrap();
    assert_eq!(events.len(), 1, "one event, not one per count");
    assert_eq!(
        events[0].explanation,
        "Process `chrome` (PID 10047) is connected to 68 different remote addresses.",
        "the explanation of when it was first seen"
    );
    assert_eq!(events[0].last_seen, T0 + 6);

    // Gone, then back with another count: a new event (FR-006). Another process is
    // another event.
    history
        .record(&mut baseline, &snapshot(vec![]), Changes::default(), T0 + 8)
        .unwrap();
    let mut other = many(70);
    other.explanation = other.explanation.replace("PID 10047", "PID 2222");
    history
        .record(
            &mut baseline,
            &snapshot(vec![many(52), other]),
            Changes::default(),
            T0 + 10,
        )
        .unwrap();
    let events = history.recent_events(10).unwrap();
    assert_eq!(events.len(), 3);
    assert!(
        events
            .iter()
            .any(|e| e.explanation.contains("(PID 10047) is connected to 52"))
    );
    assert!(
        events
            .iter()
            .any(|e| e.explanation.contains("(PID 2222) is connected to 70"))
    );
}

#[test]
fn reopening_keeps_baseline_progress_and_events() {
    let root = scratch();
    let path = history_path(&root);
    {
        let (mut history, mut baseline) = History::open(&path, T0, Duration::ZERO).unwrap();
        let mut snap = snapshot(vec![finding(Rule::Det006, "shell")]);
        snap.sockets[0].processes = Processes::Observed(vec![silentwire_core::Process {
            pid: 5,
            name: "x".into(),
            exe: silentwire_core::Executable::Path {
                path: "/opt/x".into(),
                deleted: false,
            },
            exe_file: None,
            std_streams: Default::default(),
        }]);
        let changes = baseline.observe(&mut snap, T0 + 1, Duration::from_secs(2));
        assert_eq!(changes.new_entries, 1);
        history
            .record(&mut baseline, &snap, changes, T0 + 1)
            .unwrap();
        history.flush(&mut baseline, T0 + 1).unwrap();
    }
    let (history, baseline) = open(&path, T0 + 10);
    assert!(!baseline.is_learning());
    assert_eq!(baseline.progress().history_started, T0);
    let seen = baseline
        .get(&Activity::Outgoing {
            program: "/opt/x".into(),
        })
        .unwrap();
    assert_eq!(seen.first, T0 + 1);
    // The DET-010 finding added by observe and the DET-006 one were both recorded.
    let rules: Vec<String> = history
        .recent_events(10)
        .unwrap()
        .into_iter()
        .map(|e| e.rule)
        .collect();
    assert_eq!(history.event_count(), 2);
    assert!(rules.contains(&"DET-006".to_string()) && rules.contains(&"DET-010".to_string()));
}

#[test]
fn learning_time_is_kept_across_restarts() {
    let root = scratch();
    let path = history_path(&root);
    {
        let (mut history, mut baseline) = open(&path, T0);
        let mut snap = snapshot(vec![]);
        for i in 1..=5 {
            let changes = baseline.observe(&mut snap, T0 + 2 * i, Duration::from_secs(2));
            history
                .record(&mut baseline, &snap, changes, T0 + 2 * i)
                .unwrap();
        }
        history.flush(&mut baseline, T0 + 10).unwrap();
    }
    let (_history, baseline) = open(&path, T0 + 1000);
    assert_eq!(
        baseline.progress().learning_left,
        LEARN - Duration::from_secs(10)
    );
}

#[test]
fn retention_deletes_old_events_and_caps_the_count() {
    let root = scratch();
    let path = history_path(&root);
    drop(open(&path, T0));
    {
        let mut conn = rusqlite::Connection::open(&path).unwrap();
        let tx = conn.transaction().unwrap();
        let old = T0 - EVENT_RETENTION_SECS - 1;
        tx.execute(
            "INSERT INTO events (first_seen, last_seen, rule, severity, explanation) \
             VALUES (?1, ?1, 'DET-003', 'Info', 'old')",
            [old],
        )
        .unwrap();
        for i in 0..(MAX_EVENTS + 5) {
            tx.execute(
                "INSERT INTO events (first_seen, last_seen, rule, severity, explanation) \
                 VALUES (?1, ?1, 'DET-003', 'Info', ?2)",
                rusqlite::params![T0, format!("e{i}")],
            )
            .unwrap();
        }
        // A baseline entry not seen for longer than 90 days, and a recent one.
        tx.execute(
            "INSERT INTO baseline VALUES (1, 'p:/old', 0, '', 0, ?1), (1, 'p:/new', 0, '', 0, ?2)",
            [T0 - 91 * 86_400, T0],
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let (history, baseline) = open(&path, T0);
    assert_eq!(history.event_count(), MAX_EVENTS);
    let events = history.recent_events(usize::MAX).unwrap();
    assert!(events.iter().all(|e| e.explanation != "old"));
    assert_eq!(
        events.last().unwrap().explanation,
        "e5",
        "oldest deleted first"
    );
    assert_eq!(baseline.len(), 1);
}

#[test]
fn clear_removes_everything_from_the_files_and_restarts_learning() {
    let root = scratch();
    let path = history_path(&root);
    let (mut history, mut baseline) = History::open(&path, T0, Duration::ZERO).unwrap();
    let secret = "Process `x` connected to 198.51.100.77 SECRET-MARKER";
    history
        .record(
            &mut baseline,
            &snapshot(vec![finding(Rule::Det004, secret)]),
            Changes::default(),
            T0,
        )
        .unwrap();
    history.flush(&mut baseline, T0).unwrap();
    let mut baseline = history.clear(T0 + 5, LEARN).unwrap();
    assert!(baseline.is_learning());
    assert_eq!(baseline.progress().history_started, T0 + 5);
    assert_eq!(history.event_count(), 0);
    assert!(history.recent_events(10).unwrap().is_empty());
    // Recording continues normally after a clear.
    history
        .record(&mut baseline, &snapshot(vec![]), Changes::default(), T0 + 6)
        .unwrap();
    drop(history);
    for file in [path.clone(), path.with_extension("sqlite3-wal")] {
        if let Ok(bytes) = std::fs::read(&file) {
            assert!(
                !bytes.windows(13).any(|w| w == b"SECRET-MARKER"),
                "{} still contains cleared text",
                file.display()
            );
        }
    }
    let (_, baseline) = open(&path, T0 + 10);
    assert_eq!(baseline.progress().history_started, T0 + 5);
}

#[test]
fn a_second_window_gets_in_use() {
    let root = scratch();
    let path = history_path(&root);
    let (_first, _) = open(&path, T0);
    assert_eq!(
        History::open(&path, T0, LEARN).unwrap_err(),
        HistoryError::InUse
    );
}

#[test]
fn links_are_refused_and_left_alone() {
    let root = scratch();
    let target = root.join("elsewhere");
    std::fs::create_dir(&target).unwrap();
    symlink(&target, root.join("silentwire")).unwrap();
    let err = History::open(&history_path(&root), T0, LEARN).unwrap_err();
    assert!(matches!(err, HistoryError::Insecure(_)), "{err:?}");
    assert!(
        std::fs::read_dir(&target).unwrap().next().is_none(),
        "nothing created"
    );

    let root = scratch();
    std::fs::create_dir(root.join("silentwire")).unwrap();
    let victim = root.join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    symlink(&victim, history_path(&root)).unwrap();
    let err = History::open(&history_path(&root), T0, LEARN).unwrap_err();
    assert!(matches!(err, HistoryError::Insecure(_)), "{err:?}");
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
}

#[test]
fn newer_schema_and_damaged_files_are_left_untouched() {
    let root = scratch();
    let path = history_path(&root);
    drop(open(&path, T0));
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.pragma_update(None, "user_version", 2).unwrap();
    }
    assert_eq!(
        History::open(&path, T0, LEARN).unwrap_err(),
        HistoryError::NewerSchema
    );

    let root = scratch();
    let path = history_path(&root);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let garbage = vec![0x5Au8; 8192];
    std::fs::write(&path, &garbage).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        History::open(&path, T0, LEARN).unwrap_err(),
        HistoryError::Damaged
    );
    assert_eq!(std::fs::read(&path).unwrap(), garbage, "never replaced");
}

#[test]
fn an_unwritable_folder_is_reported() {
    let root = scratch();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
    let err = History::open(&history_path(&root), T0, LEARN).unwrap_err();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(err, HistoryError::NotWritable);
    assert!(err.message().contains("cannot be written"));
}

#[test]
fn path_follows_xdg_then_home() {
    let some = |s: &str| Some(std::ffi::OsString::from(s));
    assert_eq!(
        path_from(some("/data"), some("/home/a")),
        Some(PathBuf::from("/data/silentwire/history.sqlite3"))
    );
    assert_eq!(
        path_from(some("relative"), some("/home/a")),
        Some(PathBuf::from(
            "/home/a/.local/share/silentwire/history.sqlite3"
        ))
    );
    assert_eq!(
        path_from(some(""), some("/home/a")),
        Some(PathBuf::from(
            "/home/a/.local/share/silentwire/history.sqlite3"
        ))
    );
    assert_eq!(path_from(None, some("rel")), None);
    assert_eq!(path_from(None, None), None);
}

#[test]
fn a_closed_event_keeps_its_last_sighting() {
    let root = scratch();
    let path = history_path(&root);
    let (mut history, mut baseline) = open(&path, T0);
    let a = finding(Rule::Det006, "shell");
    let none = Changes::default();
    history
        .record(&mut baseline, &snapshot(vec![a.clone()]), none, T0)
        .unwrap();
    // Seen again between two writes, then gone.
    history
        .record(&mut baseline, &snapshot(vec![a.clone()]), none, T0 + 2)
        .unwrap();
    history
        .record(&mut baseline, &snapshot(vec![]), none, T0 + 4)
        .unwrap();
    assert_eq!(
        history.recent_events(1).unwrap()[0].last_seen,
        T0,
        "not written yet"
    );
    history
        .record(
            &mut baseline,
            &snapshot(vec![]),
            none,
            T0 + FLUSH_INTERVAL_SECS,
        )
        .unwrap();
    assert_eq!(history.recent_events(1).unwrap()[0].last_seen, T0 + 2);

    // The same through `flush` (window closed).
    let b = finding(Rule::Det003, "listener");
    history
        .record(&mut baseline, &snapshot(vec![b.clone()]), none, T0 + 100)
        .unwrap();
    history
        .record(&mut baseline, &snapshot(vec![b.clone()]), none, T0 + 102)
        .unwrap();
    history
        .record(&mut baseline, &snapshot(vec![]), none, T0 + 104)
        .unwrap();
    history.flush(&mut baseline, T0 + 104).unwrap();
    assert_eq!(history.recent_events(1).unwrap()[0].last_seen, T0 + 102);
}

#[test]
fn new_events_are_capped_per_snapshot_and_in_total_at_once() {
    let root = scratch();
    let path = history_path(&root);
    let (mut history, mut baseline) = open(&path, T0);
    let flood: Vec<Finding> = (0..MAX_NEW_EVENTS_PER_SNAPSHOT + 50)
        .map(|i| finding(Rule::Det011, &format!("listener {i}")))
        .collect();
    history
        .record(&mut baseline, &snapshot(flood), Changes::default(), T0)
        .unwrap();
    assert_eq!(history.event_count(), MAX_NEW_EVENTS_PER_SNAPSHOT as i64);
    drop(history);

    // Fill to the cap, then one more insert trims at once (not only hourly).
    {
        let mut conn = rusqlite::Connection::open(&path).unwrap();
        let tx = conn.transaction().unwrap();
        for i in 0..MAX_EVENTS {
            tx.execute(
                "INSERT INTO events (first_seen, last_seen, rule, severity, explanation) \
                 VALUES (?1, ?1, 'DET-003', 'Info', ?2)",
                rusqlite::params![T0, format!("e{i}")],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let (mut history, mut baseline) = open(&path, T0 + 1);
    assert_eq!(history.event_count(), MAX_EVENTS);
    history
        .record(
            &mut baseline,
            &snapshot(vec![finding(Rule::Det006, "one more")]),
            Changes::default(),
            T0 + 2,
        )
        .unwrap();
    assert_eq!(history.event_count(), MAX_EVENTS);
    assert_eq!(history.recent_events(1).unwrap()[0].explanation, "one more");
}

#[test]
fn retention_also_runs_hourly_while_recording() {
    let root = scratch();
    let path = history_path(&root);
    let (mut history, mut baseline) = open(&path, T0);
    let old = T0 - EVENT_RETENTION_SECS - 10;
    history
        .record(
            &mut baseline,
            &snapshot(vec![finding(Rule::Det003, "old")]),
            Changes::default(),
            old,
        )
        .unwrap();
    assert_eq!(history.event_count(), 1);
    let changed = history
        .record(
            &mut baseline,
            &snapshot(vec![]),
            Changes::default(),
            T0 + 3600,
        )
        .unwrap();
    assert!(changed);
    assert_eq!(history.event_count(), 0);
}

#[test]
fn a_newer_version_file_is_not_changed_at_all() {
    let root = scratch();
    let path = history_path(&root);
    drop(open(&path, T0));
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.pragma_update(None, "journal_mode", "DELETE").unwrap();
        conn.pragma_update(None, "user_version", 2).unwrap();
    }
    let before = std::fs::read(&path).unwrap();
    assert_eq!(
        History::open(&path, T0, LEARN).unwrap_err(),
        HistoryError::NewerSchema
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!path.with_extension("sqlite3-wal").exists());
}

#[test]
fn unexpected_schema_objects_count_as_damaged() {
    let root = scratch();
    let path = history_path(&root);
    drop(open(&path, T0));
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER t AFTER INSERT ON events BEGIN DELETE FROM baseline; END;",
        )
        .unwrap();
    }
    assert_eq!(
        History::open(&path, T0, LEARN).unwrap_err(),
        HistoryError::Damaged
    );
}

#[test]
fn oversized_texts_are_cut_when_read() {
    let root = scratch();
    let path = history_path(&root);
    drop(open(&path, T0));
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO events (first_seen, last_seen, rule, severity, explanation) \
             VALUES (?1, ?1, 'DET-003', 'Info', ?2)",
            rusqlite::params![T0, "x".repeat(1_000_000)],
        )
        .unwrap();
    }
    let (history, _) = open(&path, T0);
    assert_eq!(history.recent_events(1).unwrap()[0].explanation.len(), 4000);
}
