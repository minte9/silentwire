//! Local history store (FR-006, ADR-0008).
//!
//! One SQLite file per user, `$XDG_DATA_HOME/silentwire/history.sqlite3`, holding the
//! baseline of normal activity ([`silentwire_core::baseline`]) and the event log of
//! findings. Only the desktop application uses this crate; the privileged helper and
//! the probe never touch the file.
//!
//! - The folder is 0700 and the file 0600; links at either path are refused, and both
//!   must belong to the current user.
//! - The file is locked exclusively while open, so a second window gets
//!   [`HistoryError::InUse`] instead of interleaving writes.
//! - All statements use bound parameters. Deleted content is overwritten
//!   (`secure_delete`), and [`History::clear`] compacts the file and truncates the
//!   write-ahead log, so cleared history does not linger in either file.
//! - Errors are reported as fixed, short messages ([`HistoryError::message`]) without
//!   paths or SQL. The file is never deleted or replaced.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, params};
use silentwire_core::Snapshot;
use silentwire_core::baseline::{
    Activity, BASELINE_RETENTION_SECS, Baseline, Changes, Listener, MAX_ENTRIES, Progress, Scope,
    Seen,
};

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("O_NOFOLLOW below is the Linux x86_64 value (ADR-0002)");
/// `O_NOFOLLOW` (Linux x86_64).
const O_NOFOLLOW: i32 = 0o400_000;

/// File name inside the history folder.
pub const FILE_NAME: &str = "history.sqlite3";
/// Folder name inside the user's data directory.
pub const DIR_NAME: &str = "silentwire";
/// Events whose last sighting is older than this are deleted (FR-006).
pub const EVENT_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
/// At most this many events are kept (oldest deleted first).
pub const MAX_EVENTS: i64 = 10_000;
/// Last-seen times are written at most this often (ADR-0008 §3).
pub const FLUSH_INTERVAL_SECS: i64 = 60;
/// Retention runs at most this often.
pub const RETENTION_INTERVAL_SECS: i64 = 60 * 60;
/// Most new events recorded per snapshot (D76): a flood of findings cannot grow the
/// file faster than this; the rest of that snapshot's new findings are not recorded.
pub const MAX_NEW_EVENTS_PER_SNAPSHOT: usize = 200;
/// Longest text read back from the file (bounds a hand-edited file).
const MAX_TEXT_CHARS: i64 = 4000;
/// Size limit of the write-ahead log after a checkpoint.
const WAL_SIZE_LIMIT: i64 = 1024 * 1024;
/// Schema version in `PRAGMA user_version`.
const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE baseline (
    kind INTEGER NOT NULL, who TEXT NOT NULL, port INTEGER NOT NULL, scope TEXT NOT NULL,
    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    PRIMARY KEY (kind, who, port, scope)
) WITHOUT ROWID;
CREATE TABLE events (
    id INTEGER PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    rule TEXT NOT NULL, severity TEXT NOT NULL, explanation TEXT NOT NULL
);
CREATE INDEX events_last_seen ON events(last_seen);
";

/// Why the history is unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryError {
    /// Neither `XDG_DATA_HOME` nor `HOME` gives an absolute path.
    NoHome,
    /// The folder or file is a link, not a folder/file, or belongs to someone else.
    Insecure(&'static str),
    /// Another SilentWire window holds the file.
    InUse,
    /// The file was written by a newer schema version.
    NewerSchema,
    /// The file is not a valid database.
    Damaged,
    /// The disk is full.
    DiskFull,
    /// No permission to create or write the folder or file.
    NotWritable,
    /// Any other database or file error.
    Other,
}

impl HistoryError {
    /// A short explanation for the status line (no paths, no SQL).
    pub fn message(&self) -> &'static str {
        match self {
            HistoryError::NoHome => "no home folder is known (HOME is not set)",
            HistoryError::Insecure(reason) => reason,
            HistoryError::InUse => "the history file is used by another SilentWire window",
            HistoryError::NewerSchema => {
                "the history file was written by a newer SilentWire version"
            }
            HistoryError::Damaged => "the history file is damaged",
            HistoryError::DiskFull => "the disk is full",
            HistoryError::NotWritable => "the history file or its folder cannot be written",
            HistoryError::Other => "the history file could not be read or written",
        }
    }
}

impl From<rusqlite::Error> for HistoryError {
    fn from(err: rusqlite::Error) -> Self {
        match err.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => HistoryError::InUse,
            Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt) => HistoryError::Damaged,
            Some(ErrorCode::DiskFull) => HistoryError::DiskFull,
            Some(ErrorCode::ReadOnly | ErrorCode::PermissionDenied | ErrorCode::CannotOpen) => {
                HistoryError::NotWritable
            }
            _ => HistoryError::Other,
        }
    }
}

impl From<io::Error> for HistoryError {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => {
                HistoryError::NotWritable
            }
            io::ErrorKind::StorageFull => HistoryError::DiskFull,
            _ => HistoryError::Other,
        }
    }
}

/// One recorded finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// When it appeared (Unix seconds).
    pub first_seen: i64,
    /// When it was last seen (Unix seconds).
    pub last_seen: i64,
    /// Rule identifier, e.g. `DET-006`.
    pub rule: String,
    /// "Info" or "Warning".
    pub severity: String,
    /// The explanation as shown in the window (escape for display like other text).
    pub explanation: String,
}

/// The history file path from the environment values (FR-006): `$XDG_DATA_HOME`
/// if absolute, else `$HOME/.local/share`, then `silentwire/history.sqlite3`.
pub fn path_from(xdg_data_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let absolute = |v: Option<OsString>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    let data =
        absolute(xdg_data_home).or_else(|| absolute(home).map(|h| h.join(".local/share")))?;
    Some(data.join(DIR_NAME).join(FILE_NAME))
}

/// The history file path of the current user.
pub fn default_path() -> Result<PathBuf, HistoryError> {
    path_from(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME"))
        .ok_or(HistoryError::NoHome)
}

/// A finding as identified in the event log: rule identifier and
/// [`Finding::identity`](silentwire_core::Finding::identity).
type EventKey = (&'static str, Arc<str>);

/// A new event: severity label and the explanation stored for it.
type NewEvent = (&'static str, Arc<str>);

/// An event that was present in the previous snapshot.
#[derive(Debug, Clone, Copy)]
struct OpenEvent {
    id: i64,
    last_seen: i64,
    /// `last_seen` changed since it was last written.
    dirty: bool,
}

/// The open history file.
#[derive(Debug)]
pub struct History {
    conn: Connection,
    open: HashMap<EventKey, OpenEvent>,
    /// Events that disappeared since the last write, with their final last-seen time.
    closed: Vec<OpenEvent>,
    last_flush: i64,
    last_retention: i64,
    event_count: i64,
}

impl History {
    /// Opens or creates the history at `path`, after checking and fixing the folder
    /// and file (ADR-0008 §4), and returns it with the stored baseline. A new history
    /// starts at `now` and learns for `learning`.
    pub fn open(
        path: &Path,
        now: i64,
        learning: Duration,
    ) -> Result<(History, Baseline), HistoryError> {
        let dir = path.parent().ok_or(HistoryError::Other)?;
        prepare_dir(dir)?;
        prepare_file(path)?;
        // The final path component was checked above; NOFOLLOW makes SQLite refuse a
        // link that replaced it meanwhile. (A parent folder writable by other users is
        // not protected against; the default folder is inside the user's home.)
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.busy_timeout(Duration::from_secs(1))?;
        // A hostile file must not run code from its schema, and SQL must not be able
        // to corrupt the file deliberately.
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        conn.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        // Read the version before anything changes the file: a file of a newer
        // version is left exactly as it is.
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(HistoryError::NewerSchema);
        }
        let check: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        if check != "ok" {
            return Err(HistoryError::Damaged);
        }
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(HistoryError::Other);
        }
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.pragma_update(None, "journal_size_limit", WAL_SIZE_LIMIT)?;

        let mut history = History {
            conn,
            open: HashMap::new(),
            closed: Vec::new(),
            last_flush: now,
            last_retention: i64::MIN,
            event_count: 0,
        };
        let tx = history
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match version {
            0 => {
                tx.execute_batch(SCHEMA)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                write_progress(&tx, Progress::new(now, learning))?;
            }
            SCHEMA_VERSION => {}
            v if v > SCHEMA_VERSION => return Err(HistoryError::NewerSchema),
            _ => return Err(HistoryError::Damaged),
        }
        check_schema_objects(&tx)?;
        let progress = read_progress(&tx)?;
        let entries = read_baseline(&tx)?;
        tx.commit()?;
        let mut baseline = Baseline::new(entries, progress);
        history.retention(&mut baseline, now)?;
        Ok((history, baseline))
    }

    /// Number of stored events.
    pub fn event_count(&self) -> i64 {
        self.event_count
    }

    /// Records one snapshot (after detection and [`Baseline::observe`]). Returns
    /// `true` if stored event rows changed, so the History view should be reloaded.
    pub fn record(
        &mut self,
        baseline: &mut Baseline,
        snapshot: &Snapshot,
        changes: Changes,
        now: i64,
    ) -> Result<bool, HistoryError> {
        // The findings of this snapshot, each once. A finding whose explanation
        // changes while its identity stays (DET-005 count, D85) is one event that
        // keeps the explanation of when it was first seen.
        let mut current: HashMap<EventKey, NewEvent> = HashMap::new();
        for socket in &snapshot.sockets {
            for finding in &socket.findings {
                current
                    .entry((finding.rule.id(), Arc::from(finding.identity())))
                    .or_insert_with(|| {
                        (
                            finding.severity.label(),
                            Arc::from(finding.explanation.as_str()),
                        )
                    });
            }
        }
        let vanished: Vec<EventKey> = self
            .open
            .keys()
            .filter(|k| !current.contains_key(*k))
            .cloned()
            .collect();
        for key in vanished {
            if let Some(event) = self.open.remove(&key) {
                self.closed.push(event);
            }
        }
        let mut new_events = Vec::new();
        for (key, new_event) in current {
            match self.open.get_mut(&key) {
                Some(event) => {
                    if event.last_seen != now {
                        event.last_seen = now;
                        event.dirty = true;
                    }
                }
                None => new_events.push((key, new_event)),
            }
        }
        // A flood of new findings is cut per snapshot (D76); which ones of that
        // snapshot are left out is arbitrary.
        new_events.truncate(MAX_NEW_EVENTS_PER_SNAPSHOT);

        let due = now.saturating_sub(self.last_flush) >= FLUSH_INTERVAL_SECS;
        let mut changed = false;
        if !new_events.is_empty() || changes.new_entries > 0 || changes.learning_finished || due {
            changed = self.write(baseline, new_events, now)?;
        }
        if now.saturating_sub(self.last_retention) >= RETENTION_INTERVAL_SECS {
            changed |= self.retention(baseline, now)?;
        }
        Ok(changed)
    }

    /// Writes pending last-seen times and baseline changes (e.g. when the window
    /// closes).
    pub fn flush(&mut self, baseline: &mut Baseline, now: i64) -> Result<(), HistoryError> {
        self.write(baseline, Vec::new(), now).map(|_| ())
    }

    /// One transaction: inserts new events (then trims to [`MAX_EVENTS`]), writes
    /// changed last-seen times and baseline changes. Returns `true` if any event row
    /// changed.
    fn write(
        &mut self,
        baseline: &mut Baseline,
        new_events: Vec<(EventKey, NewEvent)>,
        now: i64,
    ) -> Result<bool, HistoryError> {
        let mut changed = !new_events.is_empty();
        let tx = self.conn.transaction()?;
        let mut inserted = Vec::new();
        for (key, (severity, explanation)) in new_events {
            tx.execute(
                "INSERT INTO events (first_seen, last_seen, rule, severity, explanation) \
                 VALUES (?1, ?1, ?2, ?3, ?4)",
                params![now, key.0, severity, explanation.as_ref()],
            )?;
            inserted.push((key, tx.last_insert_rowid()));
        }
        for event in self.open.values().chain(&self.closed).filter(|e| e.dirty) {
            tx.execute(
                "UPDATE events SET last_seen = ?2 WHERE id = ?1",
                params![event.id, event.last_seen],
            )?;
            changed = true;
        }
        let mut trimmed = false;
        if !inserted.is_empty() {
            trimmed = tx.execute(
                "DELETE FROM events WHERE id <= \
                 (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?1)",
                [MAX_EVENTS],
            )? > 0;
        }
        write_baseline_changes(&tx, baseline)?;
        let count: i64 = if inserted.is_empty() {
            self.event_count
        } else {
            tx.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?
        };
        tx.commit()?;
        // Memory is updated only after the commit.
        for (key, id) in inserted {
            let event = OpenEvent {
                id,
                last_seen: now,
                dirty: false,
            };
            self.open.insert(key, event);
        }
        for event in self.open.values_mut() {
            event.dirty = false;
        }
        self.closed.clear();
        self.event_count = count;
        self.last_flush = now;
        if trimmed {
            self.forget_deleted()?;
        }
        Ok(changed)
    }

    /// The newest `limit` events, newest first. Texts are cut to a bounded length.
    pub fn recent_events(&self, limit: usize) -> Result<Vec<Event>, HistoryError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut statement = self.conn.prepare(
            "SELECT first_seen, last_seen, substr(rule, 1, ?2), substr(severity, 1, ?2), \
             substr(explanation, 1, ?2) FROM events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = statement.query_map([limit, MAX_TEXT_CHARS], |r| {
            Ok(Event {
                first_seen: r.get(0)?,
                last_seen: r.get(1)?,
                rule: r.get(2)?,
                severity: r.get(3)?,
                explanation: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Deletes all events and the baseline, restarts learning, compacts the file and
    /// truncates the write-ahead log. Returns the new, empty baseline.
    pub fn clear(&mut self, now: i64, learning: Duration) -> Result<Baseline, HistoryError> {
        let tx = self.conn.transaction()?;
        tx.execute_batch("DELETE FROM events; DELETE FROM baseline; DELETE FROM meta;")?;
        let progress = Progress::new(now, learning);
        write_progress(&tx, progress)?;
        tx.commit()?;
        // Checkpoint first, so the zeroed pages (secure_delete) overwrite the old
        // content in the database file itself; then compact and truncate the log.
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        self.conn.execute_batch("VACUUM;")?;
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        self.open.clear();
        self.closed.clear();
        self.event_count = 0;
        self.last_flush = now;
        self.last_retention = now;
        Ok(Baseline::new([], progress))
    }

    /// Applies the retention rules to the file and the in-memory baseline. Returns
    /// `true` if events were deleted.
    fn retention(&mut self, baseline: &mut Baseline, now: i64) -> Result<bool, HistoryError> {
        let tx = self.conn.transaction()?;
        let mut deleted = tx.execute(
            "DELETE FROM events WHERE last_seen < ?1",
            [now.saturating_sub(EVENT_RETENTION_SECS)],
        )?;
        deleted += tx.execute(
            "DELETE FROM events WHERE id <= \
             (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            [MAX_EVENTS],
        )?;
        // Pending baseline changes first, so the expiry sees current last-seen times.
        write_baseline_changes(&tx, baseline)?;
        tx.execute(
            "DELETE FROM baseline WHERE last_seen < ?1",
            [now.saturating_sub(BASELINE_RETENTION_SECS)],
        )?;
        let count: i64 = tx.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
        tx.commit()?;
        self.event_count = count;
        baseline.expire(now);
        if deleted > 0 {
            self.forget_deleted()?;
        }
        self.last_retention = now;
        Ok(deleted > 0)
    }

    /// Stops tracking events whose rows were deleted (a finding still present is then
    /// recorded again as a new event).
    fn forget_deleted(&mut self) -> Result<(), HistoryError> {
        let mut remaining = HashSet::new();
        let mut statement = self.conn.prepare("SELECT 1 FROM events WHERE id = ?1")?;
        for id in self.open.values().chain(&self.closed).map(|e| e.id) {
            if statement.query_row([id], |_| Ok(())).optional()?.is_some() {
                remaining.insert(id);
            }
        }
        drop(statement);
        self.open.retain(|_, e| remaining.contains(&e.id));
        self.closed.retain(|e| remaining.contains(&e.id));
        Ok(())
    }
}

/// The current user's ID: the owner of `/proc/self` (no `unsafe` system call).
fn own_uid() -> Result<u32, HistoryError> {
    Ok(fs::metadata("/proc/self")?.uid())
}

/// Creates the folder (0700) or checks an existing one: a real folder owned by the
/// current user; group/other permissions are removed.
fn prepare_dir(dir: &Path) -> Result<(), HistoryError> {
    let uid = own_uid()?;
    match fs::symlink_metadata(dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                fs::create_dir_all(parent)?;
            }
            match DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {}
                // Created meanwhile (e.g. by a second window): check it below.
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err.into()),
            }
            prepare_dir_existing(dir, uid)
        }
        Err(err) => Err(err.into()),
        Ok(_) => prepare_dir_existing(dir, uid),
    }
}

fn prepare_dir_existing(dir: &Path, uid: u32) -> Result<(), HistoryError> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(HistoryError::Insecure(
            "the history folder is a link or not a folder",
        ));
    }
    if meta.uid() != uid {
        return Err(HistoryError::Insecure(
            "the history folder belongs to another user",
        ));
    }
    if meta.mode() & 0o777 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Creates the file (0600) or checks an existing one like [`prepare_dir`].
fn prepare_file(path: &Path) -> Result<(), HistoryError> {
    let uid = own_uid()?;
    if let Err(err) = fs::symlink_metadata(path) {
        if err.kind() != io::ErrorKind::NotFound {
            return Err(err.into());
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(path)
        {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(HistoryError::Insecure(
            "the history file is a link or not a regular file",
        ));
    }
    if meta.uid() != uid {
        return Err(HistoryError::Insecure(
            "the history file belongs to another user",
        ));
    }
    if meta.mode() & 0o777 != 0o600 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// The objects of schema version 1 (type, name). Anything else in the file, such as a
/// trigger or view added by another program, makes it count as damaged.
const SCHEMA_OBJECTS: [(&str, &str); 4] = [
    ("index", "events_last_seen"),
    ("table", "baseline"),
    ("table", "events"),
    ("table", "meta"),
];

/// Fails with [`HistoryError::Damaged`] unless the file contains exactly the objects
/// of the current schema (SQLite's internal automatic indexes aside).
fn check_schema_objects(tx: &Transaction<'_>) -> Result<(), HistoryError> {
    let mut statement = tx
        .prepare("SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_autoindex_%'")?;
    let mut found = statement
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    found.sort();
    let expected: Vec<(String, String)> = SCHEMA_OBJECTS
        .iter()
        .map(|(t, n)| ((*t).to_string(), (*n).to_string()))
        .collect();
    if found == expected {
        Ok(())
    } else {
        Err(HistoryError::Damaged)
    }
}

fn write_progress(tx: &Transaction<'_>, progress: Progress) -> Result<(), HistoryError> {
    let ended = progress
        .learning_ended
        .map(|t| t.to_string())
        .unwrap_or_default();
    for (key, value) in [
        ("history_started", progress.history_started.to_string()),
        (
            "learning_left_s",
            progress.learning_left.as_secs().to_string(),
        ),
        ("learning_ended", ended),
    ] {
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
    }
    Ok(())
}

fn read_progress(tx: &Transaction<'_>) -> Result<Progress, HistoryError> {
    let get = |key: &str| -> Result<String, HistoryError> {
        tx.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?
            .ok_or(HistoryError::Damaged)
    };
    let number = |text: String| text.parse::<i64>().map_err(|_| HistoryError::Damaged);
    let history_started = number(get("history_started")?)?;
    let learning_left = get("learning_left_s")?
        .parse::<u64>()
        .map_err(|_| HistoryError::Damaged)?;
    let ended = get("learning_ended")?;
    let learning_ended = if ended.is_empty() {
        None
    } else {
        Some(number(ended)?)
    };
    Ok(Progress {
        history_started,
        learning_left: Duration::from_secs(learning_left),
        learning_ended,
    })
}

/// Row form of an activity: kind, who, port, scope.
fn encode(activity: &Activity) -> (i64, String, i64, String) {
    match activity {
        Activity::Outgoing { program } => (1, format!("p:{program}"), 0, String::new()),
        Activity::Listener { who, port, scope } => {
            let who = match who {
                Listener::Program(program) => format!("p:{program}"),
                Listener::UnknownProgramOfUser(uid) => format!("u:{uid}"),
            };
            let scope = match scope {
                Scope::AllInterfaces => "*".to_string(),
                Scope::Address(ip) => ip.to_string(),
            };
            (2, who, i64::from(*port), scope)
        }
    }
}

fn decode(kind: i64, who: &str, port: i64, scope: &str) -> Option<Activity> {
    let program = |who: &str| {
        who.strip_prefix("p:")
            .filter(|p| !p.is_empty())
            .map(Arc::from)
    };
    match kind {
        1 => Some(Activity::Outgoing {
            program: program(who)?,
        }),
        2 => {
            let who = match who.strip_prefix("u:") {
                Some(uid) => Listener::UnknownProgramOfUser(uid.parse().ok()?),
                None => Listener::Program(program(who)?),
            };
            let scope = match scope {
                "*" => Scope::AllInterfaces,
                ip => Scope::Address(ip.parse::<IpAddr>().ok()?),
            };
            Some(Activity::Listener {
                who,
                port: u16::try_from(port).ok()?,
                scope,
            })
        }
        _ => None,
    }
}

fn read_baseline(tx: &Transaction<'_>) -> Result<Vec<(Activity, Seen)>, HistoryError> {
    // At most MAX_ENTRIES rows, each text bounded, so a hand-edited file cannot
    // exhaust memory at start.
    let max_entries = i64::try_from(MAX_ENTRIES).unwrap_or(i64::MAX);
    let mut statement = tx.prepare(
        "SELECT kind, substr(who, 1, ?1), port, substr(scope, 1, 64), first_seen, last_seen \
         FROM baseline LIMIT ?2",
    )?;
    let rows = statement.query_map([MAX_TEXT_CHARS * 4, max_entries], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
        ))
    })?;
    let mut entries = Vec::new();
    for row in rows {
        let (kind, who, port, scope, first, last) = row?;
        let activity = decode(kind, &who, port, &scope).ok_or(HistoryError::Damaged)?;
        entries.push((activity, Seen { first, last }));
    }
    Ok(entries)
}

fn write_baseline_changes(
    tx: &Transaction<'_>,
    baseline: &mut Baseline,
) -> Result<(), HistoryError> {
    let (entries, progress_changed) = baseline.take_dirty();
    for (activity, seen) in entries {
        let (kind, who, port, scope) = encode(&activity);
        tx.execute(
            "INSERT INTO baseline (kind, who, port, scope, first_seen, last_seen) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT(kind, who, port, scope) DO UPDATE SET last_seen = excluded.last_seen",
            params![kind, who, port, scope, seen.first, seen.last],
        )?;
    }
    if progress_changed {
        write_progress(tx, baseline.progress())?;
    }
    Ok(())
}
