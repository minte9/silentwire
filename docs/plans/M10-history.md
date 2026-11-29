# M10 — Local History and First-Seen Detection: Implementation Plan

**Status:** Implemented and accepted (2026-11-29, D77). Approved (2026-11-29, D73, all recommendations in §9); amended D74–D76
**Requirements:** FR-006 (approved, D73); PRODUCT.md §7 scope change (D73)
**Architecture:** ADR-0008 (Accepted, D73; amended D74): `rusqlite` with bundled
SQLite, new crate `silentwire-history`, pure baseline logic in
`silentwire-core::baseline`
**Branch:** `m10-history` (from `master` after M9)

## 1. Why

Today SilentWire only judges each 2-second snapshot on its own. It cannot say "this
program never used the network before", and a flag disappears together with its
connection. M10 adds the two things a single snapshot cannot provide: a memory of
what is normal (baseline), and a record of what was flagged (event log).

## 2. Scope

### In scope

- `silentwire-core/src/baseline.rs`: program keys (path normalisation), activity keys,
  learning state, DET-010/DET-011 decisions and findings. Pure, no I/O.
- New crate `crates/silentwire-history`: open/create/migrate, load baseline, record
  events, retention, clear, failure reporting.
- Desktop app:
  - collector thread: baseline + history after detection;
  - History view (button in the top bar opens a panel);
  - "Clear history…" with confirmation;
  - status line: learning / on / off / unavailable;
  - `--no-history` option.
- `Rule::Det010`, `Rule::Det011`; `deny.toml` unchanged except what the new crates
  need (none expected: their licences are already allowed).
- Packaging: copyright file names the embedded SQLite (D74; no package dependency),
  version 0.4.0.
- Documentation: ARCHITECTURE (§2 new modules, §5 security and privacy, §7), README
  (what is stored, how to remove it), ROADMAP, ADR-0002 note, PRODUCT §7.
- NFR-003/NFR-004 re-measurement with history on (one run each, as D49).

### Out of scope

Everything listed in FR-006 "Out of Scope": destination history, user lists, export,
notifications, background mode, encryption.

## 3. What the User Will See

Top bar: a new `History` button next to the filters. The status line shows one of:

```
History: learning, 7 min left     (first 10 minutes after creating or clearing)
History: on (1284 events)
History: off (--no-history)
History: unavailable: the history file is used by another SilentWire window
```

After learning, an unknown program connects out:

```
FLAG  PROCESS        REMOTE              ...
Info  x (1234)       203.0.113.5:443
      hover: DET-010 (Info): Program `/opt/x/x` (process `x`, PID 1234) is using the
             network for the first time since history started on 2026-11-29.
```

History panel (newest first, at most 1,000 rows; `Clear history…` button at the top):

```
FIRST SEEN        LAST SEEN         SEVERITY  RULE     EXPLANATION
11-29 18:42:10    11-29 18:42:16    Warning   DET-006  Process `bash` (PID 4242) uses its network ...
11-29 18:40:02    11-29 18:51:30    Info      DET-010  Program `/opt/x/x` (process `x`, PID 1234) ...
```

## 4. Design

### 4.1 Baseline logic (`silentwire-core::baseline`, as implemented)

```rust
pub enum Activity {
    Outgoing { program: Arc<str> },
    Listener { who: Listener, port: u16, scope: Scope },
}
pub enum Listener { Program(Arc<str>), UnknownProgramOfUser(u32) }
pub enum Scope { AllInterfaces, Address(IpAddr) }
pub struct Seen { pub first: i64, pub last: i64 }            // Unix seconds
pub struct Progress { history_started: i64, learning_left: Duration, learning_ended: Option<i64> }

impl Baseline {
    pub fn new(entries, progress) -> Self;
    /// Adds DET-010/DET-011 findings and returns what changed.
    pub fn observe(&mut self, snapshot: &mut Snapshot, now: i64, elapsed: Duration) -> Changes;
    pub fn take_dirty(&mut self) -> (Vec<(Activity, Seen)>, bool);   // for the store
    pub fn expire(&mut self, now: i64);                               // 90-day retention
}
pub fn program_key(exe: &Executable) -> Option<Arc<str>>;  // normalises /snap/<n>/<rev>/
```

- "Outgoing" reuses `detect::is_incoming` (D50), so DET-010 and DET-004 agree.
- Learning time counts only while snapshots are taken (`elapsed` since the previous
  snapshot, capped at 10 s so sleep or suspend does not count). Activity first seen
  in the snapshot that ends learning counts as learned.
- First-seen findings are re-derived on every snapshot from `first` (within 10
  minutes, D75), so they disappear on their own like other findings.
- At most 20,000 entries (D76); when full, new activity is flagged but not stored.

### 4.2 Store (`silentwire-history`, as implemented)

Schema version 1: tables `meta` (history_started, learning_left_s, learning_ended),
`baseline` (kind, who, port, scope, first_seen, last_seen; WITHOUT ROWID) and `events`
(id, first_seen, last_seen, rule, severity, explanation), index `events_last_seen`.

```rust
pub fn default_path() -> Result<PathBuf, HistoryError>;   // XDG_DATA_HOME, then HOME
impl History {
    pub fn open(path: &Path, now: i64, learning: Duration) -> Result<(History, Baseline), HistoryError>;
    pub fn record(&mut self, baseline: &mut Baseline, snapshot: &Snapshot, changes: Changes, now: i64)
        -> Result<bool, HistoryError>;                    // true: event rows changed
    pub fn flush(&mut self, baseline: &mut Baseline, now: i64) -> Result<(), HistoryError>;
    pub fn recent_events(&self, limit: usize) -> Result<Vec<Event>, HistoryError>;
    pub fn clear(&mut self, now: i64, learning: Duration) -> Result<Baseline, HistoryError>;
}
```

- Event tracking: the (rule, explanation) pairs of the previous snapshot are kept in
  memory with their row ids. New pairs are inserted at once (at most 200 per
  snapshot, then trimmed to 10,000 in the same transaction, D76); changed last-seen
  times are written in the next transaction (at most once a minute unless something
  is new); vanished pairs keep their final last-seen time. Retention runs at open and
  hourly.
- `HistoryError` maps to short, fixed messages (no paths or SQL in the UI).

### 4.3 Desktop app

- The worker owns `Option<History>` and `Baseline`. After `detect`, it calls
  `baseline.observe`, then `history.record`. Any error sets history to unavailable
  for the session (the status shows why) and drops the store. Monitoring continues.
- The recorder is created on the collector thread (the file is never opened on the
  UI thread). The UI receives the history status and the newest 1,000 events as
  display rows with each snapshot; the rows are rebuilt only when stored event rows
  changed (inserts, last-seen writes about once a minute while events are open,
  retention), whether or not the panel is open. Requests (open panel,
  clear) go to the worker through the existing channel.
- "Clear history…" shows a confirmation dialog: "Delete all history and restart
  learning? This cannot be undone."

## 5. Dependencies (approved, D73; amended D74)

- `rusqlite` 0.43.0 with `bundled` (SQLite 3.54.1 compiled in, D74, because current
  `rusqlite` needs SQLite ≥ 3.37 and Ubuntu 20.04 has 3.31.1).
- New crates: `rusqlite`, `libsqlite3-sys` 0.40.0, `fallible-iterator` 0.3.0,
  `fallible-streaming-iterator` 0.1.9; build-only `cc` 1.12.0, `find-msvc-tools`
  0.1.16, `shlex` 2.0.1, `vcpkg` 0.2.15 (`pkg-config` was already present). All MIT
  or MIT/Apache-2.0.
- No system package needed at build or run time.

## 6. Testing Strategy

- `baseline.rs` unit tests:
  - program key normalisation: snap revisions, ` (deleted)`, unknown path → none;
  - learning: no findings, entries added, time counted only while running, capped gaps;
  - DET-010: new outgoing → Info; seen before → none; incoming, loopback or unknown
    process → none; finding disappears 10 minutes after first seen;
  - DET-011: new non-loopback listener → Info; same program/port/scope → none; a new
    scope or port → finding; unobserved listener keyed by owner UID;
  - explanations escape hostile names and paths.
- `silentwire-history` tests (temporary directories):
  - create: modes 0700/0600, schema version;
  - reopen keeps baseline, learning time and events;
  - events: appear, continue, reappear (new row); batched `last_seen`;
  - retention: 30 days, 10,000 cap, 90-day baseline expiry;
  - clear empties everything and `VACUUM`s (cleared text not found in the file bytes);
  - failures: read-only directory, symlinked file or directory refused, newer
    `user_version`, damaged file, locked by a second connection. Each gives the
    right error and leaves the file untouched.
- App tests:
  - worker continues with history unavailable;
  - `--no-history` creates no file;
  - status line texts.
- NFR-006 still holds (strace: no AF_INET sockets).
- Live check on the reference machine:
  1. Start with an empty history; it shows learning.
  2. Set the learning time to 1 minute for the test via the environment variable
     `SILENTWIRE_LEARNING_SECS=60`, test builds and debug only; it is ignored in
     release builds.
  3. After learning, `python3 -m http.server 8765 --bind 0.0.0.0`: expect DET-011,
     DET-003, and the event in the History panel. Stop it, start it again: no new
     DET-011.
  4. Clear history, then confirm the file contents are gone (`sqlite3` row counts 0).
- `scripts/check.sh`, then the package build and dependency coverage check.

## 7. Performance

NFR-003 (CPU) and NFR-004 (memory) are re-measured with history enabled, one 300 s
run each (as D49). Expected cost: a hash lookup per (socket, process) pair per
snapshot. Writes happen only on change, plus one small transaction per minute. The
NFR-001/002 probe measurements do not change (the probe has no history).

### 7.1 Results (2026-11-29, release build, window visible, history in a scratch folder)

| NFR | Target | Result | Verdict |
|---|---|---|---|
| NFR-003 CPU, 500 added sockets, history on | ≤ 10% (goal ≤ 5%) | 8.44% (first complete run) | Pass |
| NFR-003 A/B check, same conditions, back to back | — | 4.88% with `--no-history`, 4.60% with history | No measurable cost of history |
| NFR-004 peak memory, 1,000 added sockets, history on | ≤ 150 MB (goal ≤ 100 MB) | 74.8 MB (M5: 70.3 MB) | Pass (goal met) |

The first NFR-003 attempt ended early because the window was closed during the run
(clean exit, file closed normally); it was repeated. The 8.44% run is higher than M5
(3.03%) and the A/B runs; the A/B comparison shows the difference is not caused by
history (likely desktop activity during that run). Peak memory with history on is
+1.1 MB in the A/B pair. The history file stayed at 4–20 KB plus a WAL of about
130 KB while running.

## 8. Acceptance Criteria

- All FR-006 acceptance criteria are shown by the tests and the live check (§6).
- Existing behaviour is unchanged with `--no-history`.
- Definition of Done (DEVELOPMENT.md §1); architecture, code and security reviews;
  critical and high findings fixed.

## 9. Decisions Requiring Approval

1. **Scope:** move "local history of findings and a baseline of activity" into
   product scope (PRODUCT.md §7); full connection history stays out.
2. **FR-006** as drafted, including the retention values (30 days / 10,000 events,
   90 days for the baseline) and the 60-minute learning period and finding window (both shortened to 10 minutes, D75).
3. **ADR-0008:** `rusqlite` with the system SQLite (option A), new crate
   `silentwire-history`, file location and modes.
4. **Install the crates** in §5. The exact versions are confirmed when they are
   fetched, and I stop if the list differs materially.
5. **DET-010/DET-011 at Info** (recommended: "new" is common right after installing
   software; Warning would cry wolf).
6. **`SILENTWIRE_LEARNING_SECS`** debug-only override for the live check (recommended).
7. **NFR-003/004 re-measurement**, one run each (recommended).
8. **Package** version 0.4.0 (no `libsqlite3-0` dependency after D74).
