# ADR-0008 — Local History in SQLite

**Status:** Proposed (2026-11-29)
**Date:** 2026-11-29
**Amends:** ADR-0002 (SQLite deferred until a requirement needs persistence),
ARCHITECTURE.md §5 ("nothing is written to disk"), ADR-0005 (package dependencies)
**Requirement:** FR-006 (Draft)

## Context

FR-006 needs a small local store: a baseline of network activity (hundreds to a few
thousand rows) and an event log (at most 10,000 rows), written from the collector
thread, with retention and a secure "clear" for privacy. SilentWire writes nothing to
disk today, and `deny.toml` bans eframe's own persistence (`ron`, `directories`).

The Product Owner chose SQLite (2026-11-29). The remaining questions are how to link
it, where the code lives, and how to keep the privileged helper and the monitoring
path unaffected.

| | Option | For | Against | Verdict |
|---|---|---|---|---|
| A | `rusqlite` linked to Ubuntu's `libsqlite3` (3.31.1 on 20.04) | Security fixes come with Ubuntu updates; no C code compiled in our build; small binary; the library is installed on every Ubuntu desktop | Package gains `Depends: libsqlite3-0`; behaviour depends on the distribution's SQLite version (3.31 is enough for everything used) | **Proposed** |
| B | `rusqlite` with `bundled` SQLite (C source compiled by `cc`) | Same SQLite everywhere, newest features | We ship and must update SQLite ourselves; C build in our pipeline; larger binary | Rejected |
| C | Pure-Rust store (`redb`, `sled`) or plain files | No C library | Not SQLite (Product Owner choice); weaker tooling (`sqlite3` CLI for inspection) | Rejected |

## Decision

1. **Library:** `rusqlite` (MIT) without the `bundled` feature, linked to the system
   `libsqlite3.so.0`. Building needs `libsqlite3-dev` (already installed on the
   reference machine). The `.deb` declares `libsqlite3-0 (>= 3.31.1)`. Exact crate
   versions and the transitive crates are reported for approval before they are
   added (CLAUDE.md dependency rule).
2. **Code placement:**
   - `silentwire-core::baseline`: pure logic, no new dependency. It computes program
     keys and activity keys, decides what is new, handles learning and the 60-minute
     first-seen window, and adds DET-010/DET-011 findings. Tested without a database.
   - New crate `silentwire-history`: the only crate that depends on `rusqlite`. It
     opens the file, creates and migrates the schema, loads the baseline, records
     events, applies retention and clears.
   - Only the desktop application depends on `silentwire-history`. The helper and
     the probe stay free of SQLite, and the helper still writes no files (ADR-0007).
3. **Threading:** all database work runs on the collector thread after detection,
   never on the UI thread. The baseline is kept in memory. New baseline entries and
   events are written at once (one transaction per snapshot, only when something
   changed). Last-seen updates are batched and written at most once per minute, and
   on window close.
4. **File and settings:**
   - Path: `$XDG_DATA_HOME/silentwire/history.sqlite3`, falling back to
     `$HOME/.local/share/…`, computed by hand, without the banned `directories`
     crate. Directory 0700, file 0600 (umask-independent `chmod` after creation).
   - Symlinks at the directory or file path are refused (`O_NOFOLLOW`
     semantics, checked with `symlink_metadata`), so a link cannot redirect writes.
   - Pragmas: `journal_mode=WAL`, `synchronous=NORMAL`, `secure_delete=ON`,
     `foreign_keys=ON`, a busy timeout of 1 s. The schema version is kept in
     `PRAGMA user_version`; a newer version than the application knows makes history
     unavailable (never downgraded or overwritten).
   - Every SQL statement uses bound parameters; no SQL is built from untrusted text.
5. **Failure handling:** any database error disables history for the session with a
   short, fixed explanation in the status line. Monitoring and detection never depend
   on it. The file is never deleted automatically. "Clear history" deletes all rows,
   then runs `VACUUM`.

## Consequences

- SilentWire now writes to disk: one file per user, in the user's own data directory.
  ARCHITECTURE.md §5 and README describe what is stored and how to remove it (Clear
  history, or delete the directory).
- One new runtime package dependency (`libsqlite3-0`) and about 8 new crates (exact
  list for approval). `cargo deny` checks them like all others; the ban list keeps
  `directories` and `ron`.
- NFR-003/NFR-004 are re-measured with history enabled.
- A future background mode (D10) can reuse the same store.
