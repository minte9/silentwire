# ADR-0008 — Local History in SQLite

**Status:** Accepted (2026-11-29, D73); library linking amended to option B (2026-11-29, D74)
**Date:** 2026-11-29
**Amends:** ADR-0002 (SQLite deferred until a requirement needs persistence),
ARCHITECTURE.md §5 ("nothing is written to disk"), ADR-0005 (package dependencies)
**Requirement:** FR-006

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
| A | `rusqlite` linked to Ubuntu's `libsqlite3` (3.31.1 on 20.04) | Security fixes come with Ubuntu updates; no C code compiled in our build; small binary; the library is installed on every Ubuntu desktop | Package gains `Depends: libsqlite3-0`. **Not possible:** current `rusqlite` (0.43) needs SQLite ≥ 3.37 (`sqlite3_changes64`); Ubuntu 20.04 has 3.31.1, so linking fails (found during M10) | Accepted in D73, then replaced (D74) |
| B | `rusqlite` with `bundled` SQLite (C source compiled by `cc`) | Same SQLite everywhere (3.54.1 with rusqlite 0.43); no runtime package dependency | We ship and must update SQLite ourselves (by updating the crate); C build in our pipeline; larger binary | **Chosen (D74)** |
| D | Old `rusqlite` release that still runs on SQLite 3.31 | Keeps option A | Years-old crate without newer fixes | Rejected (D74) |
| C | Pure-Rust store (`redb`, `sled`) or plain files | No C library | Not SQLite (Product Owner choice); weaker tooling (`sqlite3` CLI for inspection) | Rejected |

## Decision

1. **Library (amended, D74):** `rusqlite` 0.43 (MIT) with the `bundled` feature:
   SQLite 3.54.1 (public domain) is compiled from the source shipped inside
   `libsqlite3-sys` 0.40 and linked statically. New crates: `rusqlite`,
   `libsqlite3-sys`, `fallible-iterator`, `fallible-streaming-iterator`, and
   build-only `cc`, `find-msvc-tools`, `shlex`, `vcpkg` (`pkg-config` was already
   present). Building now needs a C compiler. The `.deb` needs
   no SQLite package; its copyright file names SQLite. SQLite updates come with
   `libsqlite3-sys` updates (checked by `cargo deny` advisories).
2. **Code placement:**
   - `silentwire-core::baseline`: pure logic, no new dependency. It computes program
     keys and activity keys, decides what is new, handles learning and the 10-minute (D75)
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
   - Symlinks at the directory or file path are refused (`symlink_metadata` checks,
     `O_NOFOLLOW` on creation, `SQLITE_OPEN_NOFOLLOW` on open), and both must belong
     to the current user, so a link cannot redirect writes.
   - Pragmas and settings: `SQLITE_DBCONFIG_DEFENSIVE` on, `trusted_schema` off,
     `locking_mode=EXCLUSIVE` (one window at a time), `journal_mode=WAL`,
     `synchronous=NORMAL`, `secure_delete=ON`, a WAL size limit of 1 MiB, a busy
     timeout of 1 s, `quick_check` at open. The schema version is kept in
     `PRAGMA user_version` and read before anything changes the file; a newer version
     makes history unavailable and the file stays untouched. A file with other schema
     objects (triggers, views) counts as damaged.
   - Limits against growth driven by other local users (D76): at most 20,000 baseline
     entries, at most 200 new events per snapshot, 10,000 events enforced on insert.
   - Every SQL statement uses bound parameters; no SQL is built from untrusted text.
5. **Failure handling:** any database error disables history for the session with a
   short, fixed explanation in the status line. Monitoring and detection never depend
   on it. The file is never deleted automatically. "Clear history" deletes all rows,
   then runs `VACUUM`.

## Consequences

- SilentWire now writes to disk: one file per user, in the user's own data directory.
  ARCHITECTURE.md §5 and README describe what is stored and how to remove it (Clear
  history, or delete the directory).
- No new runtime package dependency; eight new crates (four of them build-only).
  `cargo deny` checks them like all others; the ban list keeps `directories` and
  `ron`.
- NFR-003/NFR-004 are re-measured with history enabled.
- A future background mode (D10) can reuse the same store.
