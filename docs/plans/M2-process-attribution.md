# M2 — Process Attribution: Implementation Plan

**Status:** Approved (2026-11-27); implemented and accepted (2026-11-27)
**Requirements:** FR-001 (process name and PID; zero, one or multiple processes per
socket; missing information explicitly unknown), NFR-001, NFR-002 (now including
process attribution), NFR-006
**Branch:** `m2-process-attribution` (from `master` after M1)

## 1. Scope

### In scope

- Map each socket to the processes that hold it, by scanning `/proc/<pid>/fd/` for
  `socket:[<inode>]` links, as the current (unprivileged) user.
- For each observable process: PID and process name (`/proc/<pid>/comm`).
- A socket held by several processes (after `fork`, pre-fork servers) is listed once,
  with all observable processes (D17).
- Explicit representation of why a socket has no process (see §3).
- Guard against PID reuse during the scan.
- Probe output and `compare-ss.sh` extended with process information.
- Re-measurement of NFR-001/NFR-002 with attribution; NFR-006 re-verified.

### Out of scope

- Command line, executable path, parent process, user of the process, cgroup or
  container identification (not required by FR-001).
- Any privileged access (ADR-0001); the privileged helper remains postponed.
- GUI (M3), filtering (M4), detection (M5).

## 2. How Attribution Works (explained for a backend engineer)

Think of it as a join between two tables:

1. **Sockets** (from M1): keyed by kernel inode.
2. **File descriptors**: for every process directory `/proc/<pid>`, each entry in
   `fd/` is a symlink; for sockets the link text is `socket:[12345]`. Reading the link
   text (`readlink`) does not open or follow it.

Building a map `inode → [processes]` from (2) and joining it to (1) gives the result.
The kernel only lets a user read the `fd/` directory of their own, non-protected
processes. On the reference machine 119 of 447 processes are readable; sockets owned
by the remaining processes stay "unknown". `ss -tunap` without `sudo` is bound by the
same rule, which makes it an exact comparison baseline.

## 3. Data Model Changes

```rust
pub struct Socket {
    // ... all M1 fields unchanged ...
    pub processes: Processes,
}

pub enum Processes {
    /// The socket has no inode (timewait minisockets, request and orphaned sockets):
    /// no process can hold it.
    NotAttributable,
    /// No readable process holds this socket. Either its processes belong to other
    /// users or are protected, or it was closed during the scan. Shown as "unknown".
    Unobserved,
    /// One or more observable processes hold the socket, sorted by PID.
    Observed(Vec<Process>),
}

pub struct Process {
    pub pid: u32,
    /// From /proc/<pid>/comm (at most 15 bytes, set by the process itself; untrusted).
    pub name: String,
}

pub struct Snapshot {
    // ... M1 fields unchanged ...
    pub process_scan: ProcessScan,
}

pub struct ProcessScan {
    pub processes: usize,     // PIDs seen in /proc
    pub readable: usize,      // fd tables read successfully
    pub inaccessible: usize,  // permission denied (other users, protected processes)
    pub vanished: usize,      // exited or PID reused during the scan
}
```

The enum makes "explicitly unknown" a compile-time obligation for every consumer, as
in M1. `ProcessScan` lets the UI explain *why* many sockets are unknown
("326 processes not readable without elevated privileges").

## 4. Algorithm

1. Read the socket tables (unchanged M1 code).
2. List numeric entries of `/proc`.
3. For each PID:
   1. Read `/proc/<pid>/stat` and extract the start time (field 22, parsed after the
      last `)` because the process name inside parentheses may contain spaces or `)`).
   2. List `/proc/<pid>/fd/` and `readlink` each entry; keep `socket:[N]` targets.
      Permission denied → count as inaccessible; not found → count as vanished.
   3. Read `/proc/<pid>/comm`.
   4. Read the start time again; if it changed, the PID was reused during the scan:
      discard this PID's results and count it as vanished.
4. Build `HashMap<inode, Vec<Process>>`, sort and de-duplicate each list by PID.
5. Attach to sockets: no inode → `NotAttributable`; inode found → `Observed`;
   otherwise `Unobserved`.

Only thread-group leaders (`/proc/<pid>`) are scanned, not `/proc/<pid>/task/*`:
threads normally share their leader's file table.

## 5. Module Structure

```
crates/silentwire-core/src/
├── process.rs        # new: pure parsers (stat start time, fd link text, comm)
│                     #      + ProcessScanner reading /proc with a configurable root
├── collect.rs        # calls the scanner and joins by inode
└── model.rs          # Processes, Process, ProcessScan
```

The scanner takes the `/proc` root as a parameter, like the M1 collector, so it can be
tested against a fixture directory tree. Pure parsing is separated from I/O.

## 6. Dependencies

None. Standard library only (`std::fs::read_dir`, `std::fs::read_link`).
No `unsafe`; `openat`-style directory handles would need `unsafe` or a new crate and
are not required given the start-time guard.

## 7. Testing Strategy

### Unit tests
- `stat` start-time parsing, including names with spaces, parentheses and `)` inside.
- fd link parsing: `socket:[123]` accepted; `pipe:[..]`, `anon_inode:..`, paths,
  malformed and overflowing values rejected.
- `comm` handling: trailing newline removed, non-UTF-8 replaced, size bounded.
- Join logic: zero, one and multiple processes per inode; duplicate PIDs collapsed;
  sorted by PID; `NotAttributable` for inode-less sockets.

### Fixture tests
A synthetic `/proc` tree (directories, `stat`, `comm`, and `fd/` symlinks whose
targets are `socket:[N]` text) covering: shared socket between two processes, an
inaccessible process (directory mode 000 — skipped automatically if tests run as
root), a vanished process, a changed start time, non-socket fds.

### Live tests
- A listener and connected pair opened by the test process are attributed to the
  test process's PID and name.
- A socket inherited by a child process (`std::process::Command` spawning a helper
  that inherits the fd) is listed once with **two** processes. *(Test code only; the
  library still executes no commands.)*
- A socket owned by a system service (for example `systemd-resolved` on
  `127.0.0.53:53`, if present) is `Unobserved`, never attributed to a wrong process;
  skipped with a message if no such socket exists.

## 8. Manual Validation

```bash
scripts/check.sh
scripts/compare-ss.sh            # now also compares process sets per socket
python3 scripts/socket-load.py --count 1000  &  silentwire-probe --bench 30   # NFR-001
python3 scripts/socket-load.py --count 10000 &  silentwire-probe --bench 30   # NFR-002
strace -f -e trace=socket,connect,sendto,sendmsg silentwire-probe --bench 30  # NFR-006
```

`compare-ss.sh` compares, for every stable socket, the set of `(name, pid)` pairs
from the probe with `users:((...))` from unprivileged `ss -tunap`. Both run with the
same permissions, so they must match exactly.

Optional, requires separate approval for a privileged command: one run of
`sudo ss -tunap` to report how many sockets have processes that SilentWire cannot
observe without privileges (informational only; never a pass criterion).

## 9. Acceptance Criteria

1. Every socket carries `Processes`; inode-less sockets are `NotAttributable`.
2. Sockets held by the user's readable processes list every such process with PID
   and name, once per socket, sorted by PID.
3. Sockets whose processes are not observable are `Unobserved` and displayed as
   unknown; no socket is attributed to a wrong process (fixture and live tests).
4. A socket shared by multiple processes appears once with all observable processes
   (live test).
5. `compare-ss.sh` shows no differences in process sets against unprivileged
   `ss -tunap` for stable sockets in 3 rounds.
6. PID reuse during a scan does not produce wrong attribution (fixture test).
7. NFR-001 and NFR-002 pass with attribution enabled; NFR-006 passes.
8. Process names are escaped in probe output, including control and invisible
   characters.
9. All mandatory checks pass and the Definition of Done is met.

## 10. Security Considerations

- **Unprivileged only:** permission errors are expected and counted, never retried
  with elevation.
- **Untrusted process names:** `comm` is set by the process itself (`prctl`); it is
  never interpreted, is size-bounded, and is escaped by every display layer.
- **No link following:** `readlink` reads the link text only; no fd is opened.
- **PID reuse / TOCTOU:** start-time check before and after reading a process.
  Residual risk: a process could pass a socket to another process between the socket
  table read and the fd scan; attribution reflects the scan moment.
- **Resource use:** cost grows with the number of processes and open fds of the
  user's processes. Bounded per entry (link and file sizes); a process with a very
  large number of fds increases scan time (measured in NFR-002 with a 10,000-socket
  process).
- **No network, no commands:** unchanged (NFR-006 re-verified).

## 11. Known Limitations

- Processes of other users and protected (non-dumpable) processes of the current user
  (e.g. `gnome-keyring-daemon`, `ssh-agent`) are not observable without privileges.
- Threads that have unshared their file table are not scanned (rare).
- A process that receives a socket after the scan, or exits during it, is not shown
  until the next snapshot.
- Process names are the 15-byte kernel `comm`, which may be truncated or chosen by the
  process to look like another program.
- `Observed` lists the observable holders only; unobservable holders (other users,
  protected processes, descriptors in transit) are not shown, and a process that
  `exec`s between the link scan and the name read is shown with its new name.
- Socket inode numbers are not guaranteed unique by the kernel (32-bit counter that
  can wrap); in rare cases a TCP/UDP socket could share an inode with another socket
  (e.g. a Unix socket) held by an observable process and be attributed to it. `ss`
  uses the same matching.
- A process of the current user holding very many descriptors increases scan time
  proportionally (no per-process budget).

## 12. Implementation Notes and Deviations

- `Collector::with_paths` now takes the `/proc` root (tables under `<root>/net`)
  instead of the `/proc/net` directory; fixtures moved to `tests/fixtures/proc/`.
- The scanner reads `/proc` through a small `ProcFs` trait so that permission errors,
  exiting processes and PID reuse are unit-tested with a simulated file system.
- The descriptor list is read before the first start-time read, so the ~320
  inaccessible processes fail without reading `stat`. All data used is still read
  between the two start-time reads.
- **Parallel scan (deviation from the approved sequential design; Product Owner
  decision requested).** The scan is dominated by one `readlink` per open descriptor
  of every readable process (4,400–5,500 on the reference desktop, varying with
  running applications). Up to 4 threads take processes from a shared queue
  (`std::thread::scope`, std only). If a thread cannot be created, the scan continues
  on fewer threads, always including the calling thread.
- **Measurements** (reference machine, governor `powersave`, mains power, 1,000 added
  sockets, `--bench 30` / `--bench 60`):

  | Run | Threads | Median | p95 | CPU per snapshot | Load (1 min) |
  |---|---|---|---|---|---|
  | Sequential version, before optimisation | 1 | 21.5–22.0 ms | 22.2–23.5 ms | — | 1.6–2.4 |
  | Comparison run (`taskset`) | 1 | 21.0–21.8 ms | — | 21.3–23.1 ms | 1.6 |
  | Comparison run (`taskset`) | 4 | 11.7 ms | — | 22.6–22.8 ms | 1.6 |
  | 4 threads, busier desktop | 4 | 19.9–21.4 ms | 20.8–35.0 ms | — | 2.0–2.7 |
  | Final formal run (3×) | 4 | 17.0–17.4 ms | 19.7–24.0 ms | 32.6–35.2 ms | 2.0 |
  | Final formal run, 10,000 sockets (3×) | 4 | 83.8–90.9 ms | 102.9–117.9 ms | 102.6–103.5 ms | 2.0 |
  | `ss -tunap` reference (C, same algorithm) | 1 | 20 ms (single run) | — | ~10 ms | 1.6 |

  Threads roughly halve latency at the same CPU cost. NFR-001 passes in the final
  formal run but was borderline (19.9–21.4 ms median) at higher desktop load: the
  cost scales with the user's open descriptors, not only with sockets.
- **Consequence for M3 (NFR-003):** attribution costs roughly 22–35 ms of CPU per
  snapshot, i.e. about 1.1–1.8% of one core at a 2 s interval, out of the 2% budget
  for the whole application.
- **Review fixes:** an unreadable `/proc` root or a failed worker is reported in
  `ProcessScan::failure` and counted by `has_failures()`; an unparseable `stat` and
  non-"gone" `readlink` errors make a process inaccessible; each socket is recorded
  once per process; the join no longer consumes the map; process names escape `/`.
- Edge cases (inaccessible, vanished, PID reuse, read ordering, error classification)
  are tested with the simulated file system instead of on-disk fixtures (a mode-000
  directory cannot be committed); the on-disk fixture tree covers the normal and
  shared-socket cases.
- `compare-ss.sh` now uses `ss -tunaep` and compares process sets per socket.

## 13. Decisions

Plan approved on 2026-11-27 (`docs/DECISIONS.md` D28): process fields are PID and
`comm` name only. The optional `sudo ss -tunap` comparison was not approved and is
skipped; no privileged command is run.

After implementation (D29–D34, delegated by the Product Owner to Claude Code's
recommendation): the parallel scan is kept; NFR-001 target unchanged with the
descriptor count recorded per measurement; FR-001 validation uses unprivileged
`ss -tunap` as pass criterion; FR-001 known limitations extended; inode-reuse risk
documented only (revisit in M5); M2 accepted and merged.
