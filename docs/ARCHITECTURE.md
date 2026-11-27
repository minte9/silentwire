# SilentWire — Architecture

Status: MVP architecture. Decisions are recorded in `docs/adr/`.

## 1. Overview

SilentWire is a single desktop process running as the logged-in user (ADR-0001).
It is written entirely in Rust (ADR-0002) with a native egui UI (ADR-0003, accepted
after the Ubuntu 20.04 compatibility spike).

```
┌──────────────────────── silentwire (runs as the user) ────────────────────────┐
│                                                                               │
│   UI thread (eframe/egui)                 Collector thread                    │
│   ┌───────────────────────┐   snapshot    ┌─────────────────────────────┐     │
│   │ table, filters,       │ ◀──channel─── │ every 2 s:                  │     │
│   │ explanation panel     │               │  1. read socket tables      │     │
│   └───────────────────────┘               │  2. resolve owners/processes│     │
│                                           │  3. run detection rules     │     │
│                                           └─────────────────────────────┘     │
│                       both use: silentwire-core (library, no GUI)             │
└───────────────────────────────────────────────────────────────────────────────┘
```

## 2. Components

The repository will be a Cargo workspace:

| Crate | Type | Responsibility |
|---|---|---|
| `silentwire-core` | library | Domain model, socket collection, owner and process resolution, filtering, detection rules. No GUI dependency. Holds most logic and tests. |
| `silentwire` | binary | egui desktop application: collector thread, UI state, rendering. |
| `silentwire-probe` | binary (development tool) | Prints the collected snapshot as text for validating FR-001 against `ss`, and measures snapshot duration (`--bench`). Not packaged. |

Development scripts live in `scripts/` (`check.sh`, `compare-ss.sh`, `socket-load.py`,
`measure-process.sh`); see `docs/DEVELOPMENT.md`.

### 2.1 Collector (`silentwire-core::collect`)

Public API: `Collector::new()` and `Collector::snapshot() -> Snapshot`. A collector is
reused across snapshots so the username cache persists.

- Reads `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`.
- Produces one record per socket: protocol, IP version, local/remote address and port,
  state, owner UID, socket inode.
- Parsing is a pure function over file contents and is unit-tested with fixtures.
- Does not execute external commands.
- Each table is read with a 64 MiB limit; a larger table is reported as truncated
  and its leading sockets are still returned. A missing IPv6 table is reported as
  absent (IPv6 disabled); a missing IPv4 table or any other read failure is reported as
  failed. Other tables are still returned. Malformed lines are skipped and counted.
- Records with the same protocol, family and inode are listed once (the kernel can
  emit a socket twice while the table changes during reading).

### 2.2 Owner resolver (`silentwire-core::owner`)

- The socket owner UID comes directly from `/proc/net/*`. Kernel timewait minisockets
  (TIME_WAIT and orphaned FIN-WAIT-2 sockets, recognised by their 12-field line) have
  no owner (the kernel reports UID 0) and are marked unknown.
- Usernames are resolved from `/etc/passwd` only (ADR-0006). If a UID is not listed
  there, the numeric UID is displayed in place of the username.
- A socket inode of 0 means the socket cannot be attributed to a process; it is never
  used as a lookup key (M2).

### 2.3 Process resolver (`silentwire-core::process`)

- Scans `/proc/<pid>/fd/` for `socket:[<inode>]` links to map inodes to PIDs.
- Reads `/proc/<pid>/comm` for the process name.
- A socket can be held by zero, one or several processes; the socket record carries
  the list of all observable processes and is never duplicated.
- Permission errors are expected and yield "unknown", never a failure of the snapshot.
- Guards against PID reuse by checking the process start time (`/proc/<pid>/stat`)
  before and after reading links and name; the descriptor list is read first so that
  inaccessible processes fail cheaply.
- Each socket carries `Processes`: `NotAttributable` (no inode), `Unobserved` (shown
  as unknown) or `Observed` (PID and name, sorted by PID). The snapshot reports scan
  statistics (`ProcessScan`: found, readable, inaccessible, vanished).
- The scan costs one `readlink` per open descriptor of every readable process (about
  4,400–5,500 on the reference desktop). Up to 4 threads take processes from a shared
  queue (standard library only; accepted, D29). It halves latency at unchanged CPU cost.
  An unreadable `/proc` or a failed worker is reported in `ProcessScan::failure`.
- Socket tables are read from `<proc_root>/net`; `Collector::with_paths` takes the
  `/proc` root so the whole pipeline can be tested against a fixture tree.

### 2.4 Detection (`silentwire-core::detect`)

- Pure rules over a snapshot; each finding carries a rule ID, severity and a
  human-readable explanation. Rules are defined in FR-003 (pending approval).
- Detection never blocks or modifies traffic.

### 2.5 UI (`silentwire` binary)

- Holds the latest snapshot and filter state.
- Renders a virtualised table so cost scales with visible rows.
- Receives snapshots over a channel and requests a repaint; it never performs I/O.

## 3. Data Flow

1. The collector thread wakes every 2 seconds (ADR-0004).
2. It builds a complete snapshot (sockets + owners + process info + findings).
3. It sends the snapshot to the UI thread and requests a repaint.
4. The UI replaces its snapshot and re-applies the active filters.

## 4. Permissions

| Data | Available unprivileged |
|---|---|
| All sockets in the current network namespace, with owner UID | Yes |
| Owner username (`/etc/passwd`) | Yes |
| PID / process name for the user's own processes | Yes |
| PID / process name for other users' and system processes | No → shown as unknown |
| Sockets in other network namespaces (e.g. containers) | No → not shown |

## 5. Security Design

- No elevated privileges, no `setcap`, no root (ADR-0001).
- No network access of any kind: no telemetry, updates, DNS lookups or external data
  (PRODUCT.md §7, `docs/DECISIONS.md` D8).
- No web view, so no HTML/JavaScript injection surface. Process names and other
  strings from `/proc` are treated as untrusted and displayed as plain text only.
- No persistence in the MVP; nothing is written to disk except UI preferences if a
  future requirement adds them.
- Dependencies are minimised and checked with `cargo deny` (vulnerabilities, licenses,
  sources).

## 6. Build and Quality Gates

Defined in `docs/DEVELOPMENT.md` §2 and run by `scripts/check.sh`. All SilentWire
crates use `#![forbid(unsafe_code)]`.

## 7. Not Yet Decided

- Privileged helper (ADR-0001, after MVP monitoring works).
- Persistence / SQLite (no requirement yet).
- Background mode, tray icon, notifications, autostart (D10, postponed).
