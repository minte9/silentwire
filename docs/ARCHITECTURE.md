# SilentWire — Architecture

Status: MVP architecture. Decisions are recorded in `docs/adr/`.

## 1. Overview

SilentWire is a single desktop process running as the logged-in user (ADR-0001).
It is written entirely in Rust (ADR-0002) with a native egui UI (ADR-0003, proposed).

```
┌──────────────────────── silentwire (runs as the user) ────────────────────────┐
│                                                                               │
│   UI thread (eframe/egui)                 Collector thread                    │
│   ┌───────────────────────┐   snapshot    ┌─────────────────────────────┐     │
│   │ table, filters,       │ ◀──channel─── │ every 2 s:                  │     │
│   │ explanation panel     │               │  1. read socket tables      │     │
│   └───────────────────────┘               │  2. resolve processes       │     │
│                                           │  3. run detection rules     │     │
│                                           └─────────────────────────────┘     │
│                       both use: silentwire-core (library, no GUI)             │
└───────────────────────────────────────────────────────────────────────────────┘
```

## 2. Components

The repository will be a Cargo workspace:

| Crate | Type | Responsibility |
|---|---|---|
| `silentwire-core` | library | Domain model, socket collection, process resolution, filtering, detection rules. No GUI dependency. Holds most logic and tests. |
| `silentwire` | binary | egui desktop application: collector thread, UI state, rendering. |
| `silentwire-probe` | binary (development tool) | Prints the collected snapshot as text, for validating FR-001 against `ss`. Not packaged. |

### 2.1 Collector (`silentwire-core::collect`)

- Reads `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`.
- Produces one record per socket: protocol, IP version, local/remote address and port,
  state, owner UID, socket inode.
- Parsing is a pure function over file contents and is unit-tested with fixtures.
- Does not execute external commands.

### 2.2 Process resolver (`silentwire-core::process`)

- Scans `/proc/<pid>/fd/` for `socket:[<inode>]` links to map inodes to PIDs.
- Reads `/proc/<pid>/comm` for the process name.
- Permission errors are expected and yield "unknown", never a failure of the snapshot.
- Guards against PID reuse by checking the process start time (`/proc/<pid>/stat`)
  before and after reading.

### 2.3 Detection (`silentwire-core::detect`)

- Pure rules over a snapshot; each finding carries a rule ID, severity and a
  human-readable explanation. Rules are defined in FR-003 (pending approval).
- Detection never blocks or modifies traffic.

### 2.4 UI (`silentwire` binary)

- Holds the latest snapshot and filter state.
- Renders a virtualised table so cost scales with visible rows.
- Receives snapshots over a channel and requests a repaint; it never performs I/O.

## 3. Data Flow

1. The collector thread wakes every 2 seconds (ADR-0004).
2. It builds a complete snapshot (sockets + process info + findings).
3. It sends the snapshot to the UI thread and requests a repaint.
4. The UI replaces its snapshot and re-applies the active filters.

## 4. Permissions

| Data | Available unprivileged |
|---|---|
| All sockets in the current network namespace, with owner UID | Yes |
| PID / process name for the user's own processes | Yes |
| PID / process name for other users' and system processes | No → shown as unknown |
| Sockets in other network namespaces (e.g. containers) | No → not shown |

## 5. Security Design

- No elevated privileges, no `setcap`, no root (ADR-0001).
- No network access of any kind: no telemetry, updates, DNS lookups or external data
  (PRODUCT.md, D8).
- No web view, so no HTML/JavaScript injection surface. Process names and other
  strings from `/proc` are treated as untrusted and displayed as plain text only.
- No persistence in the MVP; nothing is written to disk except UI preferences if a
  future requirement adds them.
- Dependencies are minimised and checked with `cargo audit` and `cargo deny`
  (vulnerabilities and licenses).

## 6. Build and Quality Gates

- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test --workspace`
- `cargo audit`, `cargo deny check`

## 7. Not Yet Decided

- Privileged helper (ADR-0001, after MVP monitoring works).
- Persistence / SQLite (no requirement yet).
- Background mode, tray icon, notifications, autostart (D10, postponed).
