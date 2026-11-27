# M3 — Desktop UI: Implementation Plan

**Status:** Approved (2026-11-27; decisions delegated to Claude Code's recommendations, D35–D40); implemented and accepted (2026-11-27, D42)
**Requirements:** FR-001 (display, 2-second automatic refresh, responsive UI, runs
without root) — **M3 completes FR-001**; NFR-003, NFR-004, NFR-005, NFR-006
**Branch:** `m3-desktop-ui` (from `master` after M2)

## 1. Scope

### In scope

- A desktop application `silentwire` (egui/eframe, ADR-0003) showing one window with
  the connection table and a status line.
- A background collector thread taking a snapshot immediately at start and then every
  2 seconds (fixed, D7), never blocking the UI thread.
- Display of every FR-001 field, with explicit unknown values and short explanations.
- Frame-time statistics for NFR-005 (`SILENTWIRE_FRAME_STATS=1`).
- `scripts/measure-process.sh` for NFR-003/NFR-004.
- Moving the text-escaping functions from the probe into `silentwire-core` so that the
  probe and the desktop application escape untrusted names identically.

### Out of scope

- Sorting by column and filtering (FR-002, M4), detection (FR-003, M5).
- Tray icon, background mode, notifications, autostart (D10).
- Packaging, desktop menu entry, icon (M6).
- Any privileged operation; formal Wayland testing (D18).

## 2. What the User Will See

```
┌ SilentWire ───────────────────────────────────────────────────────────────────┐
│ PROTOCOL  STATE      LOCAL ADDRESS        REMOTE ADDRESS          USER            PROCESS          │
│ tcp       ESTAB      192.0.2.10:44321     198.51.100.7:443        alice (1000)    firefox (2345)   │
│ tcp       LISTEN     127.0.0.53:53        —                       systemd-resolve (101)  unknown ⓘ │
│ tcp       TIME-WAIT  192.0.2.10:51000     198.51.100.7:443        unknown ⓘ       none ⓘ          │
│ udp       UNCONN     0.0.0.0:5353         —                       alice (1000)    chrome (9475), chrome (9480) │
│ ...                                                                                              │
├───────────────────────────────────────────────────────────────────────────────┤
│ 111 connections · updated 17:05:02 · processes: 125 of 450 readable; sockets of the │
│ other 325 (other users or protected processes) show "unknown"                 │
└───────────────────────────────────────────────────────────────────────────────┘
```

(Illustration only; ⓘ marks a hover explanation, not a symbol rendered in the UI —
see §7.)

- **USER:** `name (uid)`; only the UID if the name is not in `/etc/passwd` (ADR-0006);
  `unknown` for timewait sockets, with a hover explanation.
- **PROCESS:** `name (pid)` for each observable process; `unknown` with an explanation
  ("held by a process of another user or a protected process"); `none` for sockets no
  process can hold ("closing connection kept by the kernel").
- **Row order:** stable between refreshes — by protocol, then local address, then
  remote address — so rows do not jump every 2 seconds. (A presentation choice, not
  user-controlled sorting; user sorting belongs to M4 if wanted.)
- **Status line:** connection count, time of the last update, process scan summary,
  and a clearly marked warning if the snapshot is incomplete (failed or truncated
  table, failed process scan) or if the collector stopped.
- Closing the window exits the application and stops the collector thread.

## 3. Architecture (explained for a backend engineer)

```
 UI thread (eframe)                          Collector thread
 ┌───────────────────────────┐   latest     ┌──────────────────────────────┐
 │ each frame: take latest   │◀─ prepared ──│ loop: Collector::snapshot(), │
 │ prepared rows, draw       │   rows slot  │ convert to rows, publish,    │
 │ virtualised table and     │              │ request repaint, wait until  │
 │ status line               │── stop ─────▶│ 2 s after previous start     │
 └───────────────────────────┘              └──────────────────────────────┘
```

- The **latest-snapshot slot** is a mutex holding the newest snapshot (like a cache
  key that is overwritten, not a queue). If the UI falls behind, it simply shows the
  newest data; nothing accumulates.
- The collector thread **wakes the UI** (`request_repaint`) after publishing. In
  addition the UI repaints once per second for "updated N s ago" (see §12).
- **Row conversion** (snapshot → display strings, ordering, escaping) is a pure
  function in a `view` module, run on the collector thread once per snapshot (see
  §12). It is unit-tested without a window.
- **Shutdown:** the collector waits on a stop channel with a timeout instead of
  sleeping, so it exits immediately when the window closes.
- If the collector thread ever ends unexpectedly, the UI shows "Monitoring stopped"
  instead of stale data presented as current.

### Crate layout

```
crates/silentwire/                 # new: desktop application (binary)
├── Cargo.toml                     # eframe, egui_extras (GUI dependencies only here)
└── src/
    ├── main.rs                    # window setup
    ├── app.rs                     # egui App: table and status line
    ├── worker.rs                  # collector thread, latest-snapshot slot, stop signal
    ├── view.rs                    # pure: Snapshot → rows and status text
    └── frame_stats.rs             # NFR-005 statistics (SILENTWIRE_FRAME_STATS=1)
crates/silentwire-core/src/text.rs # moved from the probe: escaping of untrusted text
```

`silentwire-core` and `silentwire-probe` keep zero GUI dependencies.

## 4. Dependencies (approval required)

| Crate | Version | Purpose |
|---|---|---|
| `eframe` | 0.37 (pinned in `Cargo.lock`) | Window, event loop, OpenGL rendering |
| `egui_extras` | 0.37 | Virtualised table (`TableBuilder`) |

Features (validated in the spike): `glow`, `x11`, `default_fonts`.

### Decision A — accessibility support (screen readers)

| | A1. Without accessibility (recommended) | A2. With accessibility (`accesskit`) |
|---|---|---|
| Crates in the GUI tree | 109 | 193 |
| `cargo deny` advisories | pass | **fail**: `zvariant`, `zbus_names` unmaintained (RUSTSEC-2026-0370, no fixed version); needs a documented exception |
| Extra code paths | none | D-Bus session-bus connection; Wayland libraries loaded at run time |
| Screen-reader support | no | yes |
| System packages needed | none | none |

Accessibility is not in the current requirements. A1 is smaller, has no unmaintained
dependencies and no D-Bus connection; it can be revisited when the advisory is
resolved or if accessibility becomes a requirement.

### Decision B — font licences

egui always bundles its default fonts (`epaint_default_fonts`), licensed
`(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`. Both font licences allow
redistribution with other software, including MIT-licensed software, provided the
font licence texts are shipped (relevant for M6 packaging). Proposed: a `deny.toml`
**exception limited to `epaint_default_fonts`** for `OFL-1.1` and `Ubuntu-font-1.0`;
the global allow list stays unchanged.

## 5. Items Carried Over from the Spike (ADR-0003)

1. **eframe 0.37 API:** `App::ui`, `Panel`, `on_exit` with GL context — handled in code.
2. **Mesa's user lookup:** the OpenGL driver calls `getpwuid_r` (NSS) to find its shader
   cache when `XDG_CACHE_HOME` is unset. Setting the variable from Rust requires
   `unsafe` in Rust 2024 (`std::env::set_var`), which the project forbids. Proposed:
   document as a known limitation now (no network traffic unless the machine uses
   in-process LDAP NSS modules) and reconsider in M6, where a launcher could set it.
3. **Missing symbol glyphs:** the UI uses words only (`unknown`, `none`, `Warning:`),
   no symbols such as ⚠.

## 6. NFR-003 Risk (originally idle CPU ≤ 2% of one core; revised by D41 to ≤ 10% with the window visible)

Process attribution alone measured 22–35 ms of CPU per snapshot in M2, i.e.
**1.1–1.8% of one core** at a 2-second interval; the UI adds its own cost (the spike
idled at 0.73% with a forced 1 Hz repaint). The design minimises UI cost (repaint
only on new data or input; rows built once per snapshot). NFR-003 is measured early
in M3 with `measure-process.sh`. **If it fails, I will stop and present options with
measurements** — I will not change the target, the refresh interval or the
attribution behaviour on my own.

## 7. Testing Strategy

- **Unit tests (`view.rs`):** USER and PROCESS formatting for every case (name and UID,
  UID only, unknown; observed one/many, unobserved, not attributable), stable ordering,
  escaping of control/invisible characters in names, status text for complete,
  incomplete (failed/truncated/process-scan failure) and stopped states.
- **Unit tests (`worker.rs`):** with a fake snapshot source and a short interval:
  first snapshot published immediately, periodic publishing, latest-wins slot,
  prompt stop, stopped state reported. Production uses the fixed 2-second interval.
- **Unit tests (`frame_stats.rs`):** sample window (frames within 500 ms after a
  snapshot is applied) and nearest-rank statistics.
- **Core:** the moved escaping tests stay in `silentwire-core`; probe output unchanged.
- No GUI-rendering test framework (would be another dependency); rendering is checked
  manually and through the NFR measurements.

## 8. Manual Validation

```bash
scripts/check.sh
cargo run --release -p silentwire                    # start the application
```

1. Compare 10 rows with `silentwire-probe` and `ss -tunap` (all columns).
2. Open and close a connection (e.g. `curl https://example.org` — this runs curl, not
   SilentWire) and confirm it appears/disappears within about 2 seconds.
3. Confirm the status line and hover explanations for unknown/none values.
4. NFR-003: 500 added sockets, window open, no input, `measure-process.sh <pid> 300`.
5. NFR-004: 1,000 added sockets, `VmHWM` after 300 s.
6. NFR-005: 5,000 added sockets, window maximised on the 1920×1080 display,
   `SILENTWIRE_FRAME_STATS=1`, 60 refreshes.
7. NFR-006: `strace -f -e trace=socket,connect,sendto,sendmsg` for a 300 s run, plus
   `ss -tunap | grep silentwire`.
8. Screenshot for the Product Owner.

## 9. Acceptance Criteria

1. The window shows every socket of the snapshot with protocol, state, local and
   remote address, user (name and UID, UID only, or unknown) and processes (name and
   PID for each, unknown, or none), with explanations for unknown/none.
2. The list refreshes automatically every 2 seconds; the first snapshot appears
   without waiting.
3. The UI never blocks on collection (collection only on the collector thread).
4. Incomplete snapshots and a stopped collector are shown explicitly.
5. Untrusted names are displayed escaped with the shared core function (GUI variant
   keeps inner spaces, see §12).
6. The application runs as a normal user; NFR-003, NFR-004, NFR-005 and NFR-006
   pass with the documented methods.
7. All mandatory checks pass, including `cargo deny` with the approved exceptions.
8. The Definition of Done is met. **FR-001 is then fully implemented.**

## 10. Security Considerations

- No web view; egui labels render plain text. Names are still escaped against
  control and invisible characters (shared core function).
- No network access (NFR-006 verified with `strace` on the running application).
- No `unsafe` in SilentWire code; GUI dependencies are confined to the application
  crate and checked by `cargo deny` (licences, advisories, sources, network-crate bans).
- The process runs with the user's privileges only; it reads, never writes, system
  state.
- Mesa NSS lookup: see §5.2.

## 11. Known Limitations (expected)

- No sorting by column, no filtering (M4), no detection (M5).
- No tray, background mode or notifications (D10); closing the window stops monitoring.
- Tested in GNOME on X11 only (D18).
- Without accessibility support if decision A1 is chosen.
- Mesa's NSS lookup (§5.2).

## 12. Implementation Notes and Deviations (after review)

- **Status line:** shows "updated N s ago" instead of a clock time. Local clock time
  would need time-zone handling (a new dependency or `unsafe`); the relative age gives
  the same information. The UI repaints at least once per second for it, which also
  makes a stalled collector visible within about a second (instead of up to 10 s).
- **Row conversion on the collector thread:** the worker publishes display-ready rows
  instead of raw snapshots, so the UI thread never converts thousands of rows.
- **Process names in the GUI** keep spaces (e.g. "Isolated Web Co") but escape
  control, invisible and direction-changing characters and commas. At most 3
  processes are shown per cell ("and N more"); the hover lists up to 20 as
  "PID n: name" so the PID is unambiguous.
- **NFR-005 frame time** is eframe's per-frame CPU time (UI and rendering, reported
  one frame late), per the NFR-005 method; statistics are reported and reset per block
  of 60 refreshes, the first refresh is excluded as warm-up.
- **Closing the window** waits for a snapshot already in progress (normally tens of
  milliseconds) before exiting.
- **`deny.toml`** additionally bans GUI crates excluded by D36/D37/D18 (URL opening,
  clipboard, D-Bus, Wayland, persistence), so a feature change cannot pull them in.

### Measurements (commit `bd41dda`, reference machine, governor `powersave`, mains power, load 1.2–2.5)

| NFR | MVP target (D41) | Run 1 | Run 2 | Run 3 | Result |
|---|---|---|---|---|---|
| NFR-003 CPU, window visible, 500 added sockets (open fds 4,700–5,300) | ≤ 10% of one CPU (goal ≤ 5%) | 6.66% | 6.01% | 4.11% | Pass (goal not met in 2 of 3 runs) |
| NFR-004 peak memory, 1,000 added sockets | ≤ 150 MB (goal ≤ 100 MB) | 70.7 MB | 71.2 MB* | 72.2 MB | Pass (goal met) |
| NFR-005 longest frame, 5,000 added sockets, 60 refreshes | ≤ 100 ms (goal ≤ 50 ms) | 18.0 ms (1296×704) | 16.1 ms (1848×1043) | 22.7 ms* (1848×1043) | Pass (goal met) |
| NFR-006 network sockets, 300 s | 0 `AF_INET`/`AF_INET6` | 0 | 0 | 0 | Pass (3 `AF_UNIX` sockets: X11 and system services) |

\* Repeated runs: the first attempts produced no result because the test window was
resized or closed by hand during the run. The window was not maximised to exactly
1920×1080 as NFR-005 specifies (no tool to maximise it automatically); the largest run
used 1848×1043 on that display.

## 13. Decisions Requiring Approval

1. Approve this plan and the start of M3.
2. Add `eframe` and `egui_extras` 0.37 (§4).
3. **Decision A:** accessibility support — A1 without (recommended) or A2 with an
   advisory exception.
4. **Decision B:** `deny.toml` licence exception for `epaint_default_fonts`
   (OFL-1.1, Ubuntu-font-1.0).
5. Stable row order by protocol, local address, remote address (§2).
6. Mesa NSS lookup documented now, reconsidered in M6 (§5.2).
