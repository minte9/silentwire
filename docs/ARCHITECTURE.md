# SilentWire — Architecture

Status: MVP architecture. Decisions are recorded in `docs/adr/`.

## 1. Overview

SilentWire is a desktop process running as the logged-in user (ADR-0001). It is
written entirely in Rust (ADR-0002) with a native egui UI (ADR-0003, accepted after
the Ubuntu 20.04 compatibility spike). On the user's request, a separate privileged
helper process adds the processes of all users (FR-004, ADR-0007, §2.7); the window
itself never gains privileges.

```
┌──────────────────────── silentwire (runs as the user) ────────────────────────┐
│                                                                               │
│   UI thread (eframe/egui)                 Collector thread                    │
│   ┌───────────────────────┐   latest      ┌─────────────────────────────┐     │
│   │ filter bar, table and │◀─ prepared ───│ every 2 s (start to start): │     │
│   │ status line; filters  │   rows slot   │  1. read socket tables      │     │
│   │ use prepared keys;    │               │  2. resolve owners/processes│     │
│   │ repaint on data/input │── stop ──────▶│  3. run detection rules     │     │
│   └───────────────────────┘               │  4. rows and filter keys    │     │
│                                           │  5. publish, wake the UI    │     │
│                                           └─────────────────────────────┘     │
│                       both use: silentwire-core (library, no GUI)             │
└───────────────────────────────────────────────────────────────────────────────┘
        │ on request only (FR-004): pkexec → wrapper → helper; pipe "S" / snapshot
        ▼
┌──── silentwire-helper (user nobody, CAP_DAC_READ_SEARCH + CAP_SYS_PTRACE) ────┐
│  reads /proc only; answers each request with socket → process data (§2.7)     │
└───────────────────────────────────────────────────────────────────────────────┘
```

Filtering (FR-002) is implemented since M4, detection (FR-003) since M5, and local
history with first-seen detection (FR-006, ADR-0008) since M10: after detection, the
collector thread updates the baseline and writes findings to a private SQLite file
(§2.4d).

## 2. Components

The repository is a Cargo workspace:

| Crate | Type | Responsibility |
|---|---|---|
| `silentwire-core` | library | Domain model, socket collection, owner and process resolution, escaping of untrusted text (`text`), filtering (`filter`), detection (`detect`), known-process descriptions (`known`), baseline and first-seen rules (`baseline`, pure). No GUI dependency, no third-party dependency. Holds most logic and tests. |
| `silentwire-helper` | library + binary | The privileged helper program (FR-004, ADR-0007), its privilege drop (`privileges`) and the window's client for it (`client`). Third-party code: only `rustix` and its dependencies `bitflags` and `linux-raw-sys`, for the privilege drop's system calls (D95). |
| `silentwire-history` | library | The history file (FR-006, ADR-0008): opening and checking it, schema, event log, baseline storage, retention, clear. The only crate using SQLite (`rusqlite`, bundled). Used only by the desktop application. |
| `silentwire` | binary | egui desktop application: collector thread, display conversion, rendering, helper session. The only crate with GUI dependencies. |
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
  no owner (the kernel reports UID 0) and are marked unknown (`Owner::Unknown`); the
  window shows this owner as `none` (FR-001, D93).
- Usernames are resolved from `/etc/passwd` only (ADR-0006). If a UID is not listed
  there, the numeric UID is displayed in place of the username.
- A socket inode of 0 means the socket cannot be attributed to a process; it is never
  used as a lookup key (M2).

### 2.3 Process resolver (`silentwire-core::process`)

- Scans `/proc/<pid>/fd/` for `socket:[<inode>]` links to map inodes to PIDs. The
  descriptor numbers come with the listing, so each (socket, process) pair also
  records whether the socket is the process's descriptor 0, 1 or 2 (`StdStreams`,
  DET-006, M9) without further reads.
- Reads `/proc/<pid>/comm` for the process name and `/proc/<pid>/exe` for the
  executable path (DET-001/DET-002).
- A socket can be held by zero, one or several processes; the socket record carries
  the list of all observable processes and is never duplicated.
- Permission errors are expected and yield "unknown", never a failure of the snapshot.
- Guards against PID reuse by checking the process start time (`/proc/<pid>/stat`)
  before and after reading links and name; the descriptor list is read first so that
  inaccessible processes fail cheaply.
- Each socket carries `Processes`: `NotAttributable` (no inode), `Unobserved` (shown
  as unknown) or `Observed` (PID, name and executable path, sorted by PID). The
  executable link is read as raw bytes (invalid UTF-8 replaced, path kept); an
  unreadable link leaves the path unknown without affecting attribution. For an
  executable at an expected path of a known program only (`known::is_expected_path`,
  root-owned local directories, so hung network or FUSE mounts are never asked), the
  identity of the running file (`stat` of `/proc/<pid>/exe`: device and inode,
  `FileId`; this reaches the file itself even in another mount namespace) is read
  inside the same start-time guard and kept only if the link text is unchanged
  afterwards (FR-005, D66, D67). The snapshot reports scan
  statistics (`ProcessScan`: found, readable, inaccessible, vanished).
- The scan costs one `readlink` per open descriptor of every readable process (about
  4,400–5,500 on the reference desktop). Up to 4 threads take processes from a shared
  queue (standard library only; accepted, D29). It halves latency at unchanged CPU cost.
  An unreadable `/proc` or a failed worker is reported in `ProcessScan::failure`.
- Socket tables are read from `<proc_root>/net`; `Collector::with_paths` takes the
  `/proc` root so the whole pipeline can be tested against a fixture tree.

### 2.4 Filtering (`silentwire-core::filter`, FR-002)

- `FilterKey::from_socket` builds, once per snapshot on the collector thread, the
  values a filter looks at: protocol, IP version (socket family), state category,
  loopback flag (including IPv4-mapped loopback) and one case-folded search text with
  process names and PIDs, user name and UID, and both addresses with ports. Names are
  included as reported by the system, as displayed (escaped), and with invisible
  characters removed, and each process also as displayed `name (pid)`, so a search
  finds a name however it is typed. Case folding is per character on both sides.
- `Filter` holds the user's choices (default: nothing hidden); `Filter::matches` is a
  pure AND of all criteria with case-insensitive substring search.
- The desktop application keeps the visible row indices for the current snapshot and
  filter (`view::VisibleRows`) and recomputes them only when either changes, so
  filters take effect immediately without waiting for a refresh.

### 2.4b Detection (`silentwire-core::detect`, FR-003)

- Runs on the collector thread after process attribution: `detect(&mut Snapshot)`
  stores `Finding`s (rule, severity, explanation with raw values) in each socket,
  most severe first.
- One pure function per rule: DET-001 executable in `/tmp`, `/var/tmp` or `/dev/shm`;
  DET-002 executable deleted; DET-003 TCP listener on all interfaces; DET-004
  established connection to a public address (`is_public`) on a port outside the
  fixed common-ports list; DET-005 a process connected to more than 50 distinct
  remote addresses. Added in M9 (D69): DET-006 a TCP/UDP connection on a standard
  stream of its process (remote shells); DET-007 a shell or relay tool (by name or
  executable file name) with a non-loopback TCP connection or listener; DET-008
  executable inside a hidden directory under `/home/<user>/` or `/root/`; DET-009 a
  known program's name (FR-005) at none of its expected paths, using
  `known::unexpected_location` (path comparison only, no `stat`). Process-based rules
  use observed processes only.
- The executable path comes from `/proc/<pid>/exe` (readlink, read between the two
  start-time reads); an unreadable link leaves it `Unknown`.
- Detection never blocks or modifies anything. The window shows findings as
  "flagged for review" with escaped explanations; `FilterKey` carries a flagged
  marker for the "Flagged only" filter.

### 2.4c Known processes (`silentwire-core::known`, FR-005)

- A constant list of common Ubuntu programs: name (`comm`), expected executable
  paths (exact, or with one `*` segment for snap revisions) and a description.
- `recognize(&Process, &mut FileIds)` matches the name exactly, then the path, then
  the file: `Verified` (the running file is the file at that path on this system,
  same device and inode, D66), `DifferentFile` (another file, e.g. in a container, or
  a deleted file on another device), `Replaced` (the file was deleted while running,
  on the same device), `NotComparable` (the expected file cannot be read),
  `NameOnly` (path or file identity unknown) or `UnexpectedPath`. `FileIds` `stat`s a matching expected path at most
  once per snapshot; nothing else is read.
  `explanation` turns the result into display-ready text; the only untrusted value,
  the actual path, is escaped and shortened like detection paths.
- The hover descriptions themselves create no finding (D62). Since M9 the same list
  also drives DET-009 (a listed name at none of its expected paths, D69), through
  `known::unexpected_location`, which `recognize` shares. The view
  appends the distinct explanations to the process cell's hover text, once per
  snapshot on the collector thread: unexpected locations, then different or replaced
  files (taken from all processes of the socket), then descriptions of the listed
  processes, at most 5 in total, then "and N more descriptions or warnings"
  (hash-set de-duplication, only shown texts stored).

### 2.4d History and first-seen detection (FR-006, ADR-0008, M10)

- `silentwire-core::baseline` (pure): `program_key` (executable path, snap revision
  replaced by `*`), `Activity` (outgoing connection per program; TCP listener per
  program or owning UID, port and scope), `Baseline::observe` (updates first/last seen,
  counts learning time only while snapshots are taken with gaps capped at 10 s, adds
  DET-010/DET-011 Info findings for activity first seen after learning, for 10
  minutes, D75). "Outgoing" reuses `detect::is_incoming` (D50). At most 20,000
  entries (D76): other local users can open listeners at will, so when full, new
  activity is flagged but not remembered.
- `silentwire-history`: `History::open` checks the folder (0700) and file (0600),
  refuses links and other owners, opens SQLite read-write without create and with
  `NOFOLLOW`, enables `DEFENSIVE` and disables `trusted_schema`, sets
  `locking_mode=EXCLUSIVE` (a second window gets "in use"), reads `user_version`
  before changing anything (a newer file stays untouched), runs `quick_check`, then
  sets `journal_mode=WAL`, `synchronous=NORMAL`, `secure_delete=ON` and a WAL size
  limit, creates or checks schema version 1 and refuses unexpected schema objects
  (triggers, views). Texts read back are length-bounded. `record` inserts new findings at once
  (identified by rule and `Finding::identity`: the explanation, for DET-005 without
  the address count, D85), batches last-seen updates and baseline
  changes to at most one transaction per minute unless something is new, caps new
  events at 200 per snapshot and trims to 10,000 in the inserting transaction (D76),
  and runs retention at open and hourly (30 days, 90-day baseline). `clear` deletes
  all rows, checkpoints, `VACUUM`s and truncates the WAL. Errors map to fixed messages.
- Desktop app: the worker creates the `Recorder` (`history.rs`) on the collector
  thread (ADR-0008 §3) and runs it after each snapshot;
  publishes the status and the newest 1,000 events as sanitised display rows, and
  flushes on close. Any error makes history unavailable for the session; monitoring
  continues. `--no-history` disables it entirely.

### 2.5 Text escaping (`silentwire-core::text`)

- Usernames, process names, executable paths and error messages are untrusted.
  Detection explanations are built from escaped values in the core (backticks inside
  values escaped, paths shortened to 256 characters). Every display layer
  (probe and desktop application) uses the same functions, which escape control,
  invisible and direction-changing characters (Unicode default-ignorable and format
  characters) and backslashes. The desktop application additionally escapes commas
  in names so a name cannot fake an extra process entry.

### 2.6 Desktop application (`silentwire` binary)

- **Worker** (`worker.rs`): a collector thread owns the `Collector`, takes the first
  snapshot immediately and then one every 2 seconds measured start to start
  (ADR-0004), converts it to display rows (`view::prepare`) and publishes the result
  into a "latest value" slot (a mutex holding the newest prepared snapshot; older
  ones are overwritten, never queued). Between snapshot and conversion, the
  `Recorder` updates the baseline and history (§2.4d), and the notification policy
  decides on a desktop notification (FR-007), using a monotonic clock. It then requests a repaint. Dropping the
  worker stops the thread via a channel; a snapshot in progress is completed first.
- **View** (`view.rs`): pure conversion from a snapshot to rows and filter keys (stable
  order by protocol, local and remote address, D39) and status text, the cached
  visible rows (`VisibleRows`), the "N of M connections shown" text, plus the
  monitoring-problem messages (start failure, collector stopped, no data or no
  update for more than 6 seconds). Unit-tested without a window.
- **Privilege check** (`privilege.rs`): at start, the application reads its effective
  UID from `/proc/self/status` and exits with an explanation if it is 0 (root), D54.
- **App** (`app.rs`): draws the filter bar, a virtualised table of the visible rows
  (cost scales with visible rows; "No connections match the filters." when filters
  hide everything) and a status line, and never performs I/O. It repaints when new data arrives, on user
  input, and at least once per second for "updated N s ago" and stall detection.
  Unknown values have hover explanations; truncated cells show their full text on
  hover.
- **Notifications** (`notify.rs`, FR-007, ADR-0009): a pure `Policy` on the
  collector thread (Warnings and DET-010/DET-011 only; nothing for findings present
  at start; one-hour repeat suppression; one grouped notice per snapshot; 10 s
  spacing, 20 per hour plus one "left out" note) and a `Notifier` thread that runs
  `/usr/bin/notify-send` with fixed arguments (`--` before the texts), a cleared
  environment (session bus, runtime dir, display, home, language, fixed `PATH`) and
  null standard streams, waits for it and kills it after 5 s (and at window close,
  without sending queued notices). Body text is cleaned (controls removed, `& < >`
  escaped, 300 characters). Limits (D79): at most 20 notices per rolling hour, at most
  10 of them first-seen only, Warnings held until there is room, one "left out" note
  per hour; findings dropped for budget reasons are not marked as notified. A missing
  program disables notifications for the run; a failure pauses them for 1, 5, then 30
  minutes. Only delivered notices are counted. The app's `logic()` hook (also called
  while the window is minimized) takes over new data and requests user attention (X11
  urgency hint) when a notice was delivered while the window is unfocused.
- **Start at login** (`autostart.rs`, FR-008): the collector thread reads, writes and
  deletes `$XDG_CONFIG_HOME/autostart/silentwire.desktop` on the user's request
  (fixed content naming `/usr/bin/silentwire` by absolute path, marker line
  `X-SilentWire-Autostart=1`, `TryExec`, mode 0600). Only an entry with the marker is
  replaced or deleted; links at the file or folder and folders other users can write
  to are refused; a new entry is published with `hard_link` (never replacing), an own
  entry with `rename`. After a command the state is read again and an error is shown
  separately. Available only when `/usr/bin/silentwire` exists. `--minimized` asks
  for minimizing on the first frames until the window is reported minimized.
- **Frame statistics** (`frame_stats.rs`, `SILENTWIRE_FRAME_STATS=1`): NFR-005
  measurement from eframe's per-frame CPU time (UI and rendering).
- **GUI dependencies** (D36–D38): `eframe` and `egui_extras` 0.37 with features
  `glow` (OpenGL), `x11` and `default_fonts` only — no accessibility support, no
  Wayland, no clipboard, no persistence. The binary embeds three fonts: Ubuntu Light
  (Ubuntu Font Licence 1.0), Hack (MIT and Bitstream Vera) and egui-icons (MIT); the
  font crate's licence expression also names OFL-1.1, hence the scoped `deny.toml`
  exception (D38). The licence texts ship in the package (§5b).
- **Graphics driver:** Mesa's OpenGL driver looks up the current user through NSS
  (`getpwuid_r`) for its shader cache path when `XDG_CACHE_HOME` is unset (D40). The
  installed launcher `/usr/bin/silentwire` sets the standard default and so avoids it;
  starting `/usr/lib/silentwire/silentwire` directly does not.

### 2.7 Show all processes: privileged helper (FR-004, ADR-0007)

- **Helper** (`silentwire-helper` crate, program `/usr/lib/silentwire/silentwire-helper`):
  answers each `S` request on standard input with one system-wide scan
  (`silentwire_core::system_processes`: the same socket tables and process scanner as
  the collector) and exits on end of input, on any other input or when its output
  closes. No arguments, no network, no files written, no external commands; its only
  third-party code is `rustix` and its dependencies `bitflags` and `linux-raw-sys`, for the privilege drop's system calls
  (D95; `forbid(unsafe_code)` covers SilentWire's own crates, `rustix` and
  `linux-raw-sys` contain `unsafe` system call code). It refuses to work with user ID 0.
- **Start:** on the user's click, the collector thread runs `/usr/bin/pkexec
  /usr/lib/silentwire/silentwire-helper-start` (one of two external programs the window
  executes; the other is `notify-send`, §2.6). polkit asks for an administrator password every time (`auth_admin`,
  action `org.silentwire.show-all-processes`). The wrapper disables core dumps and
  runs the helper, which (as root, before reading any input) drops to `nobody` with
  only `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` in the permitted, effective and
  bounding sets (the bounding set is cleared up to the running kernel's
  `cap_last_cap`), empty inheritable and ambient sets, no supplementary groups,
  `no_new_privs` and not dumpable, then checks its own `/proc/self/status` against the same rule the
  window applies (`check_helper_status`) and exits with 71 or 72 if anything differs
  (D95; `setpriv` was used until 0.6.2 and failed on kernels with more capabilities
  than its `libcap-ng` knows). The helper's first error line is shown, bounded and
  escaped, when the start fails.
- **Protocol** (`silentwire_core::helper_protocol`, version `SWH3` since M9, D69;
  `SWH2` in M8, D66): text lines; names, paths and failure texts hex-encoded; each
  process entry carries its executable file's identity (device and inode, or unknown)
  and the standard streams holding the socket (one digit, DET-006); a start message with the helper's UID and capability
  mask; sequence-numbered responses; limits on line length (32 KiB), entries
  (200,000) and response size (32 MiB). The helper writes line by line and stays
  within the limits itself, reporting a cut in the failure text (shown as a warning)
  instead of sending a response the window would reject. 3 s timeout per request
  (below the 6 s stall warning), so Stop and window close wait at most about 3.5 s.
- **Identity check:** after the start message, the window reads
  `/proc/<helper pid>/status` itself and stops the helper unless it passes
  `check_helper_status` (`silentwire_core::helper_protocol`): user and group IDs all
  65534, no supplementary groups, `CapPrm`, `CapEff` and `CapBnd` exactly the two
  capabilities, `CapInh` and `CapAmb` empty, `NoNewPrivs` 1. The helper applies the
  same rule to itself after its drop (D95): this catches a faulty drop twice, but
  an error in the rule itself would pass both. The wrapper disables core dumps and
  exits with code 70 if the helper is missing.
- **Client** (`silentwire_helper::client`, used by the window's `helper.rs`): a reader
  thread with bounded lines; non-blocking start polling, so the password dialog never
  blocks collection. The helper's standard error is a pipe, not the window's own
  (a menu-started window's output is the system log socket): a separate thread keeps
  its first line (at most 200 bytes read, escaped, at most 300 characters) and
  discards the rest, and that line is shown with a failed start (D95), not with a
  failure later in the session. Exit codes: 126 pkexec "cancelled" and 127 pkexec
  "not authorized" or another pkexec error (`sh` also uses both when `exec` fails,
  so the error line tells them apart); 70 wrapper (helper missing); 71 the helper's
  privilege drop failed; 72 its self-check failed. Stopping closes the helper's input (the window cannot signal a
  process of another user); before the start message it also kills pkexec, which
  closes a pending password dialog. The process is always reaped.
- **Merge:** `Collector::snapshot_with` adds the helper's processes to each socket
  (union by PID, the user's own observation wins) **before** detection, so the
  process-based rules (DET-001, DET-002, DET-005 to DET-009) cover all users'
  processes. `Snapshot::system_scan` carries
  the helper's statistics for the status line.
- **UI:** "Show all processes…" button; "Waiting for administrator
  authentication…" with Cancel; "Administrator access active" with Stop; messages
  for cancellation and failures, after which the window shows the user's own
  processes again.

## 3. Data Flow

1. The collector thread takes a snapshot every 2 seconds (ADR-0004): sockets,
   owners and processes (with executable paths); if the helper is active, it requests
   the helper's processes and merges them; then it runs the detection rules. A
   "show all processes" command (Start, Stop) is followed by an immediate snapshot.
   Then the recorder updates the baseline (adding DET-010/DET-011) and writes new
   findings to the history file (FR-006, §2.4d); it was created, and the file opened,
   on this thread when it started. The notification policy (FR-007) then decides
   whether a desktop notification is due and hands it to the notifier thread. A
   start-at-login command (FR-008) is handled on this thread too and followed by an
   immediate snapshot.
2. It converts the snapshot to display rows, filter keys and status text, and drops
   the raw snapshot.
3. It publishes the prepared result into the latest-value slot and requests a
   repaint.
4. The UI picks up the newest result at its next frame and draws it.

## 4. Permissions

| Data | Available unprivileged |
|---|---|
| All sockets in the current network namespace, with owner UID | Yes |
| Owner username (`/etc/passwd`) | Yes |
| PID / process name / executable path for the user's own processes | Yes (except protected processes) |
| PID / process name / executable path for other users' and system processes | No → shown as unknown; process-based detection rules do not apply. Available on request through the helper (§2.7, FR-004), after an administrator password |
| Sockets in other network namespaces (e.g. containers) | No → not shown |

## 5. Security Design

- The window never has elevated privileges, no `setcap`, no root (ADR-0001, D54).
  Only the separate helper (§2.7) runs with two read capabilities, as `nobody`, only
  after administrator authentication and only while the user wants it (ADR-0007).
  `CAP_SYS_PTRACE` also allows writing into other processes, so a compromised
  helper would be root-equivalent; the protection is the helper's minimal attack
  surface (safe Rust; third-party code only `rustix` and its dependencies `bitflags` and `linux-raw-sys` for the
  privilege drop, D95; input limited to a one-byte request,
  `/proc` data parsed with bounds), not its capabilities.
- No network access of any kind: no telemetry, updates, DNS lookups or external data
  (PRODUCT.md §7, `docs/DECISIONS.md` D8). `deny.toml` bans network-client crates and
  GUI crates that would open URLs, use the clipboard, D-Bus or write state to disk.
- X11 offers no isolation between applications of a session: other X clients can
  read the window contents, and with a remote `DISPLAY` (e.g. `ssh -X`) the window
  contents travel over the network. This is inherent to X11 (D18).
- No web view, so no HTML/JavaScript injection surface. Process names and other
  strings from `/proc` are treated as untrusted and displayed as plain text only.
- Files written: the history file (FR-006) and, only on request, the user's
  autostart entry (FR-008); nothing else.
- External programs: besides `pkexec` (FR-004), the window runs only
  `/usr/bin/notify-send` (FR-007), by fixed path, without a shell, with cleaned,
  bounded text.
- Persistence (FR-006, ADR-0008): one SQLite file per user,
  `$XDG_DATA_HOME/silentwire/history.sqlite3` (folder 0700, file 0600, links and other
  owners refused, exclusive lock). It holds only the baseline and recorded findings,
  with retention; "Clear history" overwrites deleted content. The privileged helper
  never touches it. `--no-history` writes nothing. eframe's own persistence stays
  disabled (`ron`, `directories` banned).
- Dependencies are minimised and checked with `cargo deny` (vulnerabilities, licenses,
  sources).

## 5b. Packaging (M6, ADR-0005)

- `scripts/build-deb.sh` builds `silentwire_<version>_amd64.deb` with `dpkg-deb` only
  (`--root-owner-group`, no `fakeroot`), after all mandatory checks.
- Installed files: `/usr/lib/silentwire/silentwire` (stripped binary),
  `/usr/bin/silentwire` (launcher), the menu entry, an SVG icon, and
  `/usr/share/doc/silentwire/` (Debian copyright file with the MIT and bundled font
  licences and the public-domain note for the embedded SQLite, `third-party-licenses.txt.gz` for all crates in the binary, changelog).
- The launcher sets `XDG_CACHE_HOME` to its standard default when unset, which stops
  Mesa's NSS user lookup (D40), and execs the binary with the user's privileges.
- No maintainer scripts, services, capabilities or `setuid`. Dependencies are the
  libraries the application loads at run time (`dlopen`), declared explicitly, plus
  `pkexec | policykit-1` for the helper (`util-linux` until 0.6.2, D95), and
  `libnotify-bin` (notify-send, FR-007).
- Helper files (M7, ADR-0007): `/usr/lib/silentwire/silentwire-helper` (0755, not
  setuid), `/usr/lib/silentwire/silentwire-helper-start` (wrapper, 0755) and
  `/usr/share/polkit-1/actions/org.silentwire.show-all-processes.policy` (0644).
- The build removes build-machine paths from the binary (`--remap-path-prefix`), sets
  reproducible timestamps from the last commit, writes `DEBIAN/md5sums`, verifies the
  finished package against an allow-list (files, root ownership, no setuid, only
  `control` and `md5sums` in the control archive) and prints its SHA-256 checksum.

## 6. Build and Quality Gates

Defined in `docs/DEVELOPMENT.md` §2 and run by `scripts/check.sh`. All SilentWire
crates use `#![forbid(unsafe_code)]`.

## 7. Not Yet Decided

- Nothing open: background mode and a tray icon are not planned (D84);
  notifications are FR-007, start at login FR-008.
