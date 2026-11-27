# M5 — Suspicious Activity Detection: Implementation Plan

**Status:** Approved (2026-11-27, decision B2: quick performance check, D49)
**Requirements:** FR-003 (approved, D48), including the "flagged only" filter
(extends FR-002); NFR-003 to NFR-006 re-verified (scope: decision B)
**Branch:** `m5-detection` (from `master` after M4)

## 1. Scope

### In scope

- Collect the executable path of every observable process (`/proc/<pid>/exe`),
  including whether the file was deleted.
- The five rules DET-001 to DET-005 exactly as defined in FR-003.
- Findings attached to the affected connections: rule ID, severity, explanation with
  the concrete values.
- In the window:
  - a new first column, FLAG, showing "Warning" or "Info" as coloured text;
  - hovering the flag lists every finding of that connection;
  - a "Flagged only" checkbox in the filter bar;
  - the status line counts flagged connections.

### Out of scope

- Blocking, terminating or changing anything (never, per FR-003).
- Notifications, history of findings, persistence (D10; no requirement).
- Configurable rules, thresholds or port lists (fixed values in FR-003).
- External data: reputation lists, DNS, GeoIP (D8).

## 2. What the User Will See

```
│ [ ] Flagged only   [x] TCP [x] UDP ...   Search: [        ]   [ Clear filters ] │
│ FLAG     PROTOCOL STATE  LOCAL ADDRESS      REMOTE ADDRESS       USER    PROCESS │
│ Warning  tcp      ESTAB  192.0.2.10:41234   203.0.113.5:4444     alice   x (1234)│
│ Info     tcp      LISTEN 0.0.0.0:8080       —                    alice   srv (77)│
│          tcp      ESTAB  192.0.2.10:44321   198.51.100.7:443     alice   chrome (9475) │
│ 358 of 358 connections shown · 3 flagged for review · processes: … · updated 1 s ago │
```

Hovering "Warning" shows, for example:

> **DET-001 (Warning):** Process `x` (PID 1234) runs from `/tmp/x`. Programs in
> temporary directories are a common sign of downloaded or dropped code.
> **DET-004 (Info):** Process `x` is connected to 203.0.113.5 on port 4444, which is
> not a commonly used service port.

The FLAG cell shows the most severe finding; all findings appear on hover. The wording
is "flagged for review", never "malicious" or "safe".

## 3. Design (explained for a backend engineer)

Detection is a pure function over a complete snapshot, like a batch job of rules over
one table, run on the collector thread after process attribution:

```
read tables → attribute processes (+ executable path) → detect → prepare rows/keys → publish
```

### Data model (core)

```rust
pub struct Process { pub pid: u32, pub name: String, pub exe: Executable }

pub enum Executable {
    Unknown,                          // not readable (or not collected)
    Path { path: String, deleted: bool },
}

pub enum Severity { Info, Warning }

pub struct Finding {
    pub rule: Rule,                   // DET-001 … DET-005
    pub severity: Severity,
    pub explanation: String,          // contains raw values; escaped when displayed
}

pub struct Socket { /* … unchanged … */ pub findings: Vec<Finding> }
```

- **Executable path:** `readlink /proc/<pid>/exe`, read between the two start-time
  reads like the other process data (PID-reuse guard, M2). The kernel appends
  ` (deleted)` when the file no longer exists; that suffix sets `deleted: true`.
  Programs running only from memory (`/memfd:… (deleted)`) are deleted as well.
  Unreadable → `Unknown`; the process itself still counts as readable.
- **Rules** (`silentwire-core/src/detect.rs`): one small pure function per rule, plus
  `detect(&mut Snapshot)`, which fills `Socket::findings`.
  - DET-001/002 look at each observed process of a socket.
  - DET-003 looks at the socket alone.
  - DET-004 looks at the socket's remote address. A pure `is_public(IpAddr)` function
    implements FR-003's list of non-public ranges.
  - DET-005 first counts distinct remote IPs per PID over established sockets, then
    flags those sockets.
- **Explanations** are built in the core with raw values. The window escapes them with
  the shared `text` functions, like every other untrusted string.
- **Filter:** `FilterKey` gets a `flagged` flag and `Filter` gets `flagged_only`
  (default off). The status line gets "N flagged for review".

### Cost

The rules are linear in sockets plus processes (one hash map for DET-005).
Reading the executable path adds one `readlink` per readable process (about 120 here),
against the roughly 5,000 descriptor `readlink`s per snapshot today, so about +2%.

## 4. Dependencies

None.

## 5. Testing Strategy

- **Rule unit tests** (pure, table-driven):
  - DET-001: paths in, below and outside the three directories, and look-alikes such as
    `/tmpfoo/x` or `/var/tmpx` (must not match).
  - DET-002: normal path, ` (deleted)` path, memfd path; a path containing "(deleted)"
    elsewhere must not count.
  - DET-003: TCP LISTEN on `0.0.0.0`, `::`, `127.0.0.1` and a specific address; UDP on
    `0.0.0.0` (not flagged).
  - DET-004: every non-public range (both ends of each range), IPv4-mapped forms,
    public addresses with listed and unlisted ports, non-established states.
  - DET-005: 50 distinct addresses (not flagged) and 51 (flagged); duplicates counted
    once; only established connections count.
- **Unknown process:** rules needing process data never flag `Unobserved` or
  `NotAttributable` sockets, nor processes with an `Unknown` executable.
- **Explanations:** exact texts; escaping in the view.
- **Live tests:**
  - DET-001: the test copies `/bin/sleep` into a private directory under `/tmp`, starts
    it with an inherited listening socket, and expects the finding.
  - DET-002: the same, then the copy is deleted while it runs, and the test expects
    "deleted".
  
  Both use the existing private temporary-directory helper and the child-process
  guard.
- **View and filter:** FLAG text and severity order, hover text, "flagged only" filter,
  "N flagged" count.

## 6. Manual Validation

1. Start SilentWire. On this machine today, DET-003 should flag about 15 TCP listeners
   (Docker, xrdp, MySQL, …). DET-004 should flag none of the Docker or LAN connections
   that would have triggered it before the "public only" change.
2. Run the DET-001 and DET-002 demonstrations from the live tests by hand and see the
   findings in the window.
3. Check the hover texts and the "Flagged only" filter, and take a screenshot.

## 7. Acceptance Criteria

1. Every FR-003 acceptance criterion and rule definition is met and tested.
2. A connection with an unknown process is never flagged by DET-001, DET-002 or
   DET-005.
3. "Flagged only" works with all other filters (AND).
4. NFR re-verification as chosen in decision B.
5. All mandatory checks pass; Definition of Done met.

## 8. Security Considerations

- Read-only: `readlink` on `/proc/<pid>/exe` (never opened or executed); no hashing, no
  file access beyond `/proc`.
- Paths and names in explanations are attacker-controlled. They are escaped for
  display, and a crafted path cannot change which rule fires: matching works on the
  path string itself, with exact directory prefixes.
- Evasion is possible and documented. A program can run from a normal directory,
  connect to common ports, or stay under 50 addresses. The rules are hints, not a
  security guarantee. Wording stays neutral.
- No new dependencies, no network access (NFR-006).

## 9. Known Limitations (expected)

- Rules are simple heuristics. Absence of a flag does not mean a connection is safe.
- DET-001, DET-002 and DET-005 cover only observable processes (your own,
  non-protected ones).
- DET-003 does not know firewall rules; a flagged listener may still be blocked.
- DET-004's port list and DET-005's threshold are fixed.
- Findings are not stored; a short-lived connection's flag disappears with it.
- DET-004 (and DET-005) also apply to **incoming** connections: for a connection to a
  local server, the remote port is the client's temporary port, so e.g. an SSH or xrdp
  session from a public address is flagged Info. FR-003 says "established connection";
  a clarification is requested from the Product Owner.
- DET-002 cannot tell a deleted file from an existing file whose name literally ends in
  " (deleted)", and it also fires for long-running programs whose file was replaced by
  a package upgrade (a frequent, legitimate case).
- Evasion is easy for code designed to avoid these rules: starting a payload through
  the dynamic loader or an interpreter (`python3 /tmp/x.py`), `LD_PRELOAD`, running from
  other user-writable places (e.g. `/run/user/<uid>`), splitting connections across
  processes (DET-005 counts per process), leaving connections half-open (only
  established connections count), or relaying through a local proxy (DET-004).
- An executable path longer than the kernel's limit (4096 bytes) cannot be read and is
  unknown.

## 10. Implementation Notes

- DET-003 and DET-004 name the observed process if there is one ("Process `x` (PID n)
  listens …"), otherwise "A program" / "A process"; DET-003's explanation adds that the
  listener may be reachable unless a firewall blocks it.
- DET-004 treats the IPv6 documentation range (`2001:db8::/32`) as public, because
  FR-003 does not exclude it; the fixture test shows this.
- The probe shows rule IDs in a FLAGS column (`-` if none).
- On the reference machine (2026-11-27): 15 connections flagged, all DET-003 (Docker,
  xrdp, MySQL and other listeners on all interfaces); no DET-004 findings.

### After the reviews

- The executable link is read as raw bytes, so paths with invalid UTF-8 are kept
  (replacement characters) and still checked by DET-001/DET-002.
- DET-003 also flags `::ffff:0.0.0.0` listeners (IPv4-mapped "all interfaces").
- Explanations are escaped in the core (names via `display_name`, backticks escaped,
  paths shortened to 256 characters), so values cannot imitate SilentWire's own text;
  the view no longer escapes them a second time. DET-003/DET-004 name up to three
  observed processes ("Processes … and N more").
- Executable paths are shared per process (`Arc<str>`); the FLAG hover lists at most
  10 findings.
- The leftover of the old FR-003 draft in `REQUIREMENTS.md` (an editing error during
  the FR-003 update) was removed; no requirement content changed.

### Quick performance check (decision B2, one run each)

Commit `00df3d1`, reference machine, governor `powersave`, mains power, load 1.0–1.2,
open descriptors 4,900–5,400.

| NFR | MVP target (D41) | Result | |
|---|---|---|---|
| NFR-003 CPU, window visible, 500 added sockets | ≤ 10% (goal ≤ 5%) | 3.03% | Pass (goal met) |
| NFR-004 peak memory, 1,000 added sockets | ≤ 150 MB (goal ≤ 100 MB) | 70.3 MB | Pass (goal met) |
| NFR-005 longest frame, 5,000 added sockets, 60 refreshes | ≤ 100 ms (goal ≤ 50 ms) | 19.0 ms (p95 16.8 ms, window 1296×704) | Pass (goal met) |
| NFR-006 network sockets, 300 s | 0 `AF_INET`/`AF_INET6` | 0 (3 `AF_UNIX`) | Pass |

Deviation (D49): one run per NFR instead of the worst of three.

## 11. Decisions Requiring Approval

1. Approve this plan and the start of M5.
2. **Decision B — performance re-verification** (M4 skipped it, D46):
   - **B1. Full** (3 runs each, about 60 minutes).
   - **B2. Quick (recommended)**: 1 run each of NFR-003, NFR-004, NFR-005 and NFR-006,
     about 20 minutes. It detects regressions against the M3 results, but does not
     meet the approved worst-of-3 rule, so the deviation is recorded.
   - **B3. Skip**, as in M4.
