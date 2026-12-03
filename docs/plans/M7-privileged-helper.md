# M7 — Show All Processes (On-Demand Privileged Helper): Implementation Plan

**Status:** Implemented and accepted (2026-11-28, D61). The `setpriv` privilege drop
described below was replaced by a drop inside the helper in 0.6.3 (D95,
`helper-privilege-drop-fix.md`). Approved (2026-11-28, D58: action ID `org.silentwire.show-all-processes`; `auth_admin`; quick performance check)
**Requirements:** FR-004; NFR-003, NFR-004, NFR-006 re-verified with the helper
active
**Architecture:** ADR-0007 (accepted), amending ADR-0001 and ADR-0005
**Branch:** `m7-privileged-helper` (from `master` after M6)

## 1. Scope

### In scope

- New crate `silentwire-helper`: a small binary that answers snapshot requests with
  the system-wide "socket inode → processes" map, reusing the core's process scanner.
- Wrapper `/usr/lib/silentwire/silentwire-helper-start` (POSIX shell), run by `pkexec`,
  which drops privileges with `setpriv` and execs the helper.
- Polkit action file `/usr/share/polkit-1/actions/<action-id>.policy` (decision 2).
- In the window:
  - a "Show all processes…" button next to the process summary;
  - an "administrator access active" indicator with a Stop button;
  - messages for cancel, failure and helper exit.
- On the collector thread, processes from the helper are merged into the snapshot
  before detection, so DET-001/002/005 also cover them.
- Package: the three new files; README, ARCHITECTURE, DEVELOPMENT §5 checklist.

### Out of scope

- Automatic start, persistent service, autostart (D10).
- Container network namespaces.
- Any change to what is collected besides process information (FR-001/FR-003 data
  unchanged).

## 2. What the User Will See

```
│ … status: processes: 111 of 438 readable; connections of the other 327 show
│ "unknown"   [ Show all processes… ]
```

After clicking, the standard Ubuntu password dialog asks for an administrator
password ("Authentication is required to let SilentWire show the processes of all
users"). Then:

```
│ 96 of 96 connections shown · … · processes: all users (administrator access active)
│ [ Stop ]
```

Cancelling the dialog shows "Administrator access was not granted; showing your own
processes only." Closing the window or clicking Stop ends the helper.

## 3. Design (explained for a backend engineer)

Think of the helper as a tiny read-only RPC service. It runs in a separate process
with more rights, and it is spawned per session over a pipe instead of listening on a
socket.

```
window (user)                         pkexec → wrapper (root, briefly) → helper (nobody + 2 caps)
  collector thread ── "S\n" ─────────────────────────────────────────────▶ scan /proc
                   ◀─ SWH1 BEGIN n / P inode pid hex(name) deleted hex(exe) … / END n ─
```

1. **Start:** the window spawns `/usr/bin/pkexec /usr/lib/silentwire/silentwire-helper-start`
   with pipes for standard input and output. Polkit shows the password prompt.
2. **Privilege drop:** the wrapper runs
   `setpriv --reuid=nobody --regid=nogroup --clear-groups` with bounding, inheritable
   and ambient sets all `-all,+sys_ptrace,+dac_read_search`, and `--no-new-privs`.
   Both capabilities are required (ADR-0007 §3). The capability flags were verified in
   an unprivileged user namespace (result exactly `CapEff 0x80004`, `NoNewPrivs 1`); the
   switch to `nobody` can only be verified with real root (installation checklist).
3. **Protocol:** request `S\n`; response:
   - header line `SWH1 BEGIN <seq>`;
   - zero or more lines `P <inode> <pid> <hex name> <0|1 deleted> <hex path or ->`;
   - end line `SWH1 END <seq> <count>`.
   
   Hex encoding means arbitrary names and paths cannot break the framing.
4. **Window side** (`silentwire` crate, module `helper_client`):
   - strict parser with limits (line length, entries per snapshot, total bytes);
   - a timeout per request;
   - any violation stops the helper and reports an error.
   
   The collector merges the helper's map into the snapshot (helper data replaces
   "unknown"; own processes stay as observed). This happens before `detect`.
5. **Lifetime:** the helper exits on end of standard input, on any unexpected input,
   or on a write error.

### Crates and files

| Item | Change |
|---|---|
| `crates/silentwire-helper` (new binary) | Request loop, encoder; uses `silentwire-core` process scanner |
| `silentwire-core` | Expose the process scan for use by the helper (no behaviour change); protocol encode/decode module shared by helper and window |
| `crates/silentwire/src/helper_client.rs` (new) | Spawn via pkexec, request/response, parsing, state (inactive, starting, active, failed) |
| `worker.rs`, `app.rs`, `view.rs` | Merge, button, indicator, messages |
| `packaging/` | Wrapper script, polkit policy |
| `scripts/build-deb.sh` | Install the three new files; allow-list updated |

## 4. Dependencies

None. `pkexec` (policykit-1) and `setpriv` (util-linux) are part of Ubuntu desktop
installations; the package adds `policykit-1` and `util-linux` to Depends.

## 5. Testing Strategy

- **Protocol:**
  - encode/decode round trips for arbitrary byte names and paths (empty, newline, space,
    non-UTF-8, very long);
  - rejection of malformed frames, wrong version, wrong sequence, oversized input.
- **Helper:**
  - accepts only `S\n`, exits on anything else and on end of input;
  - rejects command-line arguments;
  - unit tests with the existing simulated file system.
- **End-to-end without privilege:** tests start the helper binary directly (no pkexec)
  as the normal user and check the window's client against it. It then sees only
  your own processes, but the full protocol path is exercised.
- **Merge:** helper data fills "unknown" only; own processes unchanged; detection runs
  on merged data; helper failure falls back cleanly.
- **Manual (Product Owner, needs the password), added to DEVELOPMENT.md §5:**
  1. start → "unknown" disappears for root, mysql and avahi connections;
  2. `ps -o user,cmd -C silentwire-helper` shows `nobody`, and
     `grep Cap /proc/<pid>/status` shows only the two expected capabilities;
  3. Stop and window close end the helper;
  4. cancelling the password dialog leaves the window unchanged;
  5. `strace` shows no network sockets for the helper.

## 6. Acceptance Criteria

1. Every FR-004 criterion is met.
2. The window never runs privileged. The helper runs as `nobody` with only the
   documented capability set and `no_new_privs`, only after authentication, and only
   while active.
3. Malformed or oversized helper output cannot crash the window or display unescaped
   data.
4. NFR-003, NFR-004 and NFR-006 pass with the helper active (scope: decision 4).
5. The package still has no maintainer scripts, services, setuid files or file
   capabilities; the verification allow-list is updated.
6. All mandatory checks pass; the Definition of Done is met; the installation
   checklist is extended and run by the Product Owner.

## 7. Security Considerations

- **Trust boundary:** the helper reads `/proc` with elevated read rights. Its only
  input is a one-byte request; its output goes to the window, which parses it as
  untrusted.
- **Who can start it:** any local user who knows an administrator password (polkit
  `auth_admin`). The information it reveals (which process owns which connection) is
  what `sudo ss -p` shows.
- **No persistence:** no service, no autostart, no files written, nothing left
  running after the window closes (verified in the checklist).
- **Wrapper:** fixed absolute paths, no arguments passed through, no environment
  used. `pkexec` already sanitises the environment.
- **Residual risk (corrected after review):** a bug in the helper's `/proc` parsing
  that let an attacker run code in the helper would give root, because
  `CAP_SYS_PTRACE` allows writing into other processes (ADR-0007 §3). The same
  parsing code is already reviewed and tested (M1/M2), is safe Rust and has no
  third-party code. Further residual risks: any local user can force a shortened
  answer or a timeout (visible); the approved disclosure lasts while the window is
  open; protection against inherited descriptors comes from pkexec; the helper
  shares the `nobody` user with other services, which could stop it (denial of
  service only).

## 8. Known Limitations (expected)

- Requires the installed package and an administrator password every time
  (decision 3).
- Container processes remain invisible.
- Development builds (`cargo run`) cannot use the helper.

## 10. Implementation Notes

- **Client location (deviation from §3 table):** the window's client is the library
  part of the `silentwire-helper` crate (`silentwire_helper::client`), not a
  `helper_client.rs` in the `silentwire` crate. Reason: the integration test can then
  run the real helper program against the real client (`CARGO_BIN_EXE`), and
  `silentwire-core` still executes no external programs. The window's `helper.rs`
  holds the session state machine and the pkexec launch.
- **Protocol details (refines §3 item 3):**
  - the helper first sends `SWH1 READY <uid> <capeff>`; the window stops a helper
    reporting UID 0 or capabilities beyond the two expected (defence against a failed
    privilege drop);
  - `BEGIN` carries the helper's scan statistics and a hex-encoded failure text;
  - process lines are `P <inode> <pid> N<hex name> <U|F<hex>|D<hex>>`.
- **Helper input:** it reads at most 2 bytes per request; anything but `S\n` ends it.
- **Capabilities:** both `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` (ADR-0007 §3).
  The `setpriv` capability options were verified in a user namespace (`CapEff`,
  `CapBnd`, `CapAmb` exactly `0x80004`, `NoNewPrivs 1`). The UID switch to `nobody`
  needs real root and is in the installation checklist (DEVELOPMENT.md §5, check 9).
- **Rough cost** (as the current user, so fewer processes readable than the real
  helper): about 20 ms CPU per scan, 3 MB peak memory, about 4.5 KB of protocol
  data per scan. The quick performance check with the real helper (decision 4)
  needs the installed package and the password, so it runs with the Product Owner.
- **Package:** 10 files (was 7); Depends gains `policykit-1` and `util-linux`.
- **Merge semantics (refines §3 item 4 and §5):** the helper's processes are added to
  every socket, also to sockets the user's own scan already attributed (a socket
  shared with a root process then lists both); for a PID seen by both, the user's own
  observation is kept. This follows FR-001 ("all observable owning processes").
- **Immediate snapshot after a command:** Start and Stop trigger one extra snapshot so
  the window reflects them at once (outside the fixed 2 s cadence of ADR-0004, only on
  user action).
- **Cancel button** while waiting for authentication (not in §2): it closes the
  password dialog by ending pkexec.
- **After the reviews (no Critical/High findings):**
  - ADR-0007 §3, this plan and ARCHITECTURE corrected: the capabilities are
    root-equivalent if the helper were compromised; the UI no longer says
    "read-only rights";
  - the helper enforces the response limits itself and reports a cut as a warning;
    responses are written line by line;
  - request timeout 3 s (was 10 s), below the 6 s stall warning;
  - the window verifies the helper from `/proc/<pid>/status` (UIDs, all capability
    sets, `NoNewPrivs`) instead of trusting its start message, and requires exactly
    the two capabilities;
  - Cancel/Stop before the start message kills pkexec (closes the dialog);
  - pkexec exit code 127 is reported as ambiguous; the wrapper exits with 70 if its
    programs are missing; numeric IDs (65534); core dumps disabled;
  - linear merge; Depends `pkexec | policykit-1` (pkexec is a separate package on
    Ubuntu 22.04 and later); more tests (limits, session edge cases, real helper exit).
- **Measurement scope (plan §6 criterion 4):** NFR-003 (CPU) is measured as window
  plus helper CPU together while the helper is active; NFR-004 (memory) per process,
  each against the target; NFR-006 (no network) for the helper by the descriptor and
  `strace` checks in DEVELOPMENT.md §5 check 11 (needs `sudo`, run by the Product
  Owner).

### Product Owner installation (2026-11-28)

Package `bab21051…2702` (commit `285531b`), installed by the Product Owner, helper
started with the administrator password. Verified from `/proc` without privileges:

- Check 9: helper `/usr/lib/silentwire/silentwire-helper` runs as `nobody`, `Uid`
  65534 four times; `CapInh`, `CapPrm`, `CapEff`, `CapBnd`, `CapAmb` all exactly
  `0000000000080004`; `NoNewPrivs: 1`. The privilege drop through `setpriv` works as
  designed (the last unverified assumption).
- Check 10: window `Uid` 1001, `CapPrm`/`CapEff` 0.
- The installed wrapper is identical to `packaging/silentwire-helper-start.sh`.

**Quick performance check (decision 4, one run of 600 s, helper active, window
visible and untouched, load average 1.3–1.9 from other work):**

| Process | CPU (one core) | Peak memory (VmHWM) |
|---|---|---|
| Window (`silentwire`) | 5.25% | 72.8 MB |
| Helper (`silentwire-helper`) | 3.52% | 3.2 MB |
| Together | 8.77% | – |

NFR-003 (visible, ≤10%, D41): **pass**; the goal of ≤5% is not met while the helper
is active. NFR-004 (≤150 MB per process): **pass**. Possible reduction if needed:
skip the window's own process scan while the helper is active (both scan the same
processes; architecture review suggestion, not done).

**Check 11 (first run) found one socket in the helper:** the window's standard error,
inherited by the helper. A window started from the GNOME menu has standard output and
error connected to the system log (journald, a local Unix stream socket, inode
1084422 here; not in any TCP/UDP table). Not a network socket, never written by the
helper, but an unneeded inherited descriptor. Fixed: the helper's standard error is
now `/dev/null` (test `the_helper_inherits_no_error_output`).

**Final installation checklist run (2026-11-28)**, package `f820f50a…afb0` (commit
`ccf9113`), reinstalled with `apt install --reinstall` (same version):

- Check 11: helper descriptors `0` pipe, `1` pipe, `2` `/dev/null`; no socket;
  `strace` for 20 s showed no `socket`, `connect`, `sendto` and no file opened for
  writing.
- Checks 9 and 10 repeated on this build: unchanged (helper `nobody`, exactly
  `0x80004` in all sets, `NoNewPrivs 1`; window without capabilities).
- Checks 7, 12, 13, 14 (Product Owner): "all fine": cancel in the dialog, Stop,
  closing the window ends the helper (confirmed: no helper process afterwards),
  Cancel in the window closes the password dialog.
- Check 8 (start, all users shown): done by the Product Owner before the
  measurements.

## 9. Decisions Requiring Approval

1. Approve **ADR-0007** (amends ADR-0001 and ADR-0005) and **FR-004**.
2. **Polkit action identifier**, shown only in technical logs: recommended
   `org.silentwire.show-all-processes`. Alternatively a name based on your GitHub
   user, for example `io.github.minte9.silentwire.show-all-processes`.
3. **Password caching:** `auth_admin` (password on every start, recommended), or
   `auth_admin_keep` (polkit remembers it for about 5 minutes).
4. **Performance check with the helper active:** full (about 60 minutes) or quick, one
   run each (about 20 minutes, recommended).
5. Approve this plan and the start of M7.
