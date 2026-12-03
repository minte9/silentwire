# ADR-0007 — On-Demand Privileged Helper for Process Attribution

**Status:** Accepted (2026-11-28, D58); amended 2026-12-03 (D95: privilege drop inside the helper)
**Date:** 2026-11-28
**Amends:** ADR-0001 (unprivileged monitoring), ADR-0005 (package contents)
**Requirement:** FR-004

## Context

Unprivileged, SilentWire cannot see which process holds a socket owned by another
user or a protected process. On the reference machine 45 of 96 connections show
process "unknown" (33 of them owned by root). ADR-0001 allows a "separate, minimal,
read-only privileged helper … after basic monitoring works", with a new ADR.

Running the whole application as root is rejected (CLAUDE.md security rules, D54): the
graphical stack (egui, 97 crates, Mesa, X11) would process attacker-chosen names and
paths with root rights, and X11 lets other session clients interact with the window.

Options considered:

| | Design | Privilege exposure | Verdict |
|---|---|---|---|
| A | Helper started on request through `pkexec`, for the lifetime of the window, talking over a pipe | Small helper, only after an administrator password, only while used | **Proposed** |
| B | Permanent root service with a local socket | Always running; needs maintainer scripts | Rejected |
| C | Port-based guesses, no privilege | None, but guessed data | Rejected (misleading) |
| D | Run the application as root | Entire GUI stack | Rejected |

## Decision

1. **Separate helper binary** `/usr/lib/silentwire/silentwire-helper` (new crate
   `silentwire-helper`, no GUI dependency, `forbid(unsafe_code)`). It reuses the
   core's process scanner (`/proc/<pid>/fd`, `comm`, `exe`, PID-reuse guard) and does
   nothing else: no network, no files written, no external commands, no arguments.
   *Amended (D95):* the helper's only third-party code is `rustix` and its
   dependencies `bitflags` and `linux-raw-sys`, for the system calls of the privilege
   drop (§3a). `forbid(unsafe_code)` stays for SilentWire's crates; `rustix` and
   `linux-raw-sys` contain `unsafe` system call code.
2. **Started only on explicit user request** from the window ("Show all processes…"),
   via `pkexec`, which shows the system's administrator password prompt. If the
   password is not given, nothing changes.
3. **Least privilege inside the helper session.** `pkexec` starts a fixed wrapper
   that *(until 0.6.2; superseded by §3a, D95)* uses `setpriv` to run the helper as user `nobody` with exactly two
   capabilities, an empty bounding set otherwise, no supplementary groups and
   `no_new_privs`. Both capabilities are required by the kernel:
   `CAP_DAC_READ_SEARCH` to list another user's `/proc/<pid>/fd` directory (mode
   0500), and `CAP_SYS_PTRACE` to read the descriptor and `exe` links (ptrace read
   access check).
   **Corrected after the M7 security review:** these capabilities are
   **root-equivalent if the helper were compromised**. `CAP_SYS_PTRACE` passes the
   ptrace checks for every process, including root daemons, so code running in the
   helper could write into their memory and run as root; `CAP_DAC_READ_SEARCH`
   allows reading any file. `no_new_privs` and the bounding set do not prevent this.
   The original text ("cannot write root-owned files or gain further rights") was
   wrong. The protection is therefore the helper's minimal attack surface: safe Rust
   (`forbid(unsafe_code)`), no third-party code (since D95: only `rustix` and its
   dependencies, for the privilege drop, §1), no input besides a one-byte request,
   bounded parsing of `/proc` data, and running only while the user wants it. A
   seccomp filter could remove the write paths but needs a dependency or `unsafe`
   code (not done; would need approval).
3a. **Privilege drop inside the helper (amended 2026-12-03, D95).** `setpriv` 2.34
   (Ubuntu 20.04) refuses `-all` when the kernel has more capabilities than its
   `libcap-ng` 0.7.9 knows (HWE kernel 5.15: 41), so the helper never started there.
   Now pkexec runs the wrapper, which runs the helper as root. Before reading any
   input, the helper checks that it is single-threaded, clears the bounding set up
   to the running kernel's `cap_last_cap` (except the two capabilities), switches to
   65534 with keep-capabilities and no supplementary groups, sets permitted and
   effective to the two capabilities and inheritable and ambient to empty (no `exec`
   follows, so they are not needed), sets `no_new_privs` and makes itself not
   dumpable. It then verifies the result from `/proc/self/status` with the same rule
   the window uses. Any failure exits before any protocol output (71 drop, 72 check;
   one line on standard error names the step). The result is the identity of §3,
   with stricter inheritable and ambient sets. As root, only process start-up and
   these calls run; pkexec clears the environment.
4. **Pipe protocol, request/response.** The window writes the single line `S` to the
   helper's standard input once per refresh; the helper answers with one snapshot of
   "socket inode → PID, name, executable path" lines, names and paths hex-encoded,
   framed by begin/end lines with a sequence number and a protocol version. Any other
   input makes the helper exit. The window treats the output as untrusted (strict
   parsing, size limits) and escapes names and paths as today.
   *Amended:* each process line also carries the executable's file identity (D66)
   and the standard streams holding the socket (D69, protocol `SWH3`); the current
   format is in ARCHITECTURE.md §2.7 and `helper_protocol.rs`.
5. **Lifetime bound to the window.** The helper exits when its standard input closes
   (window closed or helper stopped from the window). It is never started
   automatically, at login or on its own.
6. **Window stays unprivileged** and shows clearly when the helper is active
   ("Showing all processes (administrator access active)" with a Stop button).
7. **Package:** adds the helper binary (0755, not setuid), the wrapper script and a
   polkit action file `/usr/share/polkit-1/actions/org.silentwire.show-all-processes.policy` (0644, `auth_admin`: password on every start). Still no maintainer
   scripts, services, capabilities on files or `setuid` (ADR-0005 otherwise unchanged).
8. **External command:** the window executes exactly one external program, the
   absolute path `/usr/bin/pkexec` with a fixed argument (the wrapper path). This is the
   only exception to "no external commands".

## Consequences

- A compromise of the helper (through crafted `/proc` data such as a process name,
  executable path or descriptor count, the only data an attacker controls) would
  give root (§3). Any local user can also make the helper's answer large or slow:
  the helper then sends a shortened answer with a warning, or the session ends
  after the 3 s timeout, visibly.

- With the helper active, process information (and the process-based rules DET-001/002/005–009) covers nearly all
  processes; still not visible: closing connections and processes in other network
  namespaces (containers).
- Each start requires the administrator password (polkit `auth_admin`, D58).
- New attack surface is limited to: the helper's `/proc` parsing (same code as today),
  the fixed wrapper, the window's parser of the helper's output, and since D95 the
  privilege drop (runs as root, reads no input) and the window's reader of the
  start chain's first error line (bounded, escaped). A dedicated
  security review is required.
- Works only with the installed package (the polkit policy names the installed path);
  in development builds the button explains this.
