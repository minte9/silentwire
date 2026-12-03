# Fix — Show All Processes Fails on Newer Kernels: Implementation Plan

**Status:** Approved (2026-12-03, D95, all recommendations in §8)
**Requirements:** FR-004 (unchanged); NFR-006 re-checked for the helper
**Architecture:** ADR-0007 §3 amendment (privilege drop moves from `setpriv` into the
helper); ADR-0005 package `Depends` (drops `util-linux`)
**Branch:** `fix-helper-privilege-drop` (from `master`)
**Version:** 0.6.3 (proposed)

## 1. Problem

On the Product Owner's machine (Ubuntu 20.04, HWE kernel 5.15.0-139, 2026-12-03),
"Show all processes…" always ends with "Administrator access was not granted, or the
helper could not be started" even though the password was accepted (polkit log:
"successfully authenticated … org.silentwire.show-all-processes"; pkexec ran the
wrapper). Running the wrapper by hand shows the cause:

```
$ pkexec /usr/lib/silentwire/silentwire-helper-start </dev/null; echo "exit=$?"
setpriv: libcap-ng is too old for "all" caps
exit=127
```

- The kernel has 41 capabilities (`/proc/sys/kernel/cap_last_cap` = 40).
- `setpriv` (util-linux 2.34) uses `libcap-ng` 0.7.9, which knows capabilities only
  up to 37. Because it cannot guarantee that `-all` also removes 38 to 40, it refuses
  to run (correct, fail-closed behaviour).
- `setpriv` exits with 127, the same code pkexec uses for "not authorized", so the
  window shows the authorization message.

**Affected:** any system where the kernel has more capabilities than the system
`libcap-ng` knows. This includes Ubuntu 20.04 with an HWE kernel (5.8 or later adds
`CAP_PERFMON`, `CAP_BPF` and `CAP_CHECKPOINT_RESTORE`), and possibly later releases
(not checked). Stock 20.04 (kernel 5.4, `cap_last_cap` 37) works, which is why the
M7 installation test on 2026-11-28 passed.

**Security impact:** none. The helper never ran, and the window's identity check
(`verify_installed`) would have rejected a helper with capabilities 38 to 40 left
in place.

### Why it was not found (lessons, see §6)

- During development, the `setpriv` options were checked only in an unprivileged user
  namespace, which does not reach this check.
- The installation test ran on one machine and did not record the kernel or library
  versions.
- The start chain sends error output to `/dev/null`, and `setpriv`'s exit code 127
  looks like pkexec's, so a broken install looks like a refused password.

## 2. Scope

### In scope

1. **The helper drops its own privileges** (replaces `setpriv`), first thing in
   `main`, when started as root.
2. **The helper checks its own result** and refuses to serve unless it matches exactly.
3. **Separate exit codes** for start-chain failures, each with its own message in the
   window, instead of pkexec's 126/127.
4. **The window keeps the helper's first error line** (bounded and escaped) and shows
   it in the failure message (decision 3).
5. **Wrapper:** no `setpriv`; it keeps `ulimit -c 0` and the exit-70 check, then runs
   the helper directly. The polkit policy and paths stay the same.
6. **Process changes** in `docs/DEVELOPMENT.md` (§6 below): record the test
   environment, a kernel test matrix for privileged changes, and visible start-chain
   failures as a rule.
7. Docs: ADR-0007 §3 amendment, ARCHITECTURE §2.7, M7 plan note, README if it names
   `setpriv`, DECISIONS, changelog.

### Out of scope

- Any change to what the helper reads or sends (protocol `SWH3` unchanged).
- seccomp (still not done, ADR-0007 §3).
- Changing the polkit policy, `auth_admin`, or when the helper may start.

## 3. Design

### 3.1 Start chain

```
before:  pkexec → wrapper (root) → setpriv (root, drops) → helper (nobody + 2 caps)
after:   pkexec → wrapper (root) → helper: drop (root, first lines of main) → serve (nobody + 2 caps)
```

The helper runs as root only from process start until the drop is done. During that
time it reads no input: no arguments, no standard input, no environment (pkexec clears
it anyway, including `LD_*`). It reads only `/proc/sys/kernel/cap_last_cap` and,
afterwards, `/proc/self/status`.

### 3.2 Drop sequence (new module `crates/silentwire-helper/src/drop.rs`)

It runs only if the effective user ID is 0. Started as a normal user (development,
tests) it does nothing, and the helper behaves as today. All calls go through `rustix`
safe wrappers, so the crate keeps `#![forbid(unsafe_code)]`.

Order (each step fails closed: any error means exit before any output):

0. Check that the process has exactly one thread (`Threads:` in `/proc/self/status`).
1. Read `cap_last_cap` from `/proc/sys/kernel/cap_last_cap`. Remove every capability
   from 0 to `cap_last_cap`, except `CAP_DAC_READ_SEARCH` (2) and `CAP_SYS_PTRACE` (19),
   from the bounding set (`remove_capability_from_bounding_set` with
   `CapabilitySet::from_bits_retain(1 << n)`). The limit comes from the running
   kernel, not from a compiled-in table: this is what fixes the bug. *Corrected
   during implementation:* this step comes first, because it needs `CAP_SETPCAP` in
   the effective set, which the user switch clears.
2. `set_keep_capabilities(true)`, so the permitted set survives the user switch.
3. `set_thread_groups(&[])`: no supplementary groups.
4. `set_thread_res_gid(65534, 65534, 65534)`.
5. `set_thread_res_uid(65534, 65534, 65534)`. This clears the effective set, and keep
   capabilities preserves the permitted set.
6. `set_capabilities`: permitted = effective = {2, 19}, inheritable = empty.
7. `clear_ambient_capability_set()` and `set_keep_capabilities(false)`.
8. `set_no_new_privs(true)`.
9. **Self-check** (§3.3).

**Why per-thread calls are safe here:** `rustix` makes the raw system calls, which
change only the calling thread. The drop runs at the start of `main`, before any
thread exists; step 0 refuses a process with more than one thread (unit test with
a second live thread). *Corrected:* no automated test runs the real drop as root;
the privileged check in §4 is required in the completion report.

**Stricter than today:** there is no `exec` after the drop, so the inheritable and
ambient sets can be empty. Today `setpriv` must put both capabilities there to keep
them across `exec`.

### 3.3 Self-check

After the drop, the helper reads `/proc/self/status` and continues only if all hold:

- `Uid:` and `Gid:` are all four 65534; `Groups:` is empty.
- `CapPrm`, `CapEff` and `CapBnd` are exactly `0000000000080004`.
- `CapInh` and `CapAmb` are `0000000000000000`.
- `NoNewPrivs: 1`.

The parser reuses the field logic of the window's `check_status`
(`crates/silentwire/src/helper.rs`), moved to `silentwire-core::helper_protocol`, so
both sides use the same rule. The window's check stays as an independent second check:
a fault would have to get past both.

### 3.4 Exit codes and messages

| Code | Meaning | Window message |
|---|---|---|
| 126 | pkexec: dialog dismissed | "Administrator access was not granted…" (unchanged) |
| 127 | pkexec: not authorized or other pkexec error | unchanged, plus the error line if there is one (decision 3) |
| 70 | wrapper: helper missing | "the installed helper is incomplete (reinstall SilentWire)" (unchanged) |
| 71 | helper: privilege drop failed | "Could not show all processes: the helper could not drop its administrator rights safely (step: …). Showing your own processes only." |
| 72 | helper: self-check failed | the same message, with the field that did not match |

These are the helper's own codes, so 127 now always comes from pkexec.

### 3.5 Error line from the start chain (decision 3)

Today standard error is `/dev/null` (`client.rs:115`). Proposed: a pipe read on a
separate thread that keeps the first line, at most 200 bytes, with control characters
escaped as for process names; the rest is read and discarded so the helper never
blocks. It is shown only in a failure message, never while the helper works. It would
have shown `setpriv: libcap-ng is too old for "all" caps` directly. The test at
`client.rs:459` (fd 2 is `/dev/null`) changes accordingly.

### 3.6 Dependency (decision 1)

`rustix` 1.1.6 becomes a direct dependency of `silentwire-helper`, with features
`thread` (identity, capabilities, prctl) and `fs`/`std` as needed. It is already in
`Cargo.lock` through the GUI stack, so no new crate and no new version is downloaded.
Licence: Apache-2.0 WITH LLVM-exception / Apache-2.0 / MIT (already allowed by
`deny.toml`). Its `linux_raw` backend makes the system calls directly, without libc.

Alternative: the `libc` crate, which needs `unsafe` blocks and an exception to the
workspace's `unsafe_code = "forbid"`. Not recommended.

ADR-0007 §1 says "no third-party code" in the helper. That changes to: "no third-party
code except `rustix`'s system call wrappers, used only for the privilege drop".

### 3.7 Package

- Wrapper: `exec /usr/lib/silentwire/silentwire-helper` instead of `setpriv`; the
  exit-70 check now covers only the helper.
- `Depends`: `util-linux` removed (it was there only for `setpriv`; it is an essential
  package anyway).
- The test `helper_paths_and_privileges_are_consistent` checks the new wrapper: no
  `setpriv`, `ulimit -c 0`, exec of the helper, no arguments passed.

## 4. Tests

**Automated (unprivileged, in `scripts/check.sh`):**

- The status rule (§3.3): accepted status; each field wrong on its own (UID 0 in any
  position, extra group, an extra capability bit in each set including 38 to 40,
  missing capability, inheritable or ambient non-empty, `NoNewPrivs: 0`, missing
  field) is rejected.
- The bounding-set step's capability list for `cap_last_cap` 37, 40 and 63: every
  capability except 2 and 19 is in the drop list; out-of-range or unreadable
  `cap_last_cap` fails.
- Started as a normal user, the helper skips the drop and prints `READY <uid>` as today.
- Exit codes 71/72 produce their messages; the error line is cut at 200 bytes,
  escaped, and a helper that writes a lot to standard error does not block.
- The wrapper text test (§3.7).

**Privileged (run by the Product Owner, `sudo`):**

```bash
cargo build --release -p silentwire-helper
sudo target/release/silentwire-helper </dev/null; echo "exit=$?"
# expect: SWH3 READY 65534 0000000000080004   exit=0
```

Then the installation checks 7 to 14 (DEVELOPMENT §5) with the 0.6.3 package. Check 9
changes to: `CapPrm`, `CapEff`, `CapBnd` `0000000000080004`; `CapInh`, `CapAmb`
`0000000000000000`.

## 5. Kernel Test Matrix (decision 2)

| System | Kernel | `cap_last_cap` | Status today |
|---|---|---|---|
| Ubuntu 20.04, HWE kernel (this machine) | 5.15 | 40 | fails (this bug) |
| Ubuntu 20.04, original kernel (reference machine, DEVELOPMENT §4.1) | 5.4 | 37 | works (M7 test) |
| Newest supported Ubuntu LTS | 6.x | 40 or more | not tested |

The fix is accepted when installation checks 7 to 14 pass on all three, with the
environment recorded (§6.1).

## 6. Process Changes (`docs/DEVELOPMENT.md`)

### 6.1 Record the test environment (new §5.0)

Before every installation test, and in every completion report that includes manual
checks:

```bash
lsb_release -ds; uname -r; cat /proc/sys/kernel/cap_last_cap
dpkg-query -W -f='${Package} ${Version}\n' util-linux libcap-ng0 policykit-1 pkexec 2>/dev/null
```

### 6.2 Kernel test matrix for privileged changes (new §5.4, DoD item 5 refers to it)

Any change to the helper, the wrapper, the polkit policy, the privilege drop or the
package's privileged files runs installation checks 7 to 14 on every system in the
matrix (§5 of this plan, kept in DEVELOPMENT §5.4). A system that is not available is
reported as "not tested", never as passed.

### 6.3 Start-chain failures must be visible (new rule in §5.4)

A failure anywhere between the button and a working helper must produce a message
that names its cause (own exit code or error line), never only a generic
"not authorized". Each new failure path gets an automated test.

## 7. Reviews

`architecture-reviewer`, `code-reviewer`, and `security-reviewer` with a brief to check
the drop order, per-thread behaviour, fail-closed paths, the self-check, and the
error-line handling. Confirmed Critical and High findings are fixed before the package
build.

## 8. Decisions for the Product Owner

| # | Decision | Recommendation |
|---|---|---|
| 1 | Dependency: `rustix` 1.1.6 (already in `Cargo.lock`) as a direct dependency of the helper, so it keeps `forbid(unsafe_code)` | Approve (alternative: `libc` with `unsafe`, not recommended) |
| 2 | Kernel matrix: which systems can you provide? The 5.4 reference machine still exists? A newer LTS (for example 24.04) as a VM or second machine? | All three; a VM needs your approval to install software |
| 3 | Show the start chain's first error line in failure messages (§3.5) | Yes |
| 4 | ADR-0007 §3 amendment (drop inside the helper, inheritable/ambient now empty) and §1 wording (`rustix` only) | Approve |
| 5 | Version 0.6.3 and a package build after the reviews | Approve |
| 6 | Branch `fix-helper-privilege-drop` from `master`. The uncommitted changes to `Cargo.lock` and `README.md` on `master` are yours: commit, stash, or leave them? | Your choice; I won't touch them |

## 9. Implementation Notes and Review Changes (D96)

Deviations from the text above, made during implementation and after the reviews
(architecture, code, security: no Critical or High findings):

- Module `privileges.rs` instead of `drop.rs` (`drop` would shadow the prelude
  function). The root start path is `drop_and_verify`, testable with injected steps.
- Bounding set first (§3.2, corrected), step 0 thread check.
- **Not dumpable (security review):** after the user switch the kernel resets the
  dumpable flag to `fs.suid_dumpable` (2 on Ubuntu with apport), and a pipe core
  handler does not honour `ulimit -c 0`. The drop now sets "not dumpable" and the
  self-check requires it. Needs `rustix`'s `process` feature in addition to
  `thread` (same crate and version, nothing downloaded).
- **Third-party code:** `rustix` brings `bitflags` and `linux-raw-sys`; the documents,
  ADR-0007 and the package's `copyright` comment name all three. Their licence texts
  are covered because `silentwire` depends on the helper library (the licence
  generator follows `cargo tree -p silentwire`).
- **Error line (§3.5):** shown only for a failed start (before the start message), not
  for failures later in the session, where the session's first line may be unrelated;
  waited for only if the process has exited, so a running helper never holds up the
  collector thread; at most 200 bytes read and at most 300 characters after escaping;
  shown without quotes (`Details: …`). Exit code 126 also shows it, because `sh`
  returns 126/127 when `exec` fails.
- **Messages (§3.4):** 71 and 72 have separate fixed texts; the step or field is in
  the error line.
- `EXIT_IDENTITY_UNKNOWN` (4) named; `ERROR_LINE_WAIT` separate from `EXIT_WAIT`.
- §6.1: `util-linux` and `libcap-ng0` are no longer recorded (no longer used).
