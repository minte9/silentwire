# SilentWire — Development Standards

This document defines when an implementation milestone is done, which checks are
mandatory, how review findings are classified, and how performance is validated.

## 1. Definition of Done (implementation milestones)

A milestone is done only when **all** of the following hold:

1. **Approved scope** — the milestone and its requirements were approved before work
   started. Nothing outside that scope was implemented.
2. **Acceptance criteria** — every acceptance criterion in scope is met and
   demonstrated, either by an automated test or by a recorded manual validation.
3. **Automated tests** — new behaviour has unit tests; I/O boundaries have integration
   tests; all tests pass.
4. **Mandatory checks** — every check in section 2 passes with no warnings suppressed
   without a written justification in the code.
5. **Manual validation** — the milestone's manual validation commands were run on the
   reference machine and the results are included in the completion report, with the
   test environment recorded (§5.0). Privileged changes are validated on every system
   of the kernel test matrix (§5.4).
6. **Performance** — applicable performance targets (NFRs in `REQUIREMENTS.md`) were
   measured with the documented method and the results are reported.
7. **Reviews** — `architecture-reviewer`, `code-reviewer` and `security-reviewer` were
   run independently. All confirmed Critical and High findings are fixed, or their
   deferral is explicitly approved by the Product Owner.
8. **Documentation** — `ARCHITECTURE.md`, `ROADMAP.md`, ADRs and `README.md` reflect
   the implemented state. Known limitations are documented in the requirement.
9. **Dependencies** — no dependency was added without approval; license and advisory
   checks pass.
10. **Version control** — work is committed locally on the milestone branch. Merging
    and pushing require separate approval.
11. **Report** — the task completion report defined in `CLAUDE.md` was delivered.
12. **Acceptance** — the Product Owner accepted the milestone.

## 2. Mandatory Checks

All checks run from the repository root through `scripts/check.sh`, which stops at the
first failure.

| # | Check | Command | Purpose |
|---|---|---|---|
| 1 | Formatting | `cargo fmt --all -- --check` | Consistent formatting |
| 2 | Build | `cargo build --workspace --all-targets --locked` | Compiles with the committed lockfile |
| 3 | Lint | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Compiler and Clippy warnings are errors |
| 4 | Tests | `cargo test --workspace --locked` | Unit and integration tests |
| 5 | Documentation | `cargo doc --workspace --no-deps --locked` with `RUSTDOCFLAGS="-D warnings"` | Public API docs build without broken links |
| 6 | Dependency policy and advisories | `cargo deny check` | Known vulnerabilities (RustSec advisory database), licenses (MIT-compatible), banned crates, allowed sources (crates.io only), duplicate versions |
| 7 | Packaging files | `desktop-file-validate`, `sh -n`/`bash -n`, XML parse, licence generator self-test and full run | Menu entry, launcher, helper wrapper, polkit policy, package build script and licence generator are well-formed; every crate has a licence text |

### Code-level rules enforced by the compiler

- `#![forbid(unsafe_code)]` in every SilentWire crate. Any exception requires an ADR.
- Clippy lints `unwrap_used`, `expect_used`, `panic` and `indexing_slicing` are denied in
  non-test code; `missing_docs` warns (an error under `-D warnings`).
- The toolchain version is pinned in `rust-toolchain.toml`; changing it requires
  approval.
- Building needs a C compiler (`gcc`, from `build-essential`) since M10: the bundled
  SQLite is compiled from C source (ADR-0008, D74).

Notes:

- `cargo deny check advisories` downloads the RustSec advisory database, so
  `scripts/check.sh` needs network access. This is a development-time
  network access, not application behaviour.
- No remote CI exists yet. Checks run locally until pushing is approved.

## 3. Review Finding Severity

| Severity | Definition | Required action |
|---|---|---|
| Critical | Violates a security rule, runs with unapproved privileges, transmits data externally, corrupts or loses data, or makes the milestone unusable. | Fix before the milestone is done. |
| High | An acceptance criterion is not met, wrong data is shown to the user, a crash on realistic input, or a confirmed architectural deviation. | Fix before done, or Product Owner approves deferral. |
| Medium | Incorrect edge-case behaviour, missing tests for a criterion, maintainability problems likely to cause defects. | Fix or record as a known limitation. |
| Low | Style, naming, minor simplification. | Optional. |

## 4. Performance Validation

Performance targets are defined as NFRs in `REQUIREMENTS.md`.

### 4.1 Reference machine

All measurements are reported against the reference machine unless stated otherwise:

| Property | Value |
|---|---|
| CPU | Intel Core i7-8565U, 4 cores / 8 threads, 1.8 GHz base |
| Memory | 15 GiB |
| OS | Ubuntu 20.04.6 LTS, kernel 5.4, x86_64 |

Measurements also record the system load (`uptime`), the CPU frequency governor
(`/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor`) and whether the machine is on
mains power, because the reference machine is a general-purpose laptop.

### 4.2 Method

- **Build:** always `--release`.
- **Load generation:** `scripts/socket-load.py --count N` creates N loopback TCP sockets
  in total (one listener plus connected client/server pairs), prints the number actually
  created, and keeps them open until interrupted. It uses only the Python 3 standard
  library.
- **UI responsiveness:** start the desktop application with `SILENTWIRE_FRAME_STATS=1`;
  after every 60 refreshes it prints the 95th percentile and longest frame time of the
  frames drawn within 500 ms after a refresh (first refresh excluded as warm-up).
- **Collection latency:** `silentwire-probe --bench 30` performs 30 consecutive
  snapshots and prints minimum, median, 95th percentile and maximum duration.
  The first iteration is reported separately as a cold run.
- **CPU usage:** `scripts/measure-process.sh <pid> <seconds>` reads
  `/proc/<pid>/stat` at start and end and reports average CPU as a percentage of
  one core, and peak resident memory (`VmHWM`) from `/proc/<pid>/status`.
- **Repetition:** each measurement is run 3 times; the report states the worst run, and
  the worst run must meet the target.
- **Results:** recorded in the milestone completion report with the commit hash.

Tools introduced here (`silentwire-probe --bench`, the two scripts) are implemented in
the milestone that first needs them.

## 5. Installation Test (Debian package)

Run on the reference machine after every package build intended for use (M6); for
privileged changes, on every system of the kernel test matrix (§5.4). The
`sudo` commands are run by the Product Owner (D53). Record the results in the
milestone completion report.

### 5.0 Record the test environment

Before every installation test, and in every completion report with manual checks,
record (D95):

```bash
lsb_release -ds; uname -r; cat /proc/sys/kernel/cap_last_cap
dpkg-query -W -f='${Package} ${Version}\n' policykit-1 pkexec 2>/dev/null
```

A result is valid for the recorded system only. One passing machine does not show
that the whole supported range works (Ubuntu 20.04 alone ships kernels 5.4 to 5.15).

### 5.1 Build and review the package before installing

```bash
scripts/build-deb.sh                                       # checks, build, verification
(cd target/deb && sha256sum -c silentwire_0.6.0_amd64.deb.sha256)   # expect: OK
dpkg-deb -I target/deb/silentwire_0.6.0_amd64.deb         # control: no maintainer scripts
dpkg-deb -c target/deb/silentwire_0.6.0_amd64.deb         # 10 files, all root/root
```

### 5.2 Install and use

```bash
sudo apt install ./target/deb/silentwire_0.6.0_amd64.deb
# A rebuilt package with the same version (test builds keep the version) is skipped by
# apt ("already the newest version"); close SilentWire, then force it:
sudo apt install --reinstall ./target/deb/silentwire_0.6.0_amd64.deb
dpkg --verify silentwire && echo "installed files match the package"
```

| # | Check | Command or action | Expected |
|---|---|---|---|
| 1 | Menu entry | Activities → type "SilentWire" | Icon shown; the window opens |
| 2 | Runs as the user | `ps -o user=,cmd= -C silentwire` | The user's name, not `root` |
| 3 | Refuses root | `sudo silentwire` | Exits with the message "SilentWire does not run as root…"; no window |
| 4 | Installed files intact | `dpkg --verify silentwire` | No output |
| 5 | No Mesa user lookup (D40) | `env -u XDG_CACHE_HOME strace -f -e trace=connect silentwire 2>&1 \| grep -c nscd` (close the window after a few seconds) | `0` |
| 6 | No network sockets | `ss -tunap \| grep silentwire` while it runs | No output |

**Show all processes (M7, FR-004).** Start SilentWire, then:

| # | Check | Command or action | Expected |
|---|---|---|---|
| 7 | Cancel | Click "Show all processes…", then Cancel in the password dialog | "Administrator access was not granted; showing your own processes only." Nothing else changes |
| 8 | Start | Click "Show all processes…", enter the administrator password | Within about 2 s: "Administrator access active"; status "processes: all users, …"; connections of root, mysql, avahi etc. show their process |
| 9 | Helper identity | See the commands below the table | `nobody /usr/lib/silentwire/silentwire-helper`; `Uid:` and `Gid:` 65534 four times; `Groups:` empty; `CapPrm`, `CapEff` and `CapBnd` `0000000000080004`; `CapInh` and `CapAmb` `0000000000000000`; `NoNewPrivs: 1` |
| 10 | Window unprivileged | See the commands below the table | The user's UID; `CapEff: 0000000000000000` |
| 11 | Helper opens no sockets and writes no files (NFR-006) | See the commands below the table (needs `sudo`) | `0`, then no output |
| 12 | Stop | Click Stop; then `pgrep -f 'silentwire-helper$'` | Status back to "processes: N of M readable"; no output (helper ended) |
| 13 | Close window | Start the helper again, close the window; `pgrep -f 'silentwire-helper$'` | No output |
| 14 | Cancel closes the dialog | Click "Show all processes…", then Cancel in the SilentWire window (not in the dialog) | The password dialog disappears; "Show all processes…" is offered again |

Checks 9 to 11, while the helper is active:

```bash
# 9: the helper's user, rights and no_new_privs
H=$(pgrep -f 'silentwire-helper$'); ps -o user=,cmd= -p "$H"
grep -E '^(Uid|Gid|Groups|Cap|NoNewPrivs)' /proc/$H/status
# 10: the window has no rights
grep -E '^(Uid|CapEff)' /proc/$(pgrep -x silentwire)/status
# 11: no sockets; no network use and no files opened for writing during 20 s
sudo ls -l /proc/$H/fd | grep -c socket
# Trace the helper for 20 s (10 refreshes); print socket use and files opened for writing:
sudo timeout 20 strace -f -p "$H" -e trace=socket,connect,sendto,openat 2>&1 \
    | grep -E 'socket\(|connect\(|sendto\(|O_WRONLY|O_RDWR|O_CREAT'
```

Before installing a build of a privileged change, check the helper's privilege drop
directly (needs `sudo`; it exits at once because its input is empty):

```bash
sudo target/release/silentwire-helper </dev/null; echo "exit=$?"
# expect: SWH3 READY 65534 0000000000080004   exit=0
```

### 5.3 Remove

```bash
sudo apt remove silentwire
dpkg -l silentwire          # expect: "rc" or "un" state, or "no packages found"
ls /usr/lib/silentwire /usr/bin/silentwire   # expect: No such file or directory
```

Reinstall with the command from 5.2 to keep using it.

### 5.4 Privileged changes: kernel test matrix and visible failures

A **privileged change** is any change to the helper, the wrapper, the polkit policy,
the privilege drop, or the package's privileged files. For it (D95):

1. **Kernel test matrix.** Checks 7 to 14 run on every system below, each with its
   environment recorded (§5.0). A system that was not available is reported as
   "not tested", never as passed.

   | System | Kernel | `cap_last_cap` |
   |---|---|---|
   | Ubuntu 20.04, original kernel (reference machine, §4.1) | 5.4 | 37 |
   | Ubuntu 20.04, HWE kernel | 5.15 | 40 |
   | Newest supported Ubuntu LTS | as shipped | as shipped |

2. **Visible failures.** Every failure between the "Show all processes…" button and a
   working helper produces a message that names its cause, through its own exit code
   or the start chain's first error line, never only a generic "not authorized".
   Each new failure path gets an automated test.
