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
   reference machine and the results are included in the completion report.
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
| 7 | Packaging files | `desktop-file-validate`, `sh -n`/`bash -n`, Python syntax check | Menu entry, launcher, package build script and licence generator are well-formed |

### Code-level rules enforced by the compiler

- `#![forbid(unsafe_code)]` in every SilentWire crate. Any exception requires an ADR.
- Clippy lints `unwrap_used`, `expect_used`, `panic` and `indexing_slicing` are denied in
  non-test code; `missing_docs` warns (an error under `-D warnings`).
- The toolchain version is pinned in `rust-toolchain.toml`; changing it requires
  approval.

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
