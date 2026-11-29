# SilentWire — Product Owner Decision Log

Decisions taken by the Product Owner. Architectural decisions are elaborated in
`docs/adr/`; requirement decisions are reflected in `docs/REQUIREMENTS.md`.

| ID | Date | Decision | Recorded in |
|---|---|---|---|
| D1 | 2026-11-27 | The MVP runs unprivileged; a privileged helper may follow later. | ADR-0001 |
| D2 | 2026-11-27 | FR-001 includes IPv4, IPv6, listening sockets, TIME_WAIT and loopback. | FR-001 |
| D3 | 2026-11-27 | Stack approved, then revised to a pure-Rust UI (option C) because of D4. | ADR-0002 |
| D4 | 2026-11-27 | The reference machine stays on Ubuntu 20.04. | ADR-0002 |
| D5 | 2026-11-27 | Distribution as `.deb`; MIT license; copyright holder `minte9`. | ADR-0005 |
| D6 | 2026-11-27 | FR-001 is validated against `ss`, accounting for permissions and timing. | FR-001 |
| D7 | 2026-11-27 | Fixed 2-second refresh interval initially. | FR-001, ADR-0004 |
| D8 | 2026-11-27 | Reverse DNS, GeoIP and threat-intelligence lists are excluded from the MVP. | PRODUCT.md §7 |
| D9 | 2026-11-27 | Claude Code drafts FR-002 and FR-003 for approval; they remain Draft. | FR-002, FR-003 |
| D10 | 2026-11-27 | Background mode, tray, notifications and autostart are postponed. | PRODUCT.md §7 |
| D11 | 2026-11-27 | egui/eframe accepted, subject to compatibility validation on Ubuntu 20.04. | ADR-0003 |
| D12 | 2026-11-27 | FR-001 approved with owning UID and username, missing values explicit. | FR-001 |
| D13 | 2026-11-27 | `master` remains the default branch. | — |
| D14 | 2026-11-27 | Delegation and approval policy adopted. | CLAUDE.md |
| D15 | 2026-11-27 | M0 accepted and merged into `master` locally; no push. | — |
| D16 | 2026-11-27 | Usernames from `/etc/passwd` only; unresolved usernames display the numeric UID; no network-dependent name resolution. | ADR-0006, FR-001 |
| D17 | 2026-11-27 | A socket has zero, one or multiple observable owning processes; socket records are not duplicated. | FR-001 |
| D18 | 2026-11-27 | Support the current desktop session (GNOME on X11) first; postpone cross-session compatibility testing. | ADR-0003 |
| D19 | 2026-11-27 | FR-001 covers observable TCP/UDP sockets in the current network namespace, subject to OS permissions and snapshot timing. | FR-001 |
| D20 | 2026-11-27 | Early GUI spike approved as isolated; no GUI dependencies in `silentwire-core`; GUI system packages need approval. | ADR-0003 |
| D21 | 2026-11-27 | Install rustup, stable Rust and `cargo-deny` with `--no-modify-path`; shell startup files are not modified. | `docs/plans/M1-collector.md` |
| D22 | 2026-11-27 | NFR-001 to NFR-006 approved; M1 started on `m1-collector`. | REQUIREMENTS.md |
| D23 | 2026-11-27 | M1 accepted and merged into `master` locally; no push. | ROADMAP.md |
| D24 | 2026-11-27 | FR-001 known limitations extended (non-atomic reads, bound device, x86_64 byte order). | FR-001 |
| D25 | 2026-11-27 | egui compatibility spike started (isolated); M2 planning started. | ADR-0003, ROADMAP.md |
| D26 | 2026-11-27 | ADR-0003 fully accepted after the egui spike; input and rendering confirmed by the Product Owner. | ADR-0003 |
| D27 | 2026-11-27 | `spike/egui-compat` merged into `master` locally; no push. | ADR-0003 |
| D28 | 2026-11-27 | M2 plan approved (PID and `comm` only); optional `sudo ss` comparison skipped. | `docs/plans/M2-process-attribution.md` |
| D29 | 2026-11-27 | Parallel process scan (up to 4 threads, std only) kept: same CPU cost, about half the latency. Delegated to Claude Code. | M2 plan §12, ARCHITECTURE.md |
| D30 | 2026-11-27 | NFR-001 target unchanged; measurements additionally record the user's open descriptor count. Delegated to Claude Code. | REQUIREMENTS.md (NFR conditions) |
| D31 | 2026-11-27 | FR-001 process validation uses unprivileged `ss -tunap` as pass criterion; `sudo` comparison optional, needs approval. Delegated to Claude Code. | FR-001 |
| D32 | 2026-11-27 | FR-001 known limitations extended (comm names, observable holders only, scan moment, inode uniqueness). Delegated to Claude Code. | FR-001 |
| D33 | 2026-11-27 | Inode-reuse attribution risk documented only; revisit in M5 (detection). Delegated to Claude Code. | FR-001, M2 plan §11 |
| D34 | 2026-11-27 | M2 accepted and merged into `master` locally; no push. Delegated to Claude Code. | ROADMAP.md |
| D35 | 2026-11-27 | M3 plan approved; M3 started on `m3-desktop-ui`. | `docs/plans/M3-desktop-ui.md` |
| D36 | 2026-11-27 | Add `eframe` and `egui_extras` 0.37 (features `glow`, `x11`, `default_fonts`) to the desktop application crate only. Delegated to Claude Code. | M3 plan §4 |
| D37 | 2026-11-27 | No accessibility support (`accesskit`) in the MVP: avoids unmaintained `zbus`/`zvariant` crates and the D-Bus connection; revisit later. Delegated to Claude Code. | M3 plan §4 |
| D38 | 2026-11-27 | `deny.toml` licence exception for `epaint_default_fonts` only: OFL-1.1 and Ubuntu-font-1.0; licence texts to be shipped in M6. Delegated to Claude Code. | M3 plan §4, `deny.toml` |
| D39 | 2026-11-27 | Stable row order by protocol, local address, remote address (presentation only). Delegated to Claude Code. | M3 plan §2 |
| D40 | 2026-11-27 | Mesa NSS user lookup documented as a known limitation; reconsidered in M6. Delegated to Claude Code. | M3 plan §5 |
| D41 | 2026-11-27 | Resource targets revised by the Product Owner: CPU with visible window ≤ 10% of one logical CPU (goal ≤ 5%); background monitoring, future, ≤ 5% (goal ≤ 2%); peak memory ≤ 150 MB (goal ≤ 100 MB); refresh 2 s; UI responsiveness: longest frame ≤ 100 ms (goal ≤ 50 ms), the former 33 ms 95th-percentile limit is dropped. Optimization goals do not decide acceptance. | REQUIREMENTS.md (NFR-003, NFR-004, NFR-005, NFR-007) |
| D42 | 2026-11-27 | M3 accepted and merged into `master` locally; no push. Delegated to Claude Code. | ROADMAP.md |
| D43 | 2026-11-27 | FR-001 known limitations extended after M3 (GNOME/X11 only, no accessibility, monitoring stops when the window closes, X11 window exposure, Mesa NSS lookup). Delegated to Claude Code. | FR-001 |
| D44 | 2026-11-27 | FR-002 approved with changes: free text also matches user name and UID; case-insensitive substring matching; nothing hidden by default; "flagged only" filter postponed to M5; no column sorting in the MVP. | FR-002 |
| D45 | 2026-11-27 | M4 plan approved with decision A1: search field supports typing only, no system clipboard (keeps D36 bans). M4 started on `m4-filtering`. | `docs/plans/M4-filtering.md` |
| D46 | 2026-11-27 | M4 NFR re-measurement stopped and skipped at the Product Owner's request; M3 measurements remain the latest complete results. | `docs/plans/M4-filtering.md` |
| D47 | 2026-11-27 | M4 accepted without NFR re-measurement and merged into `master` locally; no push. | ROADMAP.md |
| D48 | 2026-11-27 | FR-003 approved: collect the executable path of observable processes (extends D28) for DET-001/DET-002; DET-003 TCP listeners only, Info, no exceptions; DET-004 public remote addresses only, port list as proposed; DET-005 threshold 50; "flagged only" filter included; text indicator instead of symbols; process-based rules use observable processes only. | FR-003 |
| D49 | 2026-11-27 | M5 plan approved with decision B2: one run per NFR (about 20 minutes) instead of three, deviation from the worst-of-3 rule recorded. M5 started on `m5-detection`. | `docs/plans/M5-detection.md` |
| D50 | 2026-11-27 | DET-004 checks outgoing connections only; TCP connections to a local listening port are incoming and skipped. Delegated to Claude Code. | FR-003 |
| D51 | 2026-11-27 | FR-003 Known Limitations section added. Delegated to Claude Code. | FR-003 |
| D52 | 2026-11-27 | M5 accepted and merged into `master` locally; no push. Delegated to Claude Code. | ROADMAP.md |
| D53 | 2026-11-28 | M6 plan approved. Maintainer `minte9 <noreply@localhost>`. No Docker clean-system test (decision B: no); dependencies are checked against the libraries actually loaded and the Ubuntu 20.04 archive instead. The Product Owner runs the `sudo` installation. | `docs/plans/M6-packaging.md` |
| D54 | 2026-11-28 | SilentWire refuses to start with effective UID 0 (root) and explains why (security review finding, approved by the Product Owner). | ARCHITECTURE.md §2.6 |
| D55 | 2026-11-28 | Product Owner installed the package: installation, menu start and running as the user confirmed. Installation checklist documented in DEVELOPMENT.md §5 at the Product Owner's request. | `docs/plans/M6-packaging.md`, DEVELOPMENT.md §5 |
| D56 | 2026-11-28 | Product Owner ran the full installation checklist (DEVELOPMENT.md §5) on the rebuilt package: all checks passed. | `docs/plans/M6-packaging.md` |
| D57 | 2026-11-28 | M6 accepted and merged into `master` locally; no push. All MVP milestones (M0–M6) complete. | ROADMAP.md |
| D58 | 2026-11-28 | ADR-0007 accepted, FR-004 approved, M7 plan approved with the recommended options: polkit action `org.silentwire.show-all-processes`, `auth_admin` (password on every start), quick performance check. M7 started. Both `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` are required (kernel access checks), recorded in ADR-0007. | ADR-0007, `docs/plans/M7-privileged-helper.md` |
| D59 | 2026-11-28 | After the M7 security review, the Product Owner explicitly re-confirms ADR-0007/D58 with the corrected risk (a compromised helper would be root-equivalent through `CAP_SYS_PTRACE`): accept as is, no seccomp hardening. Approves the added FR-004 known limitations and the FR-003 wording "unless Show all processes is active, FR-004". | ADR-0007 §3, REQUIREMENTS.md FR-003/FR-004 |
| D60 | 2026-11-28 | Product Owner ran the M7 installation checklist (DEVELOPMENT.md §5, checks 7–14) on the final package: all checks passed. | `docs/plans/M7-privileged-helper.md` |
| D61 | 2026-11-28 | M7 accepted and merged into `master` locally; no push. | ROADMAP.md |
| D62 | 2026-11-28 | Known-process descriptions drafted as FR-005: match by name and executable path (name-only matches marked "not verified", path mismatch shown as a warning in the hover text); mismatches stay in the hover text only, no new detection rule; list covers stock Ubuntu desktop programs plus common browsers, drafted by Claude Code for review. FR-005 and M8 remain Draft. | FR-005, `docs/plans/M8-known-processes.md` |
| D63 | 2026-11-28 | FR-005 and the M8 plan approved with the proposed list; NFR re-measurement skipped (negligible cost); the `.deb` is rebuilt with a version bump (0.2.0) for the Product Owner to reinstall. M8 started on `m8-known-processes`. | FR-005, `docs/plans/M8-known-processes.md` |
| D64 | 2026-11-28 | After the M8 reviews: expected paths added for `snapd` (re-executed from the snapd/core snap), `packagekitd` (`/usr/libexec`, 22.04+) and Chrome Beta/Unstable; unexpected locations listed first in the hover text with a count of omitted descriptions; FR-005 known limitations extended. Delegated to Claude Code. | FR-005, `docs/plans/M8-known-processes.md` |
| D65 | 2026-11-28 | After the M8 security review: full mount namespace fix. The process scan records whether each process shares SilentWire's mount namespace (`/proc/<pid>/ns/mnt`, extends the FR-003 data list, D48); the helper protocol carries it as version `SWH2` (ADR-0007 interface); a matching path in another namespace is shown "runs in a separate container or namespace, not verified". The Product Owner re-runs the helper checks of the installation checklist. | FR-003, FR-005, ARCHITECTURE.md §2.4, §2.7 |
| D66 | 2026-11-28 | After the security and code re-reviews, D65 is replaced by a file-identity check: the process scan records the device and inode of each running executable (`stat` of `/proc/<pid>/exe`, extends the FR-003 data list), the helper protocol `SWH2` carries it instead of the namespace, and a description is verified only if the running file is the file at the expected path on this system (`stat`, metadata only; amends FR-005 "no files read"). Closes the exec-from-another-namespace bypass and lets strictly confined snaps verify. Deleted or replaced program files are no longer verified. Warnings are collected from all processes of a socket. | FR-003, FR-005, ARCHITECTURE.md §2.4, §2.4c, §2.7 |
| D67 | 2026-11-28 | After the third M8 review round: the running file's identity is read only for executables at an expected path (no `stat` on network or FUSE mounts) and discarded if the exe link changes meanwhile; a file deleted on another device counts as a different file; an unreadable expected file is "not comparable"; replaced files rank as warnings; hover de-duplication is linear. FR-005 known limitations extended. Delegated to Claude Code. | FR-005, ARCHITECTURE.md §2.4, §2.4c |
| D68 | 2026-11-28 | M8 accepted after the Product Owner's live hover check of the 0.2.0 package (`avahi-daemon` verified with Show all processes); merged into `master` locally; no push. | ROADMAP.md |
| D69 | 2026-11-29 | FR-003 amendment (DET-006 to DET-009) and the M9 plan approved with all recommendations: severities DET-006/007/009 Warning, DET-008 Info; DET-007 skips loopback; helper protocol `SWH3` (one field, ADR-0007 interface); NFR re-measurement skipped; version 0.3.0 and rebuilt `.deb`. M9 started on `m9-detection-rules`. | FR-003, `docs/plans/M9-detection-rules.md`, ADR-0007 |
| D70 | 2026-11-29 | After the M9 reviews: DET-006 says "commands are read from the network" only when standard input is the socket; `recognize` shares DET-009's path check; documentation lists the process-based rules DET-001, DET-002, DET-005 to DET-009 where it named DET-001/002/005 (ARCHITECTURE §2.4c/§2.7, FR-003, FR-004 wording, ADR-0007 amendment note); FR-003 known limitations extended (pipe or FIFO relayed shells, snap Docker and Gecko `Socket Process` for DET-009, path-only comparison). The FR-005 list is unchanged. Delegated to Claude Code. | FR-003, FR-004, ADR-0007, ARCHITECTURE.md |
| D71 | 2026-11-29 | Product Owner approves the FR-004 wording change of D70 and the FR-005 list additions proposed after the M9 reviews: `/snap/docker/*/bin/` paths for `dockerd`, `containerd` and `docker-proxy`; `Socket Process` also matches the Thunderbird paths (description now names both), to avoid false DET-009 Warnings. | FR-004, FR-005, `known.rs` |
| D72 | 2026-11-29 | Product Owner installed the 0.3.0 package and confirmed the live DET-006 reverse-shell check; M9 accepted and merged into `master` locally; no push. | ROADMAP.md |
| D73 | 2026-11-29 | Product scope extended to a local history of findings and a baseline of network activity (full connection history stays out); FR-006, ADR-0008 and the M10 plan approved with all recommendations: retention 30 days / 10,000 events / 90-day baseline, 60-minute learning and first-seen window, `rusqlite` with the system SQLite in a new crate `silentwire-history`, crate installation (exact list reported), DET-010/DET-011 Info, debug-only `SILENTWIRE_LEARNING_SECS`, NFR-003/004 re-measurement (one run each), version 0.4.0 with `libsqlite3-0`. M10 started on `m10-history`. | PRODUCT.md §7, FR-006, ADR-0008, `docs/plans/M10-history.md` |
| D74 | 2026-11-29 | ADR-0008 option A is not possible: current `rusqlite` needs SQLite ≥ 3.37 and Ubuntu 20.04 has 3.31.1. Product Owner chose bundled SQLite (option B): `rusqlite` 0.43 with `bundled` (SQLite 3.54.1 compiled in); build-only crates `cc`, `find-msvc-tools`, `shlex` approved; no `libsqlite3-0` package dependency. | ADR-0008, `docs/plans/M10-history.md` |
| D75 | 2026-11-29 | FR-006 learning period and first-seen finding window shortened from 60 to 10 minutes each (Product Owner): most normal activity is present within minutes, an hour does not cover daily timers anyway, and a long learning period silently accepts whatever runs during it. | FR-006, `baseline.rs` |
