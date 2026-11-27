# SilentWire — Roadmap

Each milestone ends with tests, compiler/lint checks, code and security reviews, and a
task completion report (see `CLAUDE.md`).

| Milestone | Deliverable | Requirements | Prerequisites | Status |
|---|---|---|---|---|
| M0 — Foundations | ADRs, architecture, roadmap, draft FR-002/FR-003, license | — | — | In review |
| M1 — Collector | `silentwire-core` socket collection (TCP/UDP, IPv4/IPv6, all states incl. LISTEN and TIME_WAIT, loopback) with owner UID; fixture tests; `silentwire-probe` CLI | FR-001 (data) | Rust toolchain via `rustup` (approval) | Not started |
| M2 — Process attribution | Inode → PID/name for accessible processes; explicit unknown; PID-reuse guard | FR-001 (process) | M1 | Not started |
| M3 — Desktop UI | egui window, connection table, 2 s background refresh, responsiveness check. **Completes FR-001.** | FR-001 | ADR-0003 approval; GUI build libraries via `apt` (approval) | Not started |
| M4 — Filtering | Connection filters | FR-002 | FR-002 approval | Not started |
| M5 — Detection | Rule engine with explanations | FR-003 | FR-003 approval | Not started |
| M6 — Packaging | `.deb` package; install test on clean Ubuntu 20.04 | — | — | Not started |

## Postponed (after MVP monitoring works)

- Privileged read-only helper for full process attribution (ADR-0001).
- Background mode, tray icon, notifications, autostart (D10).
- Persistence / connection history (requires a new requirement).
