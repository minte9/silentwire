# SilentWire — Roadmap

Each milestone must meet the Definition of Done in `docs/DEVELOPMENT.md` §1.
Detailed milestone plans live in `docs/plans/`.

| Milestone | Deliverable | Requirements | Prerequisites | Status |
|---|---|---|---|---|
| M0 — Foundations | ADRs, architecture, roadmap, development standards, reviewer agents, draft FR-002/FR-003, performance NFRs, license | — | — | Done (accepted 2026-11-27) |
| M1 — Collector | `silentwire-core` socket collection (TCP/UDP, IPv4/IPv6, all states incl. LISTEN and TIME_WAIT, loopback) with owner UID and username; fixture tests; `silentwire-probe` CLI with `--bench`; check, comparison and load scripts | FR-001 (sockets, owner), NFR-001/002 (sockets only), NFR-006 | Rust toolchain and `cargo-deny` (installed) | Done (accepted 2026-11-27) |
| M2 — Process attribution | Inode → PID/name for accessible processes; explicit unknown; PID-reuse guard | FR-001 (process), NFR-001/002/006 | M1 (done); plan approved | Done (accepted 2026-11-27) |
| M3 — Desktop UI | Starts with the ADR-0003 compatibility spike. Then egui window, connection table, 2 s background refresh, responsiveness check. **Completes FR-001.** | FR-001, NFR-003/004/005/006 | ADR-0003 spike (done); plan approved | Done (accepted 2026-11-27) |
| M4 — Filtering | Connection filters | FR-002 | FR-002 approved (D44); plan approved (D45) | Done (accepted 2026-11-27, NFR re-measurement skipped, D46) |
| M5 — Detection | Rule engine with explanations | FR-003 | FR-003 approved (D48); plan approved (D49) | Done (accepted 2026-11-27) |
| M6 — Packaging | `.deb` package; dependency coverage check (D53), installation on the reference machine | PRODUCT §8, ADR-0005, D38, D40 | plan approved (D53) | Done (accepted 2026-11-28) |
| M7 — Show all processes | On-demand privileged helper (pkexec, setpriv), merge into snapshots | FR-004 | plan approved (D58) | Done (accepted 2026-11-28) |
| M8 — Known processes | Built-in descriptions of common processes in the Process hover text, verified by executable file identity | FR-005 | FR-005 and plan approved (D63) | Done (accepted 2026-11-28) |
| M9 — Sharper detection rules | Remote-shell signature (network on standard streams), shells/relay tools with connections, hidden home directories, known name at unexpected path | FR-003 (DET-006 to DET-009) | FR-003 amendment and plan approved (D69) | Done (accepted 2026-11-29) |
| M10 — Local history | SQLite history of findings, baseline of network activity, first-seen rules DET-010/DET-011, History view | FR-006 | FR-006, ADR-0008, plan and crates approved (D73); bundled SQLite (D74); 10-minute learning (D75) | Done (accepted 2026-11-29) |
| M11 — Notifications | Desktop notifications for Warnings and first-seen findings while SilentWire runs (notify-send), grouping and rate limits | FR-007 | FR-007, ADR-0009 and plan approved (D78); review fixes (D79) | Done (accepted 2026-11-29) |
| M12 — Start at login | Optional XDG autostart entry (off by default), `--minimized` start | FR-008 | FR-008 and plan approved (D81); review fixes (D82) | Done (accepted 2026-11-29) |

## Proposed (not yet planned or approved)

- Clearer owner label for closed connections: sockets in TIME-WAIT (and similar kernel-held sockets) have no owner, so the User column shows "unknown" although nothing is missing. The Process column already shows "none", and both cells explain this in their hover text. Proposal: show a label such as "none" in the User column as well. Changes the FR-001 wording that the owner is "explicitly marked as unknown"; needs an FR-001 amendment and a plan before it becomes a milestone (D90, corrected by D92).

## Postponed (after MVP monitoring works)

- Background mode (running with the window closed) and tray icon: not planned (D84).
- Full connection history (out of scope, PRODUCT.md §7; a history of findings is FR-006).
