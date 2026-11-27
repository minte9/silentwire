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
