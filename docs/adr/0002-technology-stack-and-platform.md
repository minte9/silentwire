# ADR-0002 — Technology Stack and Target Platform

**Status:** Accepted
**Date:** 2026-11-27
**Decision references:** D3, D4, UI option C

## Context

The initially proposed stack was Rust, Tauri 2, Svelte, TypeScript, and SQLite.

The Product Owner's development machine runs Ubuntu 20.04 (glibc 2.31) and will remain
on that version. Tauri 2 requires `libwebkit2gtk-4.1`, which is not available for
Ubuntu 20.04 (only `libwebkit2gtk-4.0` is packaged). Tauri 2 can therefore neither be
built nor run on the target development machine.

Options considered:

| Option | Runs on 20.04 | Notes |
|---|---|---|
| A. Tauri 1 + Svelte | Yes | Tauri 1 is in maintenance mode |
| B. Tauri 2 in a container | No (cannot run natively) | Minimum version becomes 22.04 |
| C. Pure-Rust UI | Yes | Single language, no web view |
| D. Upgrade Ubuntu | — | Rejected (keep current version) |

## Decision

- **Language:** Rust for all components.
- **User interface:** a native pure-Rust GUI toolkit (option C). Tauri, Svelte, and
  TypeScript are not used. The specific toolkit is egui/eframe (ADR-0003).
- **Persistence:** SQLite is deferred until a requirement needs stored data. *(Since M10: FR-006 uses SQLite, see ADR-0008.)*
- **Minimum supported platform:** Ubuntu 20.04 LTS, amd64.

## Consequences

- One language and one build system (Cargo) for the whole project.
- No embedded web view: removes the HTML/JavaScript injection class of vulnerabilities.
- The UI will look like a native tool rather than a web page; complex layouts take
  more code than they would in HTML/CSS.
- Building the GUI requires system development libraries (X11/Wayland/OpenGL headers)
  installed via `apt`, which is a privileged system operation requiring approval.
- Binaries built on Ubuntu 20.04 run on later Ubuntu releases (glibc is backward
  compatible), but not the reverse. Release builds must be produced on 20.04.
- arm64 support is not committed for the MVP.
