# ADR-0003 — UI Toolkit: egui (eframe)

**Status:** Accepted, conditional on compatibility validation (see below)
**Date:** 2026-11-27

## Context

ADR-0002 selects a pure-Rust GUI. The main UI element is a frequently refreshed table
of potentially thousands of rows, plus filters and an explanation panel. The toolkit
must run on Ubuntu 20.04 under X11 (the reference session). Whether Wayland sessions
are in MVP scope is an open Product Owner question.

Candidates:

| | egui / eframe | iced | gtk4-rs |
|---|---|---|---|
| Programming model | Immediate mode: the UI is redrawn from current state each frame (similar to rendering a template on each request) | Elm architecture: messages → update → view (similar to Redux) | Retained widgets with callbacks |
| Large tables | Built-in virtualised table (`egui_extras::TableBuilder`) | No mature built-in table | `ColumnView`, verbose |
| Ubuntu 20.04 | Yes (OpenGL) | Yes | **No** — 20.04 ships GTK 3 only |
| Maturity / API stability | Mature, widely used | Breaking changes between releases | Mature |
| Accessibility | AccessKit integration | Limited | Native |
| Idle CPU | Repaints only on input or explicit request | Low | Low |

## Decision

Use **egui** via **eframe**.

## Compatibility Validation (condition for final acceptance)

Before any GUI feature work in M3, a time-boxed spike validates eframe on the
reference machine (Ubuntu 20.04, GNOME on X11, kernel 5.4):

1. Install the GUI build libraries (privileged `apt` operation, separate approval).
   The spike also determines whether `-dev` packages are needed at all, since eframe
   loads several display libraries at run time.
2. Build a minimal eframe window containing a 5,000-row virtualised table with the
   pinned Rust toolchain (a toolchain update may be needed; separate approval) and
   eframe's default OpenGL (glow) renderer.
3. Verify: the window opens under X11 (and under Wayland, if it is approved as in
   scope); keyboard and mouse input work; text renders correctly; all shared libraries
   actually loaded at run time — read from `/proc/<pid>/maps`, because `ldd` does not
   show libraries loaded with `dlopen` — are present on a stock Ubuntu 20.04 desktop;
   idle CPU is measurable with the NFR-003 method.
4. Report results. If validation fails, this ADR returns to Proposed and alternatives
   are presented for approval.

## Consequences

- Simple mental model: application state lives in a Rust struct; the UI is a function
  of that state.
- A virtualised table keeps rendering cost proportional to visible rows.
- Visual style is functional rather than platform-native.
- egui follows the latest stable Rust closely; the Rust toolchain is installed per-user
  via `rustup`, so this does not depend on Ubuntu packages.
