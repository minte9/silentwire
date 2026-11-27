# ADR-0003 — UI Toolkit: egui (eframe)

**Status:** Accepted (compatibility validated 2026-11-27, see `spikes/egui-compat/RESULTS.md`)
**Date:** 2026-11-27

## Context

ADR-0002 selects a pure-Rust GUI. The main UI element is a frequently refreshed table
of potentially thousands of rows, plus filters and an explanation panel. The toolkit
must run on Ubuntu 20.04. The Product Owner's current session (GNOME on X11) is
supported first; formal compatibility testing across session types (for example
Wayland) is postponed.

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

A time-boxed, isolated technical spike validates eframe on the reference machine
(Ubuntu 20.04, GNOME on X11, kernel 5.4). It is approved to run alongside M1, must not
add GUI dependencies to `silentwire-core`, and must finish before GUI feature work in
M3. Installing GUI system packages requires separate approval.

1. Install the GUI build libraries only if the build requires them (privileged `apt`
   operation, separate approval).
   The spike also determines whether `-dev` packages are needed at all, since eframe
   loads several display libraries at run time.
2. Build a minimal eframe window containing a 5,000-row virtualised table with the
   pinned Rust toolchain (a toolchain update may be needed; separate approval) and
   eframe's default OpenGL (glow) renderer.
3. Verify: the window opens in the current GNOME on X11 session; keyboard and mouse input work; text renders correctly; all shared libraries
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

## Validation Result (2026-11-27)

The spike passed on the reference machine with eframe/egui 0.37 and the `glow`
renderer: no `apt` packages required (Wayland support loaded at run time), all
run-time libraries from standard Ubuntu runtime packages, idle CPU 0.73% of one core,
peak memory 72 MB, no network sockets; text rendering, keyboard, mouse and scrolling
confirmed by the Product Owner. Items carried into M3: eframe 0.37 API changes,
Mesa's NSS lookup for its shader cache, and missing symbol glyphs (⚠) in the bundled
fonts.
