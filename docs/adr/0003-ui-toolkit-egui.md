# ADR-0003 — UI Toolkit: egui (eframe)

**Status:** Proposed — awaiting approval
**Date:** 2026-11-27

## Context

ADR-0002 selects a pure-Rust GUI. The main UI element is a frequently refreshed table
of potentially thousands of rows, plus filters and an explanation panel. The toolkit
must run on Ubuntu 20.04 under X11 and Wayland.

Candidates:

| | egui / eframe | iced | gtk4-rs |
|---|---|---|---|
| Programming model | Immediate mode: the UI is redrawn from current state each frame (similar to rendering a template on each request) | Elm architecture: messages → update → view (similar to Redux) | Retained widgets with callbacks |
| Large tables | Built-in virtualised table (`egui_extras::TableBuilder`) | No mature built-in table | `ColumnView`, verbose |
| Ubuntu 20.04 | Yes (OpenGL) | Yes | **No** — 20.04 ships GTK 3 only |
| Maturity / API stability | Mature, widely used | Breaking changes between releases | Mature |
| Accessibility | AccessKit integration | Limited | Native |
| Idle CPU | Repaints only on input or explicit request | Low | Low |

## Decision (proposed)

Use **egui** via **eframe**.

## Consequences

- Simple mental model: application state lives in a Rust struct; the UI is a function
  of that state.
- A virtualised table keeps rendering cost proportional to visible rows.
- Visual style is functional rather than platform-native.
- egui follows the latest stable Rust closely; the Rust toolchain is installed per-user
  via `rustup`, so this does not depend on Ubuntu packages.
