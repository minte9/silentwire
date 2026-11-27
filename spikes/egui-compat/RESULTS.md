# ADR-0003 Compatibility Spike — Results

**Date:** 2026-11-27 · **Branch:** `spike/egui-compat` · **Status:** automated checks
passed; manual input/text check pending Product Owner confirmation.

Reference machine: Ubuntu 20.04.6, kernel 5.4, glibc 2.31, GNOME on X11 (`DISPLAY=:0`),
Intel i7-8565U with integrated graphics (Mesa `iris` driver), Rust 1.100.0.

## Configuration

- `eframe` / `egui_extras` 0.37.0, isolated workspace under `spikes/` (excluded from the
  product workspace; no GUI dependency in `silentwire-core`).
- Features: `glow` (OpenGL renderer, as ADR-0003 states), `x11`, `wayland`,
  `default_fonts`, `accesskit`. Note: eframe 0.37's *default* renderer is now `wgpu`;
  the spike deliberately uses `glow`.
- Test window: 5,000-row virtualised table, text field, button, multilingual label.

## Results

| ADR-0003 check | Result |
|---|---|
| Builds on Ubuntu 20.04 with the pinned toolchain | Yes, release build. |
| GUI system packages (`apt`) needed | **None.** With only `x11` + `accesskit`, the build failed because `accesskit_winit` pulls winit's Wayland support, which links `libwayland-client` via pkg-config. Enabling eframe's `wayland` feature switches `wayland-sys` to run-time loading (`dlopen`), so no `-dev` package is needed. |
| Window opens in the current GNOME/X11 session | Yes; ran 40 s and closed cleanly (exit 0). |
| Libraries actually loaded (from `/proc/<pid>/maps`, 55) | All owned by standard Ubuntu runtime packages (e.g. `libgl1-mesa-dri`, `libgl1`, `libglx-mesa0`, `libx11-6`, `libxcb*`, `libxkbcommon-x11-0`, `libxcursor1`, `libxi6`, `libvulkan1`, `libllvm12`); none from `-dev` packages, none unowned. Verification on a *clean* 20.04 install is deferred to M6. |
| Link-time dependencies (`ldd`) | Only libc, libm, libdl, libpthread, libgcc_s. Highest glibc symbol: 2.30. |
| Idle CPU (NFR-003 method, 30 s) | 0.73% of one core, including a forced 1 Hz repaint used by the spike's auto-exit timer. Target ≤ 2%. |
| Peak memory (`VmHWM`) | 72 MB. Target ≤ 150 MB (NFR-004). |
| Frame time of `ui()` (CPU only, 61 frames, 5,000-row table) | median 1.6 ms, p95 2.2 ms, max 16.6 ms (first frame). Indicative only; NFR-005 is measured in M3 with real data. |
| Network sockets (NFR-006, `strace -f -e trace=socket,connect`) | 0 `AF_INET`/`AF_INET6`. 4 `AF_UNIX`: D-Bus session bus (accessibility) and `nscd`. |
| Release binary size | 17 MB (unstripped). |
| Text rendering (Product Owner screenshot, 2026-11-27) | Window, table header and rows render correctly; Latin with diacritics, Greek, Cyrillic and IPv6 text render correctly. **The symbol ⚠ (U+26A0) renders as an empty box**: it is not in egui's bundled `default_fonts`. |
| Keyboard and mouse input, scrolling to row 5,000 | **Pending manual confirmation.** The screenshot shows the initial state (empty field, `clicks: 0`). |

## Findings

1. **API differences from ADR assumptions.** eframe 0.37 renamed `App::update` to
   `App::ui(&mut self, ui: &mut Ui, ...)`, replaced `TopBottomPanel` with `Panel`, and
   `on_exit` takes the GL context. Only relevant for M3 code; no design impact.
2. **The OpenGL driver performs an NSS user lookup.** A stack trace (`strace -k`) shows
   Mesa's DRI driver calling `getpwuid_r` during `glXChooseFBConfig` to locate its shader
   cache directory when `XDG_CACHE_HOME` is unset. This loads NSS into the process
   (here it only contacts `nscd` over a local socket). SilentWire's own code does not
   do this (ADR-0006), but on machines with in-process LDAP NSS modules the driver
   lookup could cause network traffic. Possible M3 mitigation: ensure
   `XDG_CACHE_HOME` (or `MESA_SHADER_CACHE_DIR`) is set before the GL context is
   created. Decision needed in M3.
3. **Missing symbol glyphs.** egui's bundled fonts lack symbols such as ⚠. Options
   for M3: avoid such symbols in the UI (text labels instead), bundle a font with the
   needed glyphs (licence must be MIT-compatible), or enable eframe's `system_fonts`
   feature. Decision needed in M3; recommended: text labels, no extra font.
4. **Wayland support is compiled in** (loaded at run time only if used). Formal Wayland
   testing remains postponed (D18).

## Manual Check (Product Owner)

```bash
cd spikes/egui-compat
. "$HOME/.cargo/env"
./target/release/egui-compat-spike
```

Confirm: typing in the text field works, the button counter increments on click, the
table scrolls smoothly to row 5,000, and the multilingual line renders correctly.
