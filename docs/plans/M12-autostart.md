# M12 — Start at Login: Implementation Plan

**Status:** Approved (2026-11-29, D81, all recommendations in §8)
**Requirements:** FR-008 (approved, D81); D10 partly lifted (autostart only, D81)
**Architecture:** no new component or dependency; one user configuration file,
written by the collector thread with the same file-safety rules as the history file
(ADR-0008 §4)
**Branch:** `m12-autostart` (from `master` after M11)

## 1. Why

Notifications (FR-007) and history (FR-006) only work while SilentWire runs. Starting
it minimized at login makes them part of the normal day without a background service.

## 2. Scope

### In scope

- `crates/silentwire/src/autostart.rs`:
  - path rules (`XDG_CONFIG_HOME` if absolute, else `~/.config`, then
    `autostart/silentwire.desktop`);
  - the fixed entry text with marker `X-SilentWire-Autostart=1`;
  - `state()` (Off / On / Foreign / Unavailable), `enable()`, `disable()`.
- Worker: commands `EnableAutostart` / `DisableAutostart`, state published with each
  snapshot, so the UI thread does no file I/O.
- App: `Start at login` checkbox with hover text; status message for Foreign or an
  error; `--minimized` sends `ViewportCommand::Minimized(true)` on the first frame.
- Packaging: none besides version 0.6.0 (the entry is written by the program, not
  installed by the package).
- Docs: README, ARCHITECTURE (§2.6, §5), ROADMAP, PRODUCT §7, DECISIONS.

### Out of scope

Running with the window closed, tray icon, system-wide or systemd autostart.

## 3. Entry Written

```
[Desktop Entry]
Type=Application
Name=SilentWire
Comment=Network connection monitor (started at login, minimized)
Exec=silentwire --minimized
TryExec=silentwire
Icon=silentwire
Terminal=false
X-GNOME-Autostart-enabled=true
X-SilentWire-Autostart=1
```

## 4. Design

- `enable()`: create the folder if missing (0755, like other configuration folders;
  an existing folder must be a real folder owned by the user), refuse a link or a
  foreign file at the target, write a temporary file in the same folder with
  `create_new` and `O_NOFOLLOW` (0644), then rename it over the target. Re-enabling an
  existing own entry rewrites it (keeps it current).
- `disable()`: delete the target only if it is a regular file with the marker;
  missing is success.
- `state()`: reads at most 64 KiB; own = regular file containing the marker line.
- `--minimized`: the window is created normally and minimized on its first frame
  (eframe 0.37 has no "start minimized" option).
- Errors map to short fixed messages without paths.

## 5. Dependencies

None.

## 6. Testing Strategy

- Unit tests in temporary folders: path rules; enable writes exactly the entry
  (checked with `desktop-file-validate` in `scripts/check.sh` via a test fixture of the
  constant text); enable is idempotent; disable removes only an own file; a foreign
  file is reported and left byte-identical; links at file or folder are refused and
  their targets untouched; an unwritable folder gives an error.
- `--minimized` parsing; checkbox disabled when `/usr/bin/silentwire` is missing
  (state input, not a real path check, in tests).
- Live check: enable in the installed app, inspect the file, log out and in: SilentWire
  appears minimized and monitoring runs; disable: the file is gone.
- `scripts/check.sh`.

## 7. Performance

No NFR re-measurement: one small file operation per click; `state()` once at start.

## 8. Decisions Requiring Approval

1. **Scope:** start at login, minimized; running with the window closed and a tray
   icon stay postponed (D10).
2. **FR-008** as drafted (off by default, marker, never touching foreign entries,
   installed package only).
3. **No separate ADR** (recommended: no new component, dependency or privilege; the
   file-safety rules follow ADR-0008 §4; this decision is recorded in DECISIONS).
4. **Version 0.6.0.**
