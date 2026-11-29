# M12 — Start at Login: Implementation Plan

**Status:** Implemented and accepted (2026-11-29, D83). Approved (2026-11-29, D81, all recommendations in §8); review fixes D82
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
- Worker: command `SetAutostart(bool)`; the state and the last error are published with
  each snapshot, so the UI thread does no file I/O.
- App: `Start at login` checkbox with hover text; a visible message for a foreign entry
  or an error (a development build only explains itself in the hover text);
  `--minimized` sends `ViewportCommand::Minimized(true)` on the first frames until the
  window is reported minimized (at most 10).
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
Exec=/usr/bin/silentwire --minimized
TryExec=/usr/bin/silentwire
Icon=silentwire
Terminal=false
X-GNOME-Autostart-enabled=true
X-SilentWire-Autostart=1
```

## 4. Design (as implemented, after the reviews, D82)

- `enable()`: create the folder if missing (0700). An existing folder must be a real
  folder owned by the user that others cannot write to (group write only for the
  user's own group, as Ubuntu's default 0775 under per-user groups). Write a temporary
  file (unique name, `create_new`, `O_NOFOLLOW`, 0600, synced), then publish it: a new
  entry with `hard_link` (fails if anything appeared at the name since the check), an
  own entry with `rename`.
- `disable()`: delete the target only if it is a regular file with the marker;
  missing is success.
- `state()`: opens with `O_NOFOLLOW | O_NONBLOCK`, checks the opened file is regular,
  reads at most 64 KiB as bytes; own = a line equal to the marker (ASCII whitespace
  trimmed); anything else, including non-UTF-8, is foreign.
- After any command the state is read again; an error is published separately, so the
  checkbox stays usable.
- Errors map to short fixed messages without paths. The open-flag constants are guarded
  by a compile-time check for Linux on x86_64.

## 5. Dependencies

None.

## 6. Testing Strategy

- Unit tests in temporary folders: path rules; enable writes exactly the entry
  (checked with `desktop-file-validate` by a unit test, which requires the tool like
  `scripts/check.sh` does); enable is idempotent; disable removes only an own file; a foreign
  file is reported and left byte-identical; links at file or folder are refused and
  their targets untouched; an unwritable folder gives an error.
- `--minimized` parsing; checkbox disabled when `/usr/bin/silentwire` is missing
  (state input, not a real path check, in tests).
- Live check: enable in the installed app, inspect the file, log out and in: SilentWire
  appears minimized and monitoring runs; disable: the file is gone.
- `scripts/check.sh`.

### 6.1 Validation results (2026-11-29)

- `--minimized` on the reference machine (release build): the window's X11 state was
  `Iconic` with `_NET_WM_STATE_HIDDEN` (read with `xprop`), i.e. minimized.
- The login test with the installed package is part of the Product Owner's
  acceptance check.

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
