# ADR-0009 — Desktop Notifications through notify-send

**Status:** Accepted (2026-11-29, D78)
**Date:** 2026-11-29
**Amends:** PRODUCT.md §7 and D10 (desktop notifications only), ADR-0005 (package
dependencies)
**Requirement:** FR-007

## Context

FR-007 needs desktop notifications on Ubuntu 20.04 (GNOME 3.36 on X11). The desktop's
notification service is `org.freedesktop.Notifications` on the D-Bus session bus.
SilentWire has avoided D-Bus so far: D37 removed accessibility support partly because
the D-Bus crates `zbus`/`zvariant` are unmaintained (RUSTSEC-2026-0370), and
`deny.toml` bans them.

| | Option | For | Against | Verdict |
|---|---|---|---|---|
| A | Run `/usr/bin/notify-send` (package `libnotify-bin`, part of every Ubuntu desktop install) with arguments, no shell | No new crate; no D-Bus code in our process; the tool is maintained by Ubuntu | One short-lived process per notification (rate-limited, at most 20 per hour); no click actions on 20.04; package gains `Depends: libnotify-bin` | **Chosen (D78)** |
| B | `gdbus call … org.freedesktop.Notifications.Notify` | No new package | Arguments are GVariant text: untrusted text would have to be encoded into a small language, a new injection surface | Rejected |
| C | D-Bus crate (`zbus` banned; `dbus` binding to libdbus) | Click actions possible | New dependency with C binding, a D-Bus connection in the GUI process, contrary to D37's direction | Rejected for now |
| D | In-window notice only | Nothing new | Useless while the window is minimized or covered | Rejected (kept as a complement: urgency hint) |

## Decision

1. **Mechanism:** a dedicated notifier thread in the desktop application runs
   `/usr/bin/notify-send` with a fixed path and an argument vector (never a shell):
   `--app-name=SilentWire --icon=silentwire --urgency=<normal|critical>
   --expire-time=10000 -- <title> <body>`. Warnings use `critical`, which GNOME keeps
   visible until dismissed; first-seen findings use `normal`. The `--` ends option
   parsing so a body starting with `-` cannot be read as an option.
2. **Environment:** the child gets only `DBUS_SESSION_BUS_ADDRESS`,
   `XDG_RUNTIME_DIR`, `DISPLAY`, `HOME`, `LANG` and `PATH=/usr/bin:/bin` from
   SilentWire's environment; standard input, output and error are closed (`null`).
   The thread waits for each child, so no zombie processes remain; a child that does
   not exit within 5 seconds is killed. A missing program makes notifications
   unavailable for the run; a failure or timeout pauses them for 1, 5, then 30 minutes
   (D79). At window close, queued notices are dropped and a running child is killed.
3. **Text:** the title is a constant. The body is built from finding explanations,
   which are already escaped for display; for the notification, control and
   invisible characters are removed, `&`, `<` and `>` are escaped (GNOME interprets
   a markup subset in the body), and the body is cut to 300 characters.
4. **Policy in pure code:** the decision what to notify (notifiable rules, start-up
   suppression, one-hour repeat suppression, grouping, 10-second spacing, 20 per hour
   with at most 10 first-seen-only, Warnings held) is a pure, unit-tested function in
   the desktop application (`notify.rs`), run on the collector thread with a
   monotonic clock; only the finished texts go to the notifier thread.
5. **Attention:** when a notification was delivered and the window is not focused,
   the app sends eframe's `RequestUserAttention` (X11 urgency hint) from its
   `logic()` hook, which eframe also calls while the window is minimized.
6. **Packaging:** `Depends: libnotify-bin`. The window's menu icon name `silentwire`
   is reused as the notification icon.

## Consequences

- SilentWire starts an external program for the first time outside the privileged
  helper. It is a fixed system path, runs as the user and receives only bounded,
  cleaned text.
- No new crates; `deny.toml` keeps banning `zbus`/`zvariant`.
- NFR-006 still holds: `notify-send` talks to the session bus over a local socket.
- Click-to-open and a tray icon need a D-Bus implementation later (option C or a
  maintained successor), decided together with background mode.
