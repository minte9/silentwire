# M11 — Desktop Notifications: Implementation Plan

**Status:** Implemented and accepted (2026-11-29, D80). Approved (2026-11-29, D78, all recommendations in §9); review fixes D79
**Requirements:** FR-007 (approved, D78); PRODUCT.md §7 / D10 partly lifted (notifications only, D78)
**Architecture:** ADR-0009 (Accepted, D78): `notify-send` from a notifier thread, pure
notification policy in the desktop application
**Branch:** `m11-notifications` (from `master` after M10)

## 1. Why

SilentWire now flags remote shells, new programs and new listeners, but only someone
looking at the window sees them. Notifications make those flags reach the user while
the window is minimized or behind other windows.

## 2. Scope

### In scope

- `crates/silentwire/src/notify.rs`:
  - pure policy (which findings, start-up suppression, repeat suppression, grouping,
    rate limits, text building and cleaning);
  - notifier thread running `notify-send` (ADR-0009).
- Worker: after detection and history, the policy runs on the collector thread; the
  status (on / off / unavailable) and a "notified" counter are published with each
  snapshot.
- App: checkbox `Notify` in the top bar (current run only), status line text,
  attention request when unfocused, `--no-notifications` option.
- Packaging: `Depends: libnotify-bin`; the dependency coverage check (D53) updated;
  version 0.5.0.
- Docs: ARCHITECTURE (§2.6, §3, §5), README, ROADMAP, PRODUCT §7, DECISIONS.

### Out of scope

Background mode (running with the window closed), tray icon, autostart, click
actions, sounds, saved preferences (FR-007 "Out of Scope").

## 3. What the User Will See

A reverse shell starts while the window is minimized:

```
┌──────────────────────────────────────────────────────────┐
│ [icon] SilentWire: Warning                               │
│ DET-006: Process `bash` (PID 4242) uses its network      │
│ connection to 203.0.113.5:4444 as standard input, output │
│ and error. This is how remote shells work: …             │
└──────────────────────────────────────────────────────────┘
```

Several at once: title "SilentWire: Warning", body "3 new findings. DET-006: …" (most
severe first; the rest in the window). The taskbar entry is highlighted.

Status line: `Notifications: on` · `Notifications: off` ·
`Notifications unavailable: notify-send is not installed`.

## 4. Design

```rust
// notify.rs (pure)
pub struct Policy { notified: HashMap<(Rule, Arc<str>), i64>, sent: VecDeque<i64>,
                    first_snapshot: bool, suppressed_note_sent: bool }
pub struct Notice { pub title: &'static str, pub body: String, pub critical: bool }
impl Policy {
    /// Decides on one snapshot (after detection and history); None if nothing to send.
    pub fn decide(&mut self, snapshot: &Snapshot, now: i64) -> Option<Notice>;
}
pub fn notifiable(rule: Rule, severity: Severity) -> bool;   // Warning, or DET-010/011
pub fn clean_body(text: &str) -> String;                       // strip, escape &<>, cut 300

// notify.rs (I/O)
pub struct Notifier { tx: Sender<Notice>, status: Arc<Mutex<NotifyStatus>> }
impl Notifier { pub fn start() -> Notifier; pub fn send(&self, notice: Notice); }
```

- `decide` collects new notifiable findings (not in `notified` within the last
  hour), skips everything on the first snapshot (but remembers it), applies the
  limits (10 s spacing, 20 per rolling hour, one "left out" note per hour), builds one
  `Notice` (most severe first, count when more than one), and records what it
  notified. Findings held back by the 10-second spacing are not lost: they are still
  new at the next snapshot and are sent then (grouped).
- The notifier thread owns the child processes: `Command::new("/usr/bin/notify-send")`
  with `env_clear()` plus the allowed variables, `stdin/stdout/stderr(null)`, waits
  with a 5 s limit (polling `try_wait`), kills on timeout. A missing binary or a
  non-zero exit sets the status to unavailable with a fixed message.
- `--no-notifications` and the checkbox stop calls to `decide`'s output being sent
  (the policy still runs, so turning notifications on again does not dump old
  findings).

## 5. Dependencies

None: no crates. System: `libnotify-bin` (already installed on every Ubuntu desktop;
declared in the package).

## 6. Testing Strategy

- Policy unit tests:
  - notifiable rules only, and the first snapshot is silent;
  - grouping and order, then repeat suppression within an hour, and notifying again
    after it;
  - 10 s spacing (held findings sent later), the 20-per-hour cap with exactly one
    "left out" note, resumption after an hour;
  - off state: nothing sent, and nothing old is sent when switched back on.
- Text tests: markup escaping (`<b>`, `&amp;`), controls and bidi characters
  removed, a body starting with `-`, the 300-character cut at a character boundary.
- Notifier tests with a fake program path (test-only constructor):
  - arguments and environment as specified (a script that records its arguments);
  - missing binary, non-zero exit and a hanging program (killed after 5 s) each give
    unavailable.
- App: `--no-notifications` parsing; status texts.
- Live check on the reference machine:
  1. Start SilentWire and minimize it.
  2. Run `nc -l 0.0.0.0 4445`: a "SilentWire: Warning" notification for DET-007.
  3. Run the loopback reverse shell from M9: DET-006.
  4. Stop and restart within the hour: no repeat. Untick `Notify`: nothing.
- `scripts/check.sh`; NFR-006 `strace` check (no `AF_INET` sockets, also in the child).

## 7. Performance

No NFR re-measurement proposed: the policy is a hash lookup per finding per snapshot,
and at most 20 short-lived child processes per hour.

### 7.1 Validation results (2026-11-29)

- Live check (release build, history in a scratch folder): `nc -l 0.0.0.0 4445`
  produced a `Notify` call on the session bus, captured with `dbus-monitor`: app
  name "SilentWire", icon "silentwire", title "SilentWire: Warning", body
  "DET-007: Process `nc` (PID …) listens on port 4445 on 0.0.0.0. …", urgency hint.
- NFR-006: `strace -f -e trace=socket` over SilentWire and its `notify-send` child
  showed no `AF_INET`/`AF_INET6` sockets.
- Dependency coverage (D53): `notify-send` is a program run by path, provided by
  `libnotify-bin`, now in `Depends`; no new library is loaded by SilentWire itself.
- After the reviews (D79): the attention request moved to eframe's `logic()` hook,
  which runs while the window is minimized; the minimized-window highlight is part
  of the Product Owner's acceptance check.

## 8. Acceptance Criteria

- FR-007 acceptance criteria shown by the tests and the live check.
- Definition of Done (DEVELOPMENT.md §1); architecture, code and security reviews.

## 9. Decisions Requiring Approval

1. **Scope:** notifications while SilentWire runs (window may be minimized); running
   with the window closed, tray and autostart stay postponed (recommended: they need a
   way back to the window, i.e. a tray icon over D-Bus or single-instance handling,
   which deserves its own ADR).
2. **FR-007** as drafted: Warnings plus first-seen findings; start-up suppression;
   one-hour repeat suppression; grouping; 10 s / 20 per hour limits.
3. **ADR-0009:** `notify-send` (option A), `Depends: libnotify-bin`.
4. **Notification text includes the explanation** (recommended: it is what makes a
   notification useful). The lock screen shows it by default; documented, with the
   setting to turn it off. Alternative: generic text only ("1 new Warning, open
   SilentWire").
5. **No NFR re-measurement** (recommended).
6. **Package** version 0.5.0.
