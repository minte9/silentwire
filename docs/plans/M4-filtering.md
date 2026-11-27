# M4 — Connection Filtering: Implementation Plan

**Status:** Approved (2026-11-27, decision A1: typing-only search, D45); implemented and accepted (2026-11-27, D47)
**Requirements:** FR-002 (approved, D44); NFR-003, NFR-004, NFR-005, NFR-006 re-verified
**Branch:** `m4-filtering` (from `master` after M3)

## 1. Scope

### In scope

- A filter bar above the connection table:
  - protocol: TCP, UDP (both on by default);
  - IP version: IPv4, IPv6 (both on);
  - state: a menu with one checkbox per state (all on);
  - "Show loopback" (on);
  - a search field for free text;
  - a "Clear filters" button.
- Free-text search over process name, PID, user name, UID, local and remote address
  and port: case-insensitive, matching any part of a value.
- Filters combine with AND, apply immediately while typing or clicking, and stay
  applied across refreshes.
- Status line: "N of M connections shown".

### Out of scope

- Saving filters after restart; hostname or country filters; "flagged only" filter
  (M5); sorting by column (D39) — all per FR-002.
- Keyboard shortcuts, saved filter presets, regular expressions (not required).

## 2. What the User Will See

```
┌ SilentWire ───────────────────────────────────────────────────────────────────────┐
│ [x] TCP [x] UDP   [x] IPv4 [x] IPv6   State: all ▾   [x] Show loopback          │
│ Search: [ chrom                      ]   [ Clear filters ]                        │
├───────────────────────────────────────────────────────────────────────────────────┤
│ PROTOCOL  STATE  LOCAL ADDRESS        REMOTE ADDRESS     USER            PROCESS  │
│ tcp       ESTAB  192.168.0.193:53070  172.64.148.235:443 catalin (1001)  chrome (9475) │
│ ...                                                                               │
├───────────────────────────────────────────────────────────────────────────────────┤
│ 14 of 112 connections shown · processes: 123 of 452 readable … · updated 1 s ago  │
└───────────────────────────────────────────────────────────────────────────────────┘
```

- The state menu lists the states SilentWire can show (ESTAB, LISTEN, TIME-WAIT,
  UNCONN, SYN-SENT, SYN-RECV, FIN-WAIT-1, FIN-WAIT-2, CLOSE-WAIT, LAST-ACK, CLOSING,
  and "other" for unrecognised codes). The button shows "all", "none" or "N of 12".
- If filters hide every connection, the table area says so ("No connections match the
  filters") instead of looking empty.
- Search matches the values of the listed fields (process, PID, user, UID, addresses,
  ports): `1001`, `catalin`, `chrome`, `9475`, `chrome (9475)`, `:443`, `192.168.` and
  `::1` all work. Words such as "unknown" or "none" and the protocol and state columns
  are not searched (they have their own filters).

## 3. Design (explained for a backend engineer)

Filtering is like a `WHERE` clause over an in-memory table that is replaced every two
seconds.

1. **Filter keys, prepared once per snapshot on the collector thread.** For every
   row, the worker also stores a small key: protocol, IP version, state, a loopback
   flag, and one lower-case search text containing process names and PIDs, user name
   and UID, and both addresses with ports. Lower-casing and string building happen
   here, not while typing.
2. **Filter criteria, owned by the UI.** A plain struct (`Filter`) holding the
   checkbox states and the lower-cased search text. Pure function
   `Filter::matches(&FilterKey) -> bool`, unit-tested.
3. **Visible rows, recomputed only when needed.** The UI keeps the list of visible row
   indices and recomputes it when the filter changes or a new snapshot arrives — not
   every frame. With 5,000 rows this is a linear scan of short strings (expected well
   under a millisecond; measured in NFR-005).
4. **The table draws only visible rows** through the existing virtualised table.

### Where the code lives

| Module | Change |
|---|---|
| `silentwire-core/src/filter.rs` (new) | `FilterKey::from_socket`, `Filter`, `Filter::matches`; no GUI dependency |
| `silentwire/src/view.rs` | `Prepared` gains one `FilterKey` per row; `"N of M"` status text |
| `silentwire/src/app.rs` | filter bar widgets, visible-index cache, "no match" message |

The filter logic is in the core library so a later version (or the probe) can reuse it
without the GUI.

### Definitions

- **Loopback:** the local address is a loopback address (`127.0.0.0/8`, `::1`, or an
  IPv4-mapped loopback such as `::ffff:127.0.0.1`).
- **IP version:** the socket family (ADR/M1 definition): sockets from the IPv6 tables
  count as IPv6, including IPv4-mapped addresses.
- **Search:** Unicode lower-case comparison of the search text against the key's
  search text; leading and trailing spaces of the search text are ignored; an empty
  search matches everything. Process names are matched as the kernel reports them
  (before display escaping).

## 4. Dependencies

None. Uses egui widgets already available (checkbox, text field, menu button).

### Decision A — pasting into the search field

Without a clipboard library (excluded in M3, D36), the search field supports typing and
copy/paste **within SilentWire only**; text copied in other applications cannot be
pasted.

| | A1. Typing only (recommended for MVP) | A2. Enable system clipboard |
|---|---|---|
| Paste an IP address copied from a browser | No | Yes |
| Additional crates | 0 | 21 (`arboard`, `smithay-clipboard`, Wayland client libraries) |
| Changes to M3 decisions | None | Lift the `deny.toml` bans for `arboard`, `smithay-clipboard`, `wayland-client` |
| New behaviour | None | The application can read the clipboard on paste and write it on copy |

A2 can be added later without changing the filter design.

## 5. Testing Strategy

- **Core (`filter.rs`):**
  - each criterion alone (protocol, IP version, every state, loopback including
    `127.x`, `::1` and IPv4-mapped loopback);
  - combinations (AND);
  - search over every field (process name, PID, user name, UID, local and remote
    address, port), case-insensitivity (`CHROM` finds `chrome`), substring matches,
    non-ASCII names, empty and whitespace-only search;
  - default filter matches every key.
- **View:** filter keys built for every row; "N of M" text including singular and the
  "no match" case.
- **App logic:** visible-index cache recomputed when filter or snapshot changes and
  only then (pure helper, tested without a window).

## 6. Manual Validation

```bash
scripts/check.sh
cargo run --release -p silentwire
```

1. Each filter alone and combined, compared with `silentwire-probe | grep …`.
2. Search for a process name, PID, user, UID, IP fragment and `:443`.
3. Filters stay applied across refreshes; "Clear filters" restores all rows.
4. NFR-005 with 5,000 added sockets while a search filter is active (frames after
   refresh) and a manual typing test for responsiveness.
5. NFR-003, NFR-004 (filters active), NFR-006 re-measured: about 60 minutes in the
   background. Please do not resize or close the test windows during that time.
6. Screenshot for the Product Owner.

## 7. Acceptance Criteria

1. Every FR-002 acceptance criterion is met (protocol, IP version, state, loopback,
   free text over the listed fields, case-insensitive substring matching, AND
   combination, nothing hidden by default, filters kept across refreshes, "N of M"
   shown, one-click clear, immediate effect).
2. An explicit message appears when no connection matches.
3. NFR-003, NFR-004, NFR-005 and NFR-006 pass (D41 targets).
4. All mandatory checks pass; the Definition of Done is met.

## 8. Security Considerations

- The search text is typed by the user and only compared; it is never executed,
  logged or sent anywhere.
- Displayed values remain escaped as in M3. Names are searchable in their raw,
  displayed and invisible-characters-removed forms (after review), so a name with
  hidden characters is found both by its plain text and by what is displayed.
- Search is a convenience, not a security boundary: a process chooses its own name
  and can imitate another program or use look-alike letters. Its PID, address and
  user always remain searchable.
- No new dependencies (with decision A1); no clipboard access.

## 9. Known Limitations (expected)

- No paste from other applications (decision A1).
- Filters are reset when the application restarts.
- No regular expressions, no column sorting.
- Searching by process name is not reliable against processes that deliberately choose
  misleading names (look-alike letters, imitated "name (pid)" text); PID, address and
  user are.
- Case-insensitive matching is per-character lower-casing, not full Unicode case
  folding (e.g. "ß" does not match "ss").
- IPv4 connections carried on IPv6 sockets (`::ffff:a.b.c.d`) count as IPv6 for the
  IP-version filter (hover note on the IPv6 checkbox).

## 10. Implementation Notes

- The visible-row cache is a small type in `view.rs` (`VisibleRows`), unit-tested for
  recomputing only when the snapshot or filter changes.
- The status summary no longer contains the connection count; the window composes
  "N of M connections shown", the process summary and "updated N s ago".
- "Unknown" owners and processes are not searchable words (only real values are), so
  searching "1001" never matches a connection without an owner.

### Validation status

- Manual filter checks (§6 items 1–3): done by the Product Owner on 2026-11-27 ("it
  ok") on the build before the review fixes; the state menu and name search changed
  afterwards (§9).
- NFR re-measurement (§6 items 4–5, acceptance criterion 3): **not performed**. The
  run was stopped at the Product Owner's request after about 3 minutes, before any
  result (D46). The last complete measurements are from M3 (`docs/plans/M3-desktop-ui.md`
  §12). M4 adds a filter key per row (memory) and a scan of the keys when the filter or
  snapshot changes (UI thread); their effect on NFR-003/004/005 is not measured.

## 11. Decisions Requiring Approval

1. Approve this plan and the start of M4.
2. **Decision A:** typing-only search (A1, recommended) or system clipboard (A2).
