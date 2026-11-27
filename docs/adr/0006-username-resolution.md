# ADR-0006 — Username Resolution for Socket Owners

**Status:** Accepted
**Date:** 2026-11-27
**Requirement:** FR-001 (owning UID and username)

## Context

The kernel reports the owning UID of every socket in `/proc/net/*` without privileges.
FR-001 requires the username when it can be resolved, compared against
`getent passwd <uid>`.

On the reference machine `/etc/nsswitch.conf` contains `passwd: compat systemd`, so
some accounts (for example systemd `DynamicUser=` service accounts) are resolvable
through NSS but are not listed in `/etc/passwd`. On managed machines NSS may also
include directory services (LDAP, SSSD).

Options:

| | A. Parse `/etc/passwd` | B. NSS lookup via `getpwuid_r` (crate `nix`, feature `user`) |
|---|---|---|
| Matches `getent passwd` | Only for local accounts | Yes |
| New dependency | None | `nix` (+ `libc`, `bitflags`, `cfg-if`) |
| `unsafe` in SilentWire code | No | No (encapsulated in `nix`) |
| Side effects | Reads one file | Loads the system's NSS modules into the process; on machines configured with LDAP/SSSD, a lookup may contact the directory service |

## Decision

Option **A**: parse `/etc/passwd` directly. No network-dependent name resolution is used.

Option B was initially proposed but conflicts with NFR-006 and the "no network access"
principle: NSS modules run inside the calling process, and some (for example
`libnss-ldap`) open network connections themselves. SilentWire could then open network
sockets on managed machines.

- `/etc/passwd` is re-read only when its modification time or size changes; the parsed
  UID → name map is kept for the life of the process. If the file becomes unreadable,
  all usernames are unresolved (UIDs displayed) until it can be read again.
  (Implementation clarification, 2026-11-27; the decision is unchanged.)
- If a UID is not found in `/etc/passwd`, the numeric UID is displayed in place of the
  username.
- Parsing is a pure function and is tested with fixtures; malformed lines are skipped.
- Lookups happen on the collector thread, never on the UI thread.

## Consequences

- No dependency, no `unsafe`, no NSS modules loaded by SilentWire's own name
  resolution, no network traffic from it.
- Note (2026-11-27, M3, D40): in the desktop application, the system's Mesa OpenGL
  driver itself calls `getpwuid_r` (NSS) to locate its shader cache when
  `XDG_CACHE_HOME` is unset. This loads the configured NSS modules into the process;
  on machines with in-process network NSS modules (e.g. `libnss-ldap`) this could
  cause directory traffic. Documented as a known limitation, to be reconsidered in M6
  (launcher). The probe and the core library are not affected.
- Accounts provided only through NSS (systemd `DynamicUser=` services, LDAP/SSSD
  users) are displayed by numeric UID. Validation against
  `getent passwd` must account for this.
- If complete NSS resolution is later preferred, option B can replace A without changing
  the data model, provided NFR-006 is narrowed to exclude administrator-configured NSS
  modules.
