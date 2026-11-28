# ADR-0001 — Unprivileged Monitoring for the MVP

**Status:** Accepted — amended by ADR-0007 (on-demand privileged helper, 2026-11-28)
**Date:** 2026-11-27
**Decision reference:** D1

## Context

On Linux, any user can list all TCP/UDP sockets in the current network namespace,
including the UID that owns each socket. Mapping a socket to a process (PID) requires
reading `/proc/<pid>/fd/`, which is only permitted for processes owned by the same user,
unless the reader holds `CAP_SYS_PTRACE` / `CAP_DAC_READ_SEARCH` or is root.

The product principles require least privilege and forbid running the desktop
application as root.

## Decision

- The MVP runs entirely as the logged-in user, with no elevated privileges or file
  capabilities (`setcap`) on any binary.
- Process information is shown when the OS permits access; otherwise it is explicitly
  marked as unknown (FR-001).
- The owning UID of every socket, which the kernel reports without privileges, is
  always shown so the user can identify system and other-user sockets even when
  the process is unknown (FR-001).
- A separate, minimal, read-only privileged helper may be considered **after** basic
  monitoring works. It requires a new ADR and approval before implementation.

## Consequences

- Sockets owned by system services (e.g. systemd-resolved, NetworkManager, cupsd) and
  other users will usually show process information as unknown.
- No installation step requires privileged system changes beyond installing the package.
- The attack surface is limited to the user's own privileges.
