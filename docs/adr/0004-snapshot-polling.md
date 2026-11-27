# ADR-0004 — Snapshot Polling for Connection Collection

**Status:** Accepted
**Date:** 2026-11-27
**Decision references:** D1, D7

## Context

Two approaches exist for collecting connection data:

1. **Snapshot polling** — periodically read the kernel's socket tables
   (`/proc/net/tcp`, `tcp6`, `udp`, `udp6`, or the netlink `sock_diag` interface).
   No privileges required.
2. **Event capture (eBPF)** — kernel programs report every connection as it happens.
   Requires root or `CAP_BPF` (kernel 5.8+); the development kernel is 5.4.

## Decision

- Use snapshot polling with a **fixed 2-second interval**.
- Read kernel data directly; do not execute or parse the output of `ss`/`netstat`.
- Polling runs on a background thread, never on the UI thread.

## Consequences

- Connections that open and close within one interval may be missed (documented in
  FR-001 Known Limitations).
- Collection logic can be unit-tested with recorded `/proc` fixture files.
- Event capture can be revisited together with the privileged helper (ADR-0001).
