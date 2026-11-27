# SilentWire — Product Requirements

## FR-001 — Active Network Connections

**Priority:** Must have

**Status:** Proposed

### User Story

As an Ubuntu user, I want to see active network connections on my computer so that I can understand which applications communicate with external systems.

### Acceptance Criteria

- The application displays active TCP connections.
- UDP socket information is displayed where available.
- Each connection displays its local IP address and port.
- Each connection displays its remote IP address and port when available.
- The protocol and connection state are displayed where applicable.
- The process name and PID are displayed when available.
- Missing process information is explicitly marked as unknown.
- The connection list refreshes automatically.
- The user interface remains responsive during refreshes.

### Validation

Compare the displayed connections against the output of:

`sudo ss -tunap`

Account for differences caused by permissions and connection timing.

### Known Limitations

Snapshot-based monitoring may miss short-lived connections.

Process identification depends on operating system permissions and available information.