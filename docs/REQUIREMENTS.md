# SilentWire — Product Requirements

## FR-001 — Active Network Connections

**Priority:** Must have

**Status:** Approved (2026-11-27, with owning UID and username clarification)

### User Story

As an Ubuntu user, I want to see active network connections on my computer so that I can understand which applications communicate with external systems.

### Scope

- TCP and UDP sockets over IPv4 and IPv6.
- All socket states, including LISTEN and TIME_WAIT.
- Loopback addresses (`127.0.0.0/8`, `::1`) are included.
- Only sockets in the application's own network namespace (see Known Limitations).

### Acceptance Criteria

- The application displays active TCP connections.
- UDP socket information is displayed where available.
- Each connection displays its local IP address and port.
- Each connection displays its remote IP address and port when available.
- The protocol and connection state are displayed where applicable.
- The process name and PID are displayed when available.
- Missing process information is explicitly marked as unknown.
- Each connection displays the UID of the user owning the socket.
- Each connection displays the username of the owning user when it can be resolved.
- A UID or username that cannot be determined is explicitly marked as unknown.
- The connection list refreshes automatically every 2 seconds (fixed interval).
- The user interface remains responsive during refreshes.
- The application runs without root privileges.

### Validation

Compare the displayed connections against the output of `ss`, accounting for
permissions and connection timing:

- **Socket list:** compare against `ss -tuna`. Differences must be explainable by
  sockets opening or closing between the two snapshots.
- **Process information:** compare against `sudo ss -tunap`. Process information is
  expected to match for processes owned by the current user; for other processes the
  application may show unknown.
- **Owner:** compare UIDs against `ss -tunae` (`uid:` field) and usernames against
  `getent passwd <uid>`.

### Known Limitations

Snapshot-based monitoring may miss short-lived connections.

Process identification depends on operating system permissions and available information. Without elevated privileges, processes owned by other users and system services are shown as unknown.

Sockets inside other network namespaces (for example, Docker containers) are not displayed.

Usernames are resolved according to ADR-0006. Users that are not defined locally may be shown with their UID and an unknown username.

---

## FR-002 — Connection Filtering

**Priority:** Must have

**Status:** Draft — awaiting Product Owner approval

### User Story

As an Ubuntu user, I want to filter the connection list so that I can focus on the connections relevant to my question.

### Acceptance Criteria

- The user can filter by protocol (TCP, UDP).
- The user can filter by IP version (IPv4, IPv6).
- The user can filter by connection state (e.g. ESTABLISHED, LISTEN, TIME_WAIT).
- The user can hide or show loopback connections.
- The user can enter free text that matches process name, PID, local or remote address, and port.
- Multiple filters combine with AND logic.
- Filters remain applied across automatic refreshes.
- The interface shows the number of displayed connections and the total number of connections.
- Filters can be cleared with a single action.
- Applying a filter does not wait for the next refresh.

### Out of Scope

- Saving filters between application restarts.
- Filtering by hostname or geographic location (no DNS or GeoIP in the MVP).

### Open Questions

- Should a filter for "flagged connections only" be included once FR-003 is approved?

---

## FR-003 — Basic Suspicious Activity Detection

**Priority:** Must have

**Status:** Draft — awaiting Product Owner approval

### User Story

As an Ubuntu user, I want potentially suspicious network activity to be highlighted with an explanation so that I can decide whether it needs my attention.

### General Acceptance Criteria

- Each flagged connection shows a visual indicator in the connection list.
- Each finding shows the rule identifier, a severity (Info or Warning), and a plain-language explanation containing the concrete values that triggered it.
- Findings are re-evaluated on every refresh and disappear when the condition no longer holds.
- Detection uses only locally available data. No external services or downloaded lists.
- Detection never blocks, terminates, or modifies traffic or processes.
- The interface uses neutral wording ("flagged for review"), not "malicious" or "safe".
- A rule that needs process information is skipped for connections whose process is unknown, and does not produce a finding.

### Proposed Rules

| ID | Severity | Condition | Example explanation |
|---|---|---|---|
| DET-001 | Warning | The process executable is located in a world-writable temporary directory (`/tmp`, `/var/tmp`, `/dev/shm`). | "Process `x` (PID 1234) runs from `/tmp/x`. Programs in temporary directories are a common sign of downloaded or dropped code." |
| DET-002 | Warning | The process executable was deleted from disk while still running. | "Process `x` (PID 1234) is running from a file that no longer exists on disk." |
| DET-003 | Info | A socket listens on all interfaces (`0.0.0.0` or `::`), making it reachable from other machines on the network (subject to firewall rules). | "Process `x` listens on port 8080 on all network interfaces." |
| DET-004 | Info | An outgoing connection uses a remote port that is not in the common-ports list. | "Process `x` is connected to 203.0.113.5 on port 4444, which is not a commonly used service port." |
| DET-005 | Warning | A single process has established connections to more than N distinct remote IP addresses in one snapshot. | "Process `x` is connected to 74 different remote addresses." |

### Rules Considered and Not Proposed

- **Unknown process with an external connection:** without elevated privileges this would flag most system services, producing noise.
- **Known-bad IP or domain lists:** require external data (excluded by D8).

### Open Questions

- DET-004 common-ports list. Proposed default: 22, 53, 80, 443, 853, 993, 995, 465, 587, 123, 5353.
- DET-005 threshold N. Proposed default: 50.
- Should DET-003 exclude well-known system services (e.g. CUPS on port 631)?

---

## Non-Functional Requirements — Performance

**Status:** Proposed — awaiting Product Owner approval

Targets apply to release builds on the reference machine defined in
`docs/DEVELOPMENT.md` §4.1, measured with the method in §4.2. "Snapshot" means one
complete collection cycle in `silentwire-core`: reading socket tables and resolving
owners, plus process attribution once M2 is implemented.

| ID | Target | Measured with | First measured in |
|---|---|---|---|
| NFR-001 | Snapshot duration with 1,000 sockets: median ≤ 20 ms, 95th percentile ≤ 50 ms. | `scripts/socket-load.py --count 1000` + `silentwire-probe --bench 30` | M1 (sockets only), M2 (with processes) |
| NFR-002 | Snapshot duration with 10,000 sockets: 95th percentile ≤ 250 ms. | `scripts/socket-load.py --count 10000` + `silentwire-probe --bench 30` | M1, M2 |
| NFR-003 | Desktop application average CPU ≤ 2% of one core over 5 minutes, with 500 sockets generated by `socket-load.py --count 500` in addition to the machine's normal sockets, window open and idle. | `scripts/measure-process.sh <pid> 300` | M3 |
| NFR-004 | Desktop application peak resident memory ≤ 150 MB with 1,000 sockets after 5 minutes. | `scripts/measure-process.sh <pid> 300` (`VmHWM`) | M3 |
| NFR-005 | UI responsiveness during refresh with 5,000 sockets: 95th percentile frame time ≤ 33 ms and no frame longer than 100 ms. | Frame timing statistics built into the desktop application, enabled by a debug setting. The sampling window (which frames count as "during refresh") is defined in the M3 plan before implementation. | M3 |
| NFR-006 | The application creates no network sockets (`AF_INET`/`AF_INET6`). | `strace -f -e trace=socket,connect,sendto,sendmsg <command>` shows no `AF_INET`/`AF_INET6` socket calls for the whole run; for the desktop app, additionally `ss -tunap \| grep silentwire` returns no lines | M1 (probe), M3 (desktop app) |

### Rationale

- A 2-second refresh interval leaves ample time for a ≤ 250 ms snapshot at 10,000
  sockets; typical desktops have fewer than 500 sockets (the reference machine had
  about 100 when this was written).
- 150 MB allows for the OpenGL context and font atlas used by egui.
- 33 ms corresponds to 30 frames per second.
