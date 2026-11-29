# M8 — Known Processes: Implementation Plan

**Status:** Implemented and accepted (2026-11-28, D68). Approved (2026-11-28, D63: list as proposed; NFR re-measurement skipped; `.deb` 0.2.0)
**Requirements:** FR-005 (approved, D62, D63)
**Architecture:** data and matching in `silentwire-core`, display in `silentwire`
(`view.rs`); after the reviews (D66, D67) the process scan also records the identity
of known programs' running files and the helper protocol carries it (`SWH2`)
**Branch:** `m8-known-processes` (from `master` after M7)

## 1. Scope

### In scope

- New module `silentwire-core/src/known.rs`: the built-in list (§4) and a pure
  matching function.
- `view.rs`: the Process cell hover text gets one block per listed process.
- Tests (§6), README note, FR-005 status update.
- Version 0.2.0 and rebuilt `.deb` for the Product Owner to reinstall (D63).
- After the security reviews (D65, D66): the process scan also records the identity
  (device, inode) of each running executable file; the helper protocol carries it
  (version `SWH2`); a description is verified only if the running file is the file
  at the expected path on this system. A first namespace-based fix (D65) was
  replaced because it could be bypassed and never verified strictly confined snaps.

### Out of scope

- Detection rule for mismatches (D62), user-editable lists, online lookups (D8).
- Interpreter-run programs (e.g. `unattended-upgrade`, a Python script).

## 2. What the User Will See

(As implemented; the draft showed slightly different wording.)

Hover over `avahi-daemon (1269)` with Show all processes active:

```
PID 1269: avahi-daemon

avahi-daemon: Local network discovery (mDNS/DNS-SD, like Apple Bonjour): resolves
.local names and finds printers, scanners and media devices. UDP 5353 is …
```

Same process without Show all processes (path unreadable):

```
PID 1269: avahi-daemon

avahi-daemon (identified by name only, not verified): Local network discovery …
```

A process named `sshd` running from `/tmp/x`:

```
PID 4242: sshd

sshd: unexpected location `/tmp/x` (expected `/usr/sbin/sshd`). This can be a
separate installation or a program using a familiar name.
```

## 3. Design (as implemented)

```rust
// silentwire-core/src/known.rs
pub struct KnownProcess {
    pub name: &'static str,             // comm, ≤ 15 bytes
    pub paths: &'static [&'static str], // exact, or one `*` = one path segment
    pub description: &'static str,
}

pub enum Recognition {
    Verified(&'static KnownProcess),       // same name, path and file (D66)
    NameOnly(&'static KnownProcess),       // path or file identity unknown
    Replaced(&'static KnownProcess),       // file deleted while running
    DifferentFile(&'static KnownProcess),  // e.g. a container's own copy
    NotComparable(&'static KnownProcess),  // expected file unreadable here
    UnexpectedPath { entry: &'static KnownProcess, path: Arc<str> }, // exe differs
}

pub fn recognize(process: &Process, files: &mut FileIds) -> Option<Recognition>;
pub fn explanation(recognition: &Recognition) -> String; // display-ready text
```

- Lookup by exact `comm` match over a static slice (about 30 entries; a linear scan
  is cheaper than any map at this size). No new dependencies.
- Path pattern: `*` matches exactly one non-empty segment other than `.` and `..`
  (snap revision numbers such as `/snap/firefox/*/usr/lib/firefox/firefox`). No other
  wildcards.
- Both `/lib/…` and `/usr/lib/…`, `/sbin/…` and `/usr/sbin/…` are listed where they
  apply: the reference machine has no merged `/usr` (checked 2026-11-28), newer Ubuntu
  releases do.
- `view::process_hint` appends the distinct explanations after an empty line:
  unexpected locations, then different or replaced files (both taken from all
  processes of the socket), then descriptions of the listed processes; at most 5,
  then "and N more descriptions or warnings". De-duplication uses a hash set and
  only shown texts are stored. The hint is built once per snapshot (every 2 s) on
  the collector thread, not per frame.
- The actual path is escaped, shortened and quoted with the shared `text` functions
  (`quoted_path`, moved there from `detect`); names and descriptions are constants.

## 4. Proposed List (for review)

Paths are those the kernel reports in `/proc/<pid>/exe`. `[u]` means both the `/x`
and `/usr/x` forms are listed.

| Name (comm) | Expected path(s) | Description |
|---|---|---|
| `systemd` | `[u]/lib/systemd/systemd` | Service manager. Holds listening sockets for socket-activated services and starts the service on the first connection. |
| `avahi-daemon` | `/usr/sbin/avahi-daemon` | Local network discovery (mDNS/DNS-SD, like Apple Bonjour): resolves `.local` names, finds printers, scanners and media devices. UDP 5353 is the mDNS port; a random UDP port carries its own queries. |
| `systemd-resolve` | `[u]/lib/systemd/systemd-resolved` | Local DNS resolver. Programs send name lookups to 127.0.0.53:53; it forwards them to your network's DNS servers. |
| `NetworkManager` | `/usr/sbin/NetworkManager` | Manages network connections (Wi-Fi, Ethernet, VPN). UDP 68 → 67 is DHCP: obtaining or renewing this computer's IP address from the router. |
| `dhclient` | `[u]/sbin/dhclient` | DHCP client: obtains this computer's IP address from the router (UDP 68 ↔ 67). |
| `systemd-network` | `[u]/lib/systemd/systemd-networkd` | Network configuration service (mostly servers); may run DHCP (UDP 68). |
| `dnsmasq` | `/usr/sbin/dnsmasq` | Small DNS and DHCP server, usually started by NetworkManager, libvirt or LXD for a hotspot or virtual machines. |
| `systemd-timesyn` | `[u]/lib/systemd/systemd-timesyncd` | Keeps the clock correct using NTP time servers (UDP 123), `ntp.ubuntu.com` by default. |
| `chronyd` | `/usr/sbin/chronyd` | Keeps the clock correct using NTP time servers (UDP 123); may also listen on 323 on loopback for its control tool. |
| `ntpd` | `/usr/sbin/ntpd` | Keeps the clock correct using NTP time servers (UDP 123). |
| `cupsd` | `/usr/sbin/cupsd` | Printing system. Normally listens on TCP 631 on loopback only (the local printer web interface). |
| `cups-browsed` | `/usr/sbin/cups-browsed` | Finds printers shared on the local network and adds them to the printing system; listens on UDP 631. |
| `sshd` | `/usr/sbin/sshd` | OpenSSH server: allows remote logins on TCP 22. Present only if `openssh-server` is installed. |
| `rpcbind` | `[u]/sbin/rpcbind` | Maps RPC services to ports (port 111), needed for NFS file sharing. |
| `smbd` | `/usr/sbin/smbd` | Samba file and printer sharing with Windows computers (TCP 445, 139). |
| `nmbd` | `/usr/sbin/nmbd` | Samba name service for Windows network browsing (UDP 137, 138). |
| `snapd` | `/usr/lib/snapd/snapd`, `/snap/snapd/*/usr/lib/snapd/snapd`, `/snap/core/*/usr/lib/snapd/snapd` (added after review, D64) | Snap package service: checks for and downloads snap updates from the Snap Store over HTTPS. |
| `packagekitd` | `/usr/lib/packagekit/packagekitd`, `/usr/libexec/packagekitd` (22.04+, added after review, D64) | Software update backend for Ubuntu Software and Software Updater; downloads package lists and updates. |
| `fwupd` | `/usr/libexec/fwupd/fwupd`, `/usr/lib/fwupd/fwupd` | Firmware update service; downloads firmware metadata from the Linux Vendor Firmware Service (LVFS). |
| `geoclue` | `/usr/libexec/geoclue`, `/usr/lib/geoclue-2.0/geoclue` | Location service for applications; may contact an online Wi-Fi location service. |
| `goa-daemon` | `/usr/libexec/goa-daemon`, `/usr/lib/gnome-online-accounts/goa-daemon` | GNOME Online Accounts: keeps signed-in accounts (Google, Microsoft, Nextcloud…) connected. |
| `gnome-shell` | `/usr/bin/gnome-shell` | The desktop itself. Network use comes from extensions, weather and similar features. |
| `dockerd` | `/usr/bin/dockerd`, `/snap/docker/*/bin/dockerd` (added in M9, D71) | Docker engine: runs containers and downloads images from registries. |
| `docker-proxy` | `/usr/bin/docker-proxy`, `/usr/libexec/docker/docker-proxy`, `/snap/docker/*/bin/docker-proxy` (added in M9, D71) | Forwards a published container port; one listener per published port. |
| `containerd` | `/usr/bin/containerd`, `/snap/docker/*/bin/containerd` (added in M9, D71) | Container runtime used by Docker. |
| `chrome` | `/opt/google/chrome/chrome`, `/opt/google/chrome-beta/chrome`, `/opt/google/chrome-unstable/chrome` (added after review, D64), `/snap/chromium/*/usr/lib/chromium-browser/chrome` | Google Chrome or Chromium web browser. Many HTTPS connections (TCP 443, and UDP 443 for QUIC); UDP 5353 for finding cast devices. |
| `firefox` | `/usr/lib/firefox/firefox`, `/snap/firefox/*/usr/lib/firefox/firefox` | Firefox web browser. Many HTTPS connections (TCP 443, and UDP 443 for HTTP/3). |
| `Socket Process` | same as `firefox`, plus the `thunderbird` paths (added in M9, D71) | Network process of Firefox or Thunderbird: the browser or mail client makes its web connections from here. |
| `thunderbird` | `/usr/lib/thunderbird/thunderbird`, `/snap/thunderbird/*/usr/lib/thunderbird/thunderbird` | Thunderbird mail client: mail servers (IMAP 993, SMTP 465/587) and HTTPS. |
| `code` | `/usr/share/code/code`, `/snap/code/*/usr/share/code/code` | Visual Studio Code editor; connects for extensions, updates and telemetry; extensions may open local ports. |

To keep or drop entries, edit this table before approval; the implementation follows it.

## 5. Dependencies

None. No new crates, no system packages.

## 6. Testing Strategy

- `known.rs` unit tests:
  - verified, different file, replaced (same or other device), not comparable, name
    only, unexpected path, unlisted;
  - `*` matches exactly one segment (not zero, not `a/b`);
  - name matching is exact and case-sensitive.
- List sanity test: names unique, ≤ 15 bytes; paths absolute and free of `..`;
  descriptions non-empty and single-paragraph.
- `view.rs` tests:
  - hover text for each case;
  - several processes on one socket;
  - a hostile path (control characters, very long) stays escaped and bounded.
- Live check on the reference machine: hover `chrome` (own process, verified) and
  `avahi-daemon` without and with Show all processes.
- `scripts/check.sh` (fmt, clippy, tests, deny).

## 7. Acceptance Criteria

- All FR-005 acceptance criteria pass by the tests above and the live check.
- Definition of Done (DEVELOPMENT.md §1); architecture, code and security reviews
  done; critical/high findings fixed.
- No performance re-measurement (D63): per snapshot, each process of each socket is
  compared with about 30 names; the scan adds one `stat` and one `readlink` per
  process whose executable is at an expected path, and the window one `stat` per
  distinct expected path; each recognised row stores a copy of its description
  (150–300 bytes) in its hover text. For a few hundred browser sockets that is tens
  of KB. The NFR load script's sockets belong to `python3`, which is not listed, so a
  re-measurement would not exercise this code anyway.

## 8. Decisions Requiring Approval

1. Approve FR-005 and this plan, including the list in §4 (edit as wanted).
2. Skip the NFR re-measurement (recommended; negligible cost, as with D46).
3. Package: rebuild the `.deb` with a version bump and let the Product Owner reinstall
   it (optional; recommended only if you use the installed package day to day).
