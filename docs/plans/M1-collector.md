# M1 — Socket Collector: Implementation Plan

**Status:** Approved (2026-11-27)
**Requirements:** FR-001 (sockets and owner parts), NFR-001 and NFR-002 (sockets only), NFR-006 (probe)
**Architecture review:** findings from the M0 architecture review are incorporated (see the M0 completion report).
**Branch:** `m1-collector` (created from `master` after M0 was merged)

## 1. Scope

### In scope

- A Cargo workspace with two crates: `silentwire-core` (library) and
  `silentwire-probe` (development command-line tool).
- Collection of all TCP and UDP sockets, IPv4 and IPv6, in the current network
  namespace, in every state, including LISTEN, TIME_WAIT and loopback.
- For each socket: protocol, IP version, local address and port, remote address and
  port (or explicit "none"), state, owner UID (or explicit unknown), username
  (or explicit unknown).
- `silentwire-probe`: prints the snapshot; `--bench N` measures snapshot duration.
- Scripts: `check.sh` (mandatory checks), `compare-ss.sh` (FR-001 validation),
  `socket-load.py` (load generation for NFR-001/002).
- Workspace configuration: `rust-toolchain.toml`, shared lint settings, `deny.toml`.

### Out of scope

- Process name and PID (M2). The data model contains no process fields until M2.
- Any GUI code or GUI dependency (M3).
- Filtering (FR-002) and detection (FR-003).
- `scripts/measure-process.sh` (first needed in M3).

## 2. Deliverables

| Deliverable | Description |
|---|---|
| `Cargo.toml`, `Cargo.lock` | Workspace manifest with shared lints; lockfile committed |
| `rust-toolchain.toml` | Pinned Rust version with `rustfmt` and `clippy` |
| `deny.toml` | Dependency policy: licenses, sources, advisories |
| `crates/silentwire-core` | Library: model, parser, collector, owner resolver |
| `crates/silentwire-probe` | Development tool, not packaged |
| `scripts/check.sh` | Runs every mandatory check from `docs/DEVELOPMENT.md` §2 |
| `scripts/compare-ss.sh` | Normalises probe and `ss -tuna` output and shows differences |
| `scripts/socket-load.py` | Opens N loopback TCP sockets (standard library only) |
| Documentation updates | `ARCHITECTURE.md`, `ROADMAP.md`, `README.md` (build instructions) |

## 3. Workspace Structure

```
silentwire/
├── Cargo.toml                  # [workspace], edition 2024, [workspace.lints]
├── Cargo.lock
├── rust-toolchain.toml
├── deny.toml
├── clippy.toml                 # allow unwrap/expect inside #[test] functions only
├── crates/
│   ├── silentwire-core/
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── lib.rs          # public API: collect_snapshot()
│   │   │   ├── model.rs        # Snapshot, Socket, Protocol, IpVersion, State, Owner
│   │   │   ├── procnet.rs      # pure parser: file text → socket records
│   │   │   ├── collect.rs      # reads the four /proc/net files with a size limit
│   │   │   ├── owner.rs        # /etc/passwd parser and UID → username cache
│   │   │   └── error.rs        # error type (hand-written, no extra crate)
│   │   └── tests/
│   │       ├── fixtures/       # synthetic /proc/net files
│   │       ├── parse_fixtures.rs
│   │       └── live_sockets.rs
│   └── silentwire-probe/
│       ├── Cargo.toml
│       └── src/main.rs
└── scripts/
    ├── check.sh
    ├── compare-ss.sh
    └── socket-load.py
```

Design notes, explained for a backend engineer:

- `procnet.rs` is a pure function from text to records, like a request parser. It does
  no I/O, so tests need neither a real system nor mocks.
- `collect.rs` is the only module that reads files. It is the thin I/O layer.
- `owner.rs` separates parsing `/etc/passwd` (pure function) from reading it, so tests
  use fixture text instead of the real file.
- The probe is a separate binary so the library never prints, parses arguments or exits.

### Data model (summary)

```rust
pub struct Socket {
    pub protocol: Protocol,          // Tcp | Udp
    pub family: IpFamily,            // V4 | V6: the socket family (which /proc file)
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,  // None = not connected (listening/unconnected)
    pub state: State,                // Listen, Established, TimeWait, ... | Unknown(code)
    pub owner: Owner,
    pub inode: Option<u64>,          // None when the kernel reports 0: the socket
                                     // cannot be attributed to a process (M2)
}

pub enum Owner {
    Known { uid: u32, username: Option<String> },  // None: display the numeric UID
    Unknown,                         // e.g. TIME_WAIT sockets have no owner
}
```

`Option`/`enum` types force every consumer (probe now, GUI later) to handle missing
data explicitly, which is how FR-001's "explicitly marked as unknown" is enforced at
compile time.

Definitions:

- **Family** is the socket family, i.e. the file the socket came from (`tcp`/`udp` =
  IPv4, `tcp6`/`udp6` = IPv6). IPv4-mapped addresses in IPv6 sockets
  (`::ffff:192.0.2.1`) keep family V6 and are displayed in that mapped form, as `ss`
  does. A V6 listener on `::` may also accept IPv4 connections.
- **Owner unknown** applies to kernel timewait minisockets: TIME_WAIT sockets and
  orphaned FIN-WAIT-2 sockets printed in the 12-field timewait layout, for which the
  kernel always reports UID 0 and inode 0. Other states keep the reported UID, even
  when the inode is 0 (orphaned full sockets, request sockets).

### Snapshot and error behaviour

```rust
pub struct Snapshot {
    pub sockets: Vec<Socket>,
    pub sources: Vec<SourceStatus>,  // one per /proc/net file
}
pub struct SourceStatus {
    pub file: SourceFile,            // Tcp, Tcp6, Udp, Udp6
    pub outcome: SourceOutcome,      // Read { parse_errors } | Absent | Failed(reason)
}
```

- A missing `tcp6`/`udp6` file (IPv6 disabled) is reported as `Absent`, not as an error.
- Any other failure to read a file is recorded as `Failed` for that file; the sockets
  from the other files are still returned.
- Malformed lines are skipped and counted in `parse_errors`.
- `collect_snapshot()` itself never fails, so the UI always has something to show along
  with an explicit statement of what could not be read.

## 4. Dependencies

### Runtime crates

**None.** M1 uses only the Rust standard library.

With ADR-0006 option A (proposed), usernames are read from `/etc/passwd`. If option B
is chosen instead, M1 would add `nix` (`default-features = false`,
`features = ["user"]`; transitive: `libc`, `bitflags`, `cfg-if`, `cfg_aliases`).

Deliberately **not** used:

- `procfs`: the four files are simple to parse; a hand-written parser is about
  150 lines, fully tested, and avoids a larger dependency tree.
- `thiserror`, `anyhow`, `clap`, `serde`: not needed for the M1 surface; standard
  library equivalents are sufficient.

### Development crates

None.

### Developer tools

| Tool | Purpose | Installed by |
|---|---|---|
| `rustup` | Installs and pins the Rust toolchain | Script from `https://sh.rustup.rs` |
| Rust stable (`rustc`, `cargo`, `rustfmt`, `clippy`) | Compiler, build tool, formatter, linter | `rustup` |
| `cargo-deny` | Advisory, license and source checks | `cargo install --locked` |

Already present on the reference machine and used as-is: `gcc` 9.4 (Rust uses the
system C compiler as its linker), `curl`, `python3` (3.8, standard library only),
`ss` (iproute2).

## 5. Rust Toolchain Compatibility with Ubuntu 20.04

| Requirement of the `x86_64-unknown-linux-gnu` target | Reference machine | Result |
|---|---|---|
| glibc ≥ 2.17 | 2.31 | Compatible |
| Linux kernel ≥ 3.2 | 5.4 | Compatible |
| A C linker (`cc`) | gcc 9.4 | Compatible |

- `rustup` and the toolchain install entirely under `~/.rustup` and `~/.cargo`; no
  system packages and no `sudo`.
- Edition 2024 requires Rust 1.85 or later; any current stable release satisfies this.
- The exact version installed is recorded in `rust-toolchain.toml` and becomes the
  minimum supported Rust version. Upgrading it later requires approval.
- Binaries built on Ubuntu 20.04 link against glibc 2.31 and therefore also run on
  later Ubuntu releases.

## 6. Installation Commands (to be run only after approval)

```bash
# 1. Download the rustup installer and inspect it before running.
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o "$SCRATCH/rustup-init.sh"
less "$SCRATCH/rustup-init.sh"

# 2. Install the stable toolchain for the current user only.
#    --no-modify-path: do not edit ~/.profile or ~/.bashrc (see decision below).
sh "$SCRATCH/rustup-init.sh" -y \
   --profile minimal \
   --default-toolchain stable \
   --component rustfmt --component clippy \
   --no-modify-path

# 3. Make cargo available in the current shell.
. "$HOME/.cargo/env"
rustc --version && cargo --version

# 4. Install cargo-deny (compiled from source, pinned dependencies).
cargo install --locked cargo-deny
cargo deny --version

# No crates are downloaded for M1 (no dependencies).
```

`$SCRATCH` is a temporary directory. If any step needs a system package (`apt`), I will
stop and ask for approval.

## 7. Automated Testing Strategy

### Unit tests (`procnet.rs`, `owner.rs`, `model.rs`)

Table-driven tests covering:

- IPv4 address decoding (the kernel prints addresses as hexadecimal in host byte order,
  e.g. `0100007F` → `127.0.0.1`).
- IPv6 address decoding (four 32-bit words, each in host byte order), including
  `::1`, `::` and IPv4-mapped addresses.
- Port decoding.
- Every TCP state code `01`–`0C` mapped to the `ss` state names; unrecognised codes
  produce `State::Unknown(code)`, never a panic.
- UDP state mapping (`07` → UNCONN, `01` → ESTAB).
- Remote address `0.0.0.0:0` / `[::]:0` → `remote: None`.
- Timewait minisockets (TIME_WAIT, FIN-WAIT-2 in 12-field layout) → `Owner::Unknown`,
  not root. Orphaned full sockets and request sockets with inode 0 keep their UID and
  get `inode: None`.
- Header line skipped; empty file; trailing whitespace.
- Malformed lines (missing fields, invalid hexadecimal, wrong address length, overflow)
  are skipped and counted in the snapshot's parse-error counter; the remaining lines
  are still returned.
- `/etc/passwd` parsing: normal entries, comments, blank lines, malformed lines
  (skipped), duplicate UIDs (first entry wins, as in `getent`), non-UTF-8 bytes
  (replaced, not panicking).
- Username cache: UID not in `/etc/passwd` → `username: None` (displayed as the UID); the file is re-read only when its
  modification time changes.

### Fixture tests (`tests/parse_fixtures.rs`)

Synthetic `/proc/net/{tcp,tcp6,udp,udp6}` files in the exact kernel format, using
documentation address ranges only (`192.0.2.0/24`, `198.51.100.0/24`, `2001:db8::/32`).
No data captured from the reference machine is committed.

### Live integration tests (`tests/live_sockets.rs`)

Run against the real kernel as the current user:

- A TCP listener on `127.0.0.1:0` appears as LISTEN with the current UID and username.
- A connected TCP pair appears as two ESTABLISHED sockets with matching addresses.
- Closing the client side first produces a TIME_WAIT socket with `Owner::Unknown`.
- A bound UDP socket appears as UNCONN; a connected UDP socket shows its remote address.
- The same checks on `::1`; skipped with a printed reason if IPv6 loopback is disabled.
- UID 0 resolves to `root`.
- A missing source file is reported as `Absent` (tested with a temporary directory
  standing in for `/proc/net`).

### Probe tests

- Output formatting, including escaping of control characters in usernames.
- `--bench` argument parsing and statistics (min, median, p95, max) on known inputs.

## 8. Manual Validation Commands

```bash
# Mandatory checks
scripts/check.sh

# FR-001 socket list and owners: automated comparison with ss
scripts/compare-ss.sh          # probe, then `ss -tunae`, then probe again; 3 rounds

# FR-001 usernames: spot check against the system database
cargo run --release -p silentwire-probe
getent passwd <uid>            # for each distinct UID shown

# NFR-001 / NFR-002 (sockets only)
python3 scripts/socket-load.py --count 1000 &
cargo run --release -p silentwire-probe -- --bench 30
kill %1
python3 scripts/socket-load.py --count 10000 &
cargo run --release -p silentwire-probe -- --bench 30
kill %1

# NFR-006: no network sockets created by the probe during a whole run
strace -f -e trace=socket,connect,sendto,sendmsg \
  target/release/silentwire-probe --bench 30 2>&1 | grep -E 'AF_INET6?'
                               # expected: no output

# No privileges
id -u                          # expected: non-zero
```

`compare-ss.sh` works as follows:

1. Runs the probe, then `ss -tunae`, then the probe again.
2. Normalises all listings to `protocol state local remote owner`, removing the
   `%interface` suffix that `ss` adds for sockets bound to a device (not available in
   `/proc/net`).
3. Interprets `ss` owners: a `uid:<n>` field means UID n; a `timer:(timewait,...)`
   field means a timewait minisocket with unknown owner; otherwise UID 0 (`ss` omits
   `uid:0`). SYN-RECV owners are not compared (`/proc` shows the listener's UID, `ss`
   none).
4. Treats sockets present in **both** probe runs as stable, and reports every stable
   socket that is missing from `ss` or has a different state or owner.

## 9. Acceptance Criteria for M1

1. `silentwire-core` returns a snapshot of all TCP and UDP sockets, IPv4 and IPv6, in
   the current network namespace, including LISTEN, TIME_WAIT and loopback.
2. Every socket has protocol, IP version, local address and port, remote address and
   port or explicit none, and state; unrecognised states are explicitly marked.
3. Every socket has an owner UID or explicit unknown, and a username or explicit unknown.
4. `compare-ss.sh` reports no differences for stable sockets in each of three rounds on
   the reference machine (sockets not present in both probe runs are excluded as
   timing effects).
5. UIDs match `ss -tunae` (via `compare-ss.sh`); usernames match `getent passwd` for
   every UID present in `/etc/passwd`; other UIDs are displayed numerically.
6. The probe runs as a normal user. Neither crate executes external commands
   (verified by review).
7. Malformed input never causes a panic (verified by tests).
8. NFR-001 and NFR-002 are measured for socket collection and the results reported
   (as measurements only, unless the NFRs have been approved); NFR-006 is verified for
   the probe with `strace`.
9. All mandatory checks pass and the Definition of Done is met.

Process name and PID (remaining FR-001 criteria) are delivered in M2; the refresh and
UI criteria in M3.

## 10. Security Considerations

- **Privilege:** reads only world-readable files under `/proc/net`; no root, no
  capabilities.
- **Untrusted input:** `/proc/net` content is kernel-generated but parsed defensively:
  each file read is limited to 64 MiB (about 400,000 sockets), all integers are parsed
  with overflow checks, no slice indexing that can panic.
- **Terminal output:** usernames come from `/etc/passwd`, which administrators and
  installed packages can write, and may contain control characters; the probe escapes non-printable characters to prevent terminal
  escape-sequence injection. The same rule will apply to process names in M2.
- **Unsafe code:** `#![forbid(unsafe_code)]` in both crates; there are no dependencies,
  so no `unsafe` code beyond the Rust standard library.
- **Username source:** `/etc/passwd` is world-readable and parsed defensively (size
  limit, no panics). No NSS modules are loaded into the process (ADR-0006).
- **Network:** neither crate opens network sockets (NFR-006). `cargo deny` and
  `cargo build` access the network at development time only.
- **Supply chain:** `Cargo.lock` committed; all builds use `--locked`; `deny.toml`
  allows crates.io as the only source and a permissive license list (MIT, Apache-2.0,
  BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib). Duplicate crate versions are a
  warning, not an error, because GUI dependency trees in M3 commonly contain them.
- **Installer trust:** `rustup` is downloaded over HTTPS and inspected before running.
  rustup verifies toolchain checksums but does not verify signatures by default.
- **Privacy:** test fixtures use documentation address ranges; no real connection data
  from the reference machine is committed.

## 11. Known Limitations

- Snapshot-based: connections that open and close between snapshots are missed.
- The four `/proc/net` files are read one after another, not atomically; a socket can
  change state between reads.
- Only the current network namespace is visible (no container sockets).
- TIME_WAIT sockets have no owner; their owner is shown as unknown.
- The device a socket is bound to (shown by `ss` as `%lo`) is not available.
- Accounts that exist only through NSS (systemd dynamic users, LDAP/SSSD) are
  displayed by numeric UID (ADR-0006).
- Address decoding uses the kernel's native byte order; tested on x86_64 only.
- Records without an inode (timewait minisockets, request sockets, orphaned sockets)
  are not de-duplicated and may rarely appear twice while the table changes during
  reading.
- Owner names that are literally `0`-style numbers or `unknown` look the same as the
  UID fallback and the unknown marker in the probe output.
- No process information until M2.

## 12. Implementation Notes and Deviations

- The public API is `Collector::new()` / `Collector::snapshot()` instead of a free
  function `collect_snapshot()`, so the username cache persists between snapshots.
- `error.rs` was not needed: `Collector::snapshot()` never fails as a whole and
  per-table failures are reported as `SourceOutcome::Failed(reason)`.
- After review: a table over the size limit is reported as
  `SourceOutcome::Truncated` and its leading sockets are kept, instead of discarding
  the whole table; records are de-duplicated by (protocol, family, inode).
- After review: orphaned FIN-WAIT-2 sockets are also timewait minisockets with UID 0
  and are shown with an unknown owner (confirmed on the reference machine).
- The probe additionally escapes invisible Unicode format characters (bidirectional
  overrides, zero-width characters) and rejects non-UTF-8 arguments.
- `deny.toml` bans network-client and TLS crates as a tripwire for NFR-006.
- `compare-ss.sh` takes four listings per round (probe, ss, probe, ss) and checks
  stable sockets in both directions, and it also compares inode numbers, which makes
  the match stricter than planned.
- `scripts/socket-load.py` creates exactly N sockets (an extra listener is added when
  N is even).
- Rust 1.100.0 is pinned; rustup downloaded it once more under its version name
  although the same version was installed as `stable`.

## 13. Decisions

All decisions required for M1 were taken on 2026-11-27 (`docs/DECISIONS.md` D15–D22):
`/etc/passwd` username resolution with UID fallback, toolchain and `cargo-deny`
installation without modifying shell startup files, approved NFRs, and the start of M1.
