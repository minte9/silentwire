# SilentWire

A local-first, open-source desktop application that helps Ubuntu users see which
applications are communicating over the network and highlights potentially suspicious
activity with a plain-language explanation.

SilentWire runs as a normal user, sends no data anywhere, and never blocks traffic.

**Status:** early development. The desktop window shows live connections with their
users and processes, with filtering and suspicious-activity detection, and installs as
a Debian package.

## Installing (Ubuntu 20.04 or later, amd64)

Building needs the development setup described under "Building and Checking" below
(Rust toolchain, `cargo-deny`, network access for its advisory check), plus
`dpkg-deb` and `desktop-file-validate` (Ubuntu packages `dpkg` and
`desktop-file-utils`).

```bash
scripts/build-deb.sh               # builds and verifies target/deb/silentwire_0.6.0_amd64.deb
dpkg-deb -I target/deb/silentwire_0.6.0_amd64.deb      # review before installing:
dpkg-deb -c target/deb/silentwire_0.6.0_amd64.deb      # package info and file list
(cd target/deb && sha256sum -c silentwire_0.6.0_amd64.deb.sha256)  # unchanged since build
sudo apt install ./target/deb/silentwire_0.6.0_amd64.deb
```

Start **SilentWire** from the application menu (or run `silentwire`). It runs as your
user; installing only copies files (no install scripts, no services, no files with
special permissions; the package adds a polkit rule that lets an administrator
approve "Show all processes", see below). Remove it with `sudo apt remove silentwire`. SilentWire itself stores
no data; the system graphics driver may keep a shader cache in `~/.cache`. Licence
texts are in `/usr/share/doc/silentwire/`. SilentWire refuses to start as root
(`sudo silentwire`); it is designed to run as your normal user.

**Show all processes.** Normally the process column shows "unknown" for connections
of other users and system services, because Linux hides that information from normal
users. Click **Show all processes…** in the status bar and enter an administrator
password: a small separate helper then reads this information with read-only rights
(as user `nobody`), while the window keeps running as you. It asks for the password
every time, and stops when you click **Stop** or close the window. Processes inside
containers remain invisible. This works only in the installed package.

The full installation checklist (verification, use, removal) is in
`docs/DEVELOPMENT.md` §5.

## Running the Desktop Application (development)

```bash
. "$HOME/.cargo/env"                       # if cargo is not on PATH
cargo run --release -p silentwire          # opens the SilentWire window
```

It runs as your normal user and refreshes every 2 seconds. The filter bar narrows the
list by protocol, IP version, state and loopback, and the search field finds process
names, PIDs, users, UIDs, addresses and ports. The FLAG column marks connections
flagged for review (hover for the explanation); "Flagged only" shows just those.
Rules DET-001 to DET-011 (see `docs/REQUIREMENTS.md`, FR-003) cover programs in
temporary or hidden home directories, deleted program files, listeners on all
interfaces, uncommon public ports, many remote addresses, network connections used as
a program's standard input or output (remote shells), shells and netcat with network
connections, and familiar program names at unexpected locations. Connections of other users'
and protected processes show the process as "unknown" (hover for an explanation).
Hovering over a process also explains common Ubuntu programs (for example
`avahi-daemon`, `systemd-resolved`, `NetworkManager`). The explanation counts as verified
only when the program runs its usually installed file; otherwise it is marked as not
verified (identified by name only, a different or replaced file) or as an "unexpected
location".

**History (FR-006).** SilentWire remembers which programs use the network and which
ports are opened for listening. During the first 10 minutes of monitoring it only learns;
after that, a program using the network for the first time (DET-010) or a new
listening port (DET-011) is flagged as Info. Every flag is also recorded: the
`History` button shows recorded flags, newest first, with times in UTC. Everything
stays in one private file, `~/.local/share/silentwire/history.sqlite3` (only your user
can read it). Flags are kept for 30 days (at most 10,000) and the list of known
programs and listeners for 90 days after last use. `Clear history…` deletes everything
and restarts learning; deleting the `~/.local/share/silentwire` folder does the same.
`silentwire --no-history` runs without creating or writing the file.

**Notifications (FR-007).** While SilentWire runs, also minimized, a desktop
notification appears when a Warning (for example a remote shell) or new network
activity (DET-010, DET-011) shows up. Several at once are combined; there is at most
one every 10 seconds and 20 per hour, and the same finding is not repeated within an
hour. Findings already present at start are not notified. The `Notify` checkbox turns
them off for the current run; `silentwire --no-notifications` for a whole run. GNOME
shows notifications on the lock screen by default, including their text; this can be
turned off in Settings → Notifications.

**Start at login (FR-008).** The `Start at login` checkbox (installed package only, off
by default) writes `~/.config/autostart/silentwire.desktop`, so SilentWire starts
minimized when you log in; unticking it removes the file. An entry with that name
that SilentWire did not write is never changed. `silentwire --minimized` starts with
the window minimized. Closing the window still stops SilentWire until the next login.

Tested in GNOME on X11 (Ubuntu 20.04).

## Building and Checking (development)

Requires the Rust toolchain installed per user via `rustup` (the version is pinned in
`rust-toolchain.toml`) and `cargo-deny`. No root privileges are needed.

```bash
. "$HOME/.cargo/env"                       # if cargo is not on PATH
scripts/check.sh                           # all mandatory checks
cargo run --release -p silentwire-probe    # print a socket snapshot
scripts/compare-ss.sh                      # validate the snapshot against `ss`
```

Performance measurement tools (`socket-load.py`, `measure-process.sh`,
`SILENTWIRE_FRAME_STATS=1`) are described in `docs/DEVELOPMENT.md` §4.2.

## Documentation

- [Product definition](docs/PRODUCT.md)
- [Requirements](docs/REQUIREMENTS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [Development standards](docs/DEVELOPMENT.md)
- [Decision log](docs/DECISIONS.md)
- [Architecture decision records](docs/adr/)

## License

MIT — see [LICENSE](LICENSE).
