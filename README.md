# SilentWire

SilentWire is a small, open-source desktop application for Ubuntu that shows **which
programs on your computer are using the network**, and points out activity that may
deserve a closer look — with a plain-language explanation of why.

- **Local only.** SilentWire sends no data anywhere and opens no network connections.
- **Runs as you.** It runs as your normal user and refuses to start as root.
- **Watches, never blocks.** It does not change firewall rules or stop any traffic.

**Status:** early development (version 0.6.3). Tested on Ubuntu 20.04, GNOME on X11.

## What it shows

- Every open TCP/UDP connection and listening port, with the program, process ID and
  user behind it, refreshed every 2 seconds.
- A **FLAG** column marking connections worth reviewing (hover for the reason), for
  example: programs running from temporary or hidden folders, deleted program files,
  services listening on all interfaces, uncommon public ports, remote shells, and
  familiar program names at unexpected locations (rules DET-001 to DET-011 in
  [`docs/REQUIREMENTS.md`](docs/REQUIREMENTS.md)).
- Short explanations of common Ubuntu programs (for example `avahi-daemon`,
  `systemd-resolved`, `NetworkManager`), marked as verified only when the program runs
  from its usual installed file.
- A history of flags, and desktop notifications for warnings and new network activity.

## Requirements

- Ubuntu 20.04 LTS or later, amd64.
- To build: `git`, `curl`, a C compiler (`build-essential`), `dpkg` and
  `desktop-file-utils`, plus the Rust toolchain (installed per user in step 2, no root
  needed).

```bash
sudo apt install git curl build-essential dpkg desktop-file-utils
```

## Install

### 1. Clone the repository

```bash
git clone https://github.com/minte9/silentwire.git
cd silentwire
```

### 2. Install Rust (per user, no root)

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
rustup show                          # installs the version pinned in rust-toolchain.toml
cargo install --locked cargo-deny    # dependency checker used by the build
```

### 3. Build the Debian package

```bash
scripts/build-deb.sh
```

This runs all project checks (formatting, build, lint, tests, docs, dependency audit —
the audit needs network access), then writes `target/deb/silentwire_0.6.2_amd64.deb`
and its checksum.

### 4. Review and install the package

```bash
(cd target/deb && sha256sum -c silentwire_0.6.2_amd64.deb.sha256)   # expect: OK
dpkg-deb -I target/deb/silentwire_0.6.2_amd64.deb                   # package info
dpkg-deb -c target/deb/silentwire_0.6.2_amd64.deb                   # file list
sudo apt install ./target/deb/silentwire_0.6.2_amd64.deb
```

Installing only copies files: no install scripts, no services, no files with special
permissions. The package adds one polkit rule so that an administrator can approve
"Show all processes" (see below).

To reinstall a rebuilt package with the same version, close SilentWire and use
`sudo apt install --reinstall ./target/deb/silentwire_0.6.2_amd64.deb`.

### Uninstall

```bash
sudo apt remove silentwire
rm -rf ~/.local/share/silentwire     # optional: delete the history
```

## Use

Start **SilentWire** from the application menu, or run `silentwire` in a terminal (as
your normal user — not with `sudo`).

- **Filter bar** — narrow the list by protocol, IP version, state and loopback.
- **Search** — find process names, PIDs, users, UIDs, addresses and ports.
- **Flagged only** — show only flagged connections; hover a flag for the explanation.
- **Show all processes…** — by default Linux hides the processes of other users and
  system services, so they appear as "unknown". Click this button and enter an
  administrator password: a small separate helper (running as user `nobody`, read-only)
  then fills in this information, while the window keeps running as you. It asks every
  time and stops when you click **Stop** or close the window. Processes inside
  containers stay hidden. Installed package only.
- **History** — lists recorded flags, newest first (times in UTC). For the first 10
  minutes SilentWire only learns what is normal; after that, a program using the
  network for the first time, or a new listening port, is flagged as Info. History is
  stored privately in `~/.local/share/silentwire/history.sqlite3`; flags are kept for
  30 days (at most 10,000), known programs and ports for 90 days after last use.
  **Clear history…** deletes it and restarts learning.
- **Notify** — desktop notifications for warnings and new network activity, also while
  minimized (at most one every 10 seconds and 20 per hour; the same finding is not
  repeated within an hour). Untick to turn them off for this run. GNOME shows
  notification text on the lock screen unless you turn that off in Settings →
  Notifications.
- **Start at login** — off by default; starts SilentWire minimized when you log in
  (writes `~/.config/autostart/silentwire.desktop`). Installed package only.

Command-line options:

| Option | Effect |
|---|---|
| `--no-history` | Run without creating or writing the history file |
| `--no-notifications` | No desktop notifications for this run |
| `--minimized` | Start with the window minimized |
| `--help` | Show usage |

## Development

Run from the source tree without installing (the "Show all processes" and "Start at
login" features need the installed package):

```bash
. "$HOME/.cargo/env"
cargo run --release -p silentwire           # open the window
cargo run --release -p silentwire-probe     # print a socket snapshot in the terminal
scripts/check.sh                            # all mandatory checks
scripts/compare-ss.sh                       # validate the snapshot against `ss`
```

Development standards, the installation test checklist and performance measurement
tools are in [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md).

## Documentation

- [Product definition](docs/PRODUCT.md)
- [Requirements](docs/REQUIREMENTS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [Development standards](docs/DEVELOPMENT.md)
- [Decision log](docs/DECISIONS.md)
- [Architecture decision records](docs/adr/)

## License

MIT — see [LICENSE](LICENSE). Licence texts of included components are installed in
`/usr/share/doc/silentwire/`.
