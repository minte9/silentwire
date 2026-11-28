# M6 — Packaging: Implementation Plan

**Status:** Implemented and accepted (2026-11-28, D57). Approved (2026-11-28, D53: maintainer `minte9 <noreply@localhost>`; no Docker clean-system test; the Product Owner runs the `sudo` installation)
**Requirements:** PRODUCT.md §8 success criterion ("can be installed and used on
Ubuntu … without requiring the desktop interface to run as root"); ADR-0005 (`.deb`,
MIT); D38 (ship font licence texts); D40 (Mesa NSS lookup, reconsider in M6)
**Branch:** `m6-packaging` (from `master` after M5)

## 1. Scope

### In scope

- A script, `scripts/build-deb.sh`, that builds `silentwire_0.1.0_amd64.deb` from the
  release build, using only `dpkg-deb`, which is already installed.
- Package contents:
  - the application;
  - a small launcher;
  - a desktop menu entry with an icon;
  - the copyright and licence file (SilentWire MIT, bundled font licences, licences of
    all 110 Rust crates compiled into the binary).
- Installation, start, and removal tested on a **clean Ubuntu 20.04** system (decision
  B), and installation on the reference machine (decision C).
- README installation instructions.

### Out of scope

- A package repository, automatic updates or signing (no network features, D8).
- Snap, Flatpak, AppImage (ADR-0005).
- Background mode, autostart, tray (D10).
- arm64.
- The development probe (`silentwire-probe`) is not packaged.

## 2. What the User Gets

```bash
sudo apt install ./silentwire_0.1.0_amd64.deb    # installs dependencies too
```

- **SilentWire** appears in the GNOME application menu (Activities → type
  "SilentWire") with its own icon, and starts like any other application, as the
  logged-in user.
- `silentwire` also starts it from a terminal.
- `sudo apt remove silentwire` removes all package files (SilentWire writes no files; the graphics driver may keep a shader cache in `~/.cache`, see §9). The
  package).

## 3. Package Layout

| Installed file | Purpose |
|---|---|
| `/usr/lib/silentwire/silentwire` | The application binary (release build, symbols stripped). |
| `/usr/bin/silentwire` | Launcher script (see §4). |
| `/usr/share/applications/silentwire.desktop` | Menu entry: name, comment, icon, `Exec=silentwire`, category `Network;Monitor;` |
| `/usr/share/icons/hicolor/scalable/apps/silentwire.svg` | Icon (simple original SVG, no third-party artwork). |
| `/usr/share/doc/silentwire/copyright` | Machine-readable Debian copyright file: SilentWire (MIT, minte9), bundled fonts (OFL-1.1, Ubuntu Font Licence 1.0, MIT/Apache-2.0) with full licence texts. |
| `/usr/share/doc/silentwire/third-party-licenses.txt.gz` | Name, version and licence text of every Rust crate in the binary (97, see §10), from the crates' own licence files. |
| `/usr/share/doc/silentwire/changelog.gz` | Version history (one entry for 0.1.0; native package, hence `changelog.gz`). |

**Control file:**
- `Package: silentwire`, `Version: 0.1.0`, `Architecture: amd64`.
- `Maintainer:` see decision A.
- `Section: net`, `Priority: optional`, `Homepage:` left out (none yet).
- `Description:` "Local network connection monitor…".
- **Depends:** `libc6 (>= 2.30)`, `libgcc-s1 | libgcc1`, `libgl1`,
  `libglx-mesa0 | libglx-vendor`, `libgl1-mesa-dri`, `libx11-6`, `libx11-xcb1`,
  `libxcursor1`, `libxi6`, `libxkbcommon0`, `libxkbcommon-x11-0`, `libxrandr2`. These
  libraries are loaded at run time (`dlopen`), so automatic dependency detection
  cannot see them. The list comes from the libraries actually loaded; the coverage
  check in §10 (D53) verifies it.

**No maintainer scripts** (ADR-0005): no `postinst` or `prerm`. Installation only copies
files; nothing runs as root apart from `dpkg` itself. Nothing gets capabilities or
`setuid`, and no system configuration changes.

## 4. Launcher and the Graphics Driver's User Lookup (D40)

`/usr/bin/silentwire` is a short POSIX shell script:

```sh
#!/bin/sh
# Mesa looks up the user through NSS when XDG_CACHE_HOME is unset (D40).
# Setting the standard default avoids that lookup; nothing else changes.
: "${XDG_CACHE_HOME:=$HOME/.cache}"
export XDG_CACHE_HOME
exec /usr/lib/silentwire/silentwire "$@"
```

This resolves D40 without `unsafe` Rust. It is verified with `strace`: after the
change, no connection to `/var/run/nscd/socket` should appear.

## 5. Build Script

`scripts/build-deb.sh`:

1. Runs `scripts/check.sh` (stops on failure).
2. Runs `cargo build --release --locked -p silentwire` and strips the binary.
3. Generates `third-party-licenses.txt` and checks that every crate has a licence
   text. If a crate ships no licence file, the script stops and reports it.
4. Assembles the file tree in a temporary directory with correct permissions (0755 for
   programs, 0644 for data).
5. Runs `dpkg-deb --build --root-owner-group` (files owned by root without `fakeroot`).
6. Prints the package path, its size, and `dpkg-deb --info` / `--contents`.

The package is built on Ubuntu 20.04 (the reference machine), so it runs on 20.04 and
later (glibc 2.30 symbols at most).

## 6. Testing Strategy

- **Automated:**
  - shell syntax check of the scripts;
  - a test that the `.desktop` file has the required keys;
  - a test that the licence generator lists every crate from `cargo metadata`;
  - all existing checks.
- **Package checks:**
  - `dpkg-deb --info` and `--contents`: expected files, permissions and owner root;
  - no maintainer scripts;
  - `ldd` and the highest glibc symbol of the binary.
- **Clean-system test (decision B):** in a fresh `ubuntu:20.04` Docker container:
  1. `apt install ./silentwire_0.1.0_amd64.deb`: dependencies resolve.
  2. Files in place; the binary's libraries resolve (`ldd`).
  3. Start under a virtual X server (`xvfb-run silentwire`, installed only inside the
     container): the window starts, runs 30 s, no errors, no network sockets.
  4. `apt remove silentwire`: no files left.
- **Reference machine (decision C):** install with `sudo apt install ./…deb`. Start from
  the GNOME menu and verify the icon, the window and that it runs as your user (not
  root). Uninstall and reinstall.
- **Launcher:** `strace` shows no NSS (`nscd`) lookup when started through
  `/usr/bin/silentwire`.

## 7. Acceptance Criteria

1. `scripts/build-deb.sh` produces `silentwire_0.1.0_amd64.deb` from a clean checkout.
2. (Replaced by D53: no clean-system test.) Every library the application loads at
   run time belongs to a package reachable from the declared Depends through Depends
   or PreDepends only; every declared dependency exists in the Ubuntu 20.04 archive;
   after removal on the reference machine no path from `dpkg -L silentwire` remains.
3. Installed on the reference machine, SilentWire starts from the application menu as
   the logged-in user; no part runs as root (PRODUCT.md §8).
4. The package contains the MIT licence, the font licence texts (D38) and the licences
   of all bundled crates.
5. No maintainer scripts, no capabilities or `setuid`, no system configuration changes.
6. The launcher avoids the Mesa NSS lookup (D40 resolved).
7. All mandatory checks pass; Definition of Done met.

## 8. Security Considerations

- The package changes nothing on the system beyond installing its files. No privileged
  helper, no service, no `setuid`, no capabilities.
- The launcher sets only `XDG_CACHE_HOME` (standard default, if unset) and execs the
  binary with the user's privileges. It does not evaluate arguments, and it quotes
  `"$@"`.
- The package is not signed. It is meant for local installation; a repository with
  signing is out of scope.
- The Docker test runs in a disposable container. Downloading the `ubuntu:20.04` image
  and `xvfb` inside the container needs network access during testing only
  (decision B).

## 9. Known Limitations (expected)

- amd64 only; built and tested on Ubuntu 20.04 (should work on later releases, not
  formally tested).
- Unsigned package; no automatic updates.
- No clean-system installation test (D53): the dependency coverage check cannot prove
  that a clean Ubuntu 20.04 would have every transitive file; only the libraries
  loaded with this machine's Intel/Mesa graphics stack were observed.
- The graphics driver may keep a shader cache in `~/.cache/mesa_shader_cache`, which
  `apt remove` does not delete (no SilentWire data).
- Only the installed `silentwire` command and the menu entry avoid Mesa's user lookup
  (D40); starting `/usr/lib/silentwire/silentwire` directly does not.
- The root refusal (D54) checks the effective UID at start; it does not prevent other
  ways of granting privileges (e.g. capabilities set by an administrator).

## 10. Implementation Notes

- **Crate list for licences:** `cargo tree -p silentwire -e normal,no-proc-macro`
  (97 crates compiled into the binary), not the `cargo metadata` resolve graph, which
  also lists 27 optional crates that are not compiled in (e.g. the wgpu renderer).
  Proc-macro crates (build-time only) are excluded after review.
- **Crates without a licence file:** 12 crates (the egui family, `accesskit`,
  `enum-map`, `profiling`) publish no licence file; all offer MIT as a choice. The
  generator writes the standard MIT text with the copyright holders from their
  manifests and marks it as such. Every part of a licence expression joined by AND
  must be covered: by the MIT text (MIT offered as an OR choice) or, for the font
  crate, by its own `OFL.txt`/`UFL.txt`. Anything else stops the build. Licence files
  are read only inside the crate directory (no symbolic links).
- **Clean-system test replaced (D53):** the libraries the application actually loads
  (55, from `/proc/<pid>/maps`) belong to 46 packages; all are covered by the declared
  dependencies or their dependencies, following Depends and PreDepends only:
  `apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts
  --no-breaks --no-replaces --no-enhances <declared dependencies>`. Every declared
  dependency has a candidate from the focal archive. Highest glibc symbol: 2.30.
- **Launcher (D40):** with `XDG_CACHE_HOME` unset, a direct start made 2 `nscd`
  connections; through the launcher logic, 0. The default is set only for an absolute
  `HOME` (tested with spaces, relative, empty and unset `HOME`).
- **After review:** the copyright file names the three fonts actually embedded
  (Ubuntu Light, Hack, egui-icons; NotoEmoji is not compiled in) with their licence
  texts; build-machine paths are removed from the binary (327 occurrences of the home
  directory before); reproducible timestamps; `md5sums`; package verified against an
  allow-list and SHA-256 printed; changelog version checked against Cargo; the
  licence generator has a self-test and runs in `scripts/check.sh` step 7.
- `scripts/check.sh` gained step 7 (packaging files).

### Product Owner installation test (2026-11-28)

Package `f75755cd…038e` (commit `f32f914`), installed with `sudo apt install` by the
Product Owner:

- Installation: succeeded.
- Start from the GNOME application menu: works (icon and window).
- Runs as the Product Owner's user, not root: confirmed.
- Not reported: `dpkg --verify`, removal check. The full checklist is now in
  `docs/DEVELOPMENT.md` §5 (Product Owner request).

After this test, the application was changed to refuse to start as root (D54); the
package was rebuilt (SHA-256 `da768809…cd78`, commit `752bf92`). The Product Owner
installed it and ran the full checklist of `docs/DEVELOPMENT.md` §5 (2026-11-28):
"all fine" — including the root refusal, `dpkg --verify`, no Mesa user lookup, no
network sockets, and removal without leftovers.

## 11. Decisions Requiring Approval

1. Approve this plan and the start of M6.
2. **Decision A — Maintainer field** (required by the package format). Name and email
   are shown in the package metadata. Options:
   - `minte9` with an email address you provide;
   - `minte9 <noreply@localhost>` (no real email);
   - another name or email of your choice.
3. **Decision B — clean-system test in Docker:** download the official `ubuntu:20.04`
   image (about 70 MB) and, inside that container only, install `xvfb` and the package's
   dependencies. Recommended. The alternative is to skip it and rely on the reference
   machine only, which cannot show missing dependencies because they are already
   installed there.
4. **Decision C — install on your machine:** `sudo apt install ./silentwire_0.1.0_amd64.deb`
   is a privileged operation and needs your approval. You can also run that command
   yourself.
