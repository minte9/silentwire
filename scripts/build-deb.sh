#!/usr/bin/env bash
# Builds the SilentWire Debian package (ADR-0005, docs/plans/M6-packaging.md).
#
# Usage: scripts/build-deb.sh            # runs all mandatory checks first
#        SKIP_CHECKS=1 scripts/build-deb.sh
#
# Output: target/deb/silentwire_<version>_amd64.deb and its SHA-256 checksum.
# Uses only dpkg-deb (no fakeroot: --root-owner-group). No maintainer scripts.
# The finished package is verified against an allow-list before it is reported.
set -euo pipefail
umask 022
export LC_ALL=C
cd "$(dirname "$0")/.."

if ! command -v cargo >/dev/null 2>&1; then
    # shellcheck source=/dev/null
    . "$HOME/.cargo/env"
fi

version=$(cargo metadata --format-version 1 --no-deps --locked |
    python3 -I -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "silentwire"))')
changelog_version=$(sed -n '1s/^silentwire (\([^)]*\)).*/\1/p' packaging/changelog)
if [ "$changelog_version" != "$version" ]; then
    echo "packaging/changelog version ($changelog_version) differs from Cargo ($version)" >&2
    exit 1
fi
package="silentwire_${version}_amd64"
out_dir=target/deb
deb="$out_dir/$package.deb"
mkdir -p "$out_dir"

if [ "${SKIP_CHECKS:-0}" != "1" ]; then
    scripts/check.sh
fi

echo "==> Release build"
# Remove build-machine paths (home directory, user name) from the binary.
RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/build/silentwire" \
    cargo build --release --locked -p silentwire -p silentwire-helper
for binary in silentwire silentwire-helper; do
    # Count instead of `grep -q`: an early exit would break the pipe and, with
    # pipefail, turn a match into a false "not found".
    home_paths=$(strings "target/release/$binary" | grep -cF "$HOME" || true)
    if [ "$home_paths" != "0" ]; then
        echo "$binary still contains the home directory path" >&2
        exit 1
    fi
done

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
root="$stage/$package"
doc="$root/usr/share/doc/silentwire"
install -d -m 0755 "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/silentwire" \
    "$root/usr/share/applications" "$root/usr/share/icons/hicolor/scalable/apps" \
    "$root/usr/share/polkit-1/actions" "$doc"

echo "==> Files"
install -m 0755 target/release/silentwire "$root/usr/lib/silentwire/silentwire"
strip --strip-unneeded "$root/usr/lib/silentwire/silentwire"
install -m 0755 packaging/silentwire-launcher.sh "$root/usr/bin/silentwire"
# Show all processes (FR-004, ADR-0007): helper, wrapper (run by pkexec), policy.
install -m 0755 target/release/silentwire-helper "$root/usr/lib/silentwire/silentwire-helper"
strip --strip-unneeded "$root/usr/lib/silentwire/silentwire-helper"
install -m 0755 packaging/silentwire-helper-start.sh "$root/usr/lib/silentwire/silentwire-helper-start"
install -m 0644 packaging/org.silentwire.show-all-processes.policy \
    "$root/usr/share/polkit-1/actions/org.silentwire.show-all-processes.policy"
install -m 0644 packaging/silentwire.desktop "$root/usr/share/applications/silentwire.desktop"
install -m 0644 packaging/silentwire.svg "$root/usr/share/icons/hicolor/scalable/apps/silentwire.svg"

echo "==> Licences"
python3 -I scripts/third-party-licenses.py "$stage/third-party-licenses.txt"
gzip -9n < "$stage/third-party-licenses.txt" > "$doc/third-party-licenses.txt.gz"
# Native package (no Debian revision): the changelog is named changelog.gz.
gzip -9n < packaging/changelog > "$doc/changelog.gz"

fonts_dir="$(cargo metadata --format-version 1 --locked --filter-platform x86_64-unknown-linux-gnu |
    python3 -I -c 'import json,os,sys; print(next(os.path.join(os.path.dirname(p["manifest_path"]), "fonts") for p in json.load(sys.stdin)["packages"] if p["name"] == "epaint_default_fonts"))')"
# DEP-5 licence texts: CR removed, blank lines as " .", one leading space per line.
dep5() { sed -e 's/\r$//' -e 's/^[[:space:]]*$/./' -e 's/^/ /' "$1"; }
{
    echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
    echo "Upstream-Name: silentwire"
    echo "Upstream-Contact: minte9 <noreply@localhost>"
    echo "Comment: /usr/lib/silentwire/silentwire-helper embeds only the third-party"
    echo " Rust crates rustix, bitflags and linux-raw-sys (privilege drop)."
    echo " /usr/lib/silentwire/silentwire also embeds third-party Rust crates"
    echo " and three fonts from the egui crate epaint_default_fonts:"
    echo " Ubuntu-Light.ttf (Canonical Ltd., Ubuntu-font-1.0),"
    echo " Hack-Regular.ttf (Source Foundry and Bitstream, MIT and Bitstream-Vera),"
    echo " egui-icons.ttf (subset of emoji-icon-font, MIT)."
    echo " It also embeds the SQLite library (public domain,"
    echo " https://www.sqlite.org/copyright.html), compiled in through the crate"
    echo " libsqlite3-sys (ADR-0008)."
    echo " Their licence texts follow below; the licence texts of all embedded crates"
    echo " are in /usr/share/doc/silentwire/third-party-licenses.txt.gz."
    echo
    echo "Files: *"
    echo "Copyright: 2026 minte9"
    echo "License: MIT"
    echo
    echo "License: MIT"
    dep5 LICENSE
    echo
    echo "License: Ubuntu-font-1.0"
    dep5 "$fonts_dir/UFL.txt"
    echo
    echo "License: MIT and Bitstream-Vera"
    echo " Hack-Regular.ttf:"
    echo " ."
    dep5 "$fonts_dir/Hack-Regular.txt"
    echo
    echo "License: MIT"
    echo " egui-icons.ttf:"
    echo " ."
    dep5 "$fonts_dir/egui-icons.txt"
} > "$doc/copyright"
chmod 0644 "$doc"/*

# Checksums of installed files, for `dpkg --verify` and debsums.
(cd "$root" && find usr -type f -print0 | sort -z | xargs -0 md5sum) > "$root/DEBIAN/md5sums"
chmod 0644 "$root/DEBIAN/md5sums"

installed_kb=$(du -sk --apparent-size --exclude=DEBIAN "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<EOF
Package: silentwire
Version: $version
Architecture: amd64
Maintainer: minte9 <noreply@localhost>
Installed-Size: $installed_kb
Depends: libc6 (>= 2.30), libgcc-s1 | libgcc1, libgl1, libglx-mesa0 | libglx-vendor, libgl1-mesa-dri, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0, libxrandr2, pkexec | policykit-1, libnotify-bin
Section: net
Priority: optional
Description: Local network connection monitor
 SilentWire shows the computer's TCP and UDP connections, the users and
 processes behind them, and connections flagged for review with a
 plain-language explanation. It runs as the logged-in user, never blocks
 traffic and sends no data anywhere. On request, after an administrator
 password, a small separate read-only helper shows the processes of all users.
EOF
chmod 0644 "$root/DEBIAN/control"

echo "==> Package"
# Reproducible timestamps: the time of the last commit.
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
export SOURCE_DATE_EPOCH
find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group --build "$root" "$deb" >/dev/null

echo "==> Verify"
# Control archive: only control and md5sums (no maintainer scripts).
control_members=$(dpkg-deb --ctrl-tarfile "$deb" | tar -t | sort | tr '\n' ' ')
if [ "$control_members" != "./ ./control ./md5sums " ]; then
    echo "unexpected control members: $control_members" >&2
    exit 1
fi
# Data archive: exactly the expected files, root-owned, no setuid/setgid bits.
expected="./usr/bin/silentwire
./usr/lib/silentwire/silentwire
./usr/lib/silentwire/silentwire-helper
./usr/lib/silentwire/silentwire-helper-start
./usr/share/applications/silentwire.desktop
./usr/share/doc/silentwire/changelog.gz
./usr/share/doc/silentwire/copyright
./usr/share/doc/silentwire/third-party-licenses.txt.gz
./usr/share/icons/hicolor/scalable/apps/silentwire.svg
./usr/share/polkit-1/actions/org.silentwire.show-all-processes.policy"
actual=$(dpkg-deb --contents "$deb" | awk '$1 !~ /^d/ {print $6}' | sort)
if [ "$actual" != "$expected" ]; then
    echo "unexpected package files:" >&2
    diff <(echo "$expected") <(echo "$actual") >&2 || true
    exit 1
fi
bad_entries=$(dpkg-deb --contents "$deb" | awk '$2 != "root/root" || $1 ~ /[sS]/')
if [ -n "$bad_entries" ]; then
    echo "files not owned by root or with setuid/setgid bits:" >&2
    echo "$bad_entries" >&2
    exit 1
fi

dpkg-deb --info "$deb"
dpkg-deb --contents "$deb"
(cd "$out_dir" && sha256sum "$package.deb" > "$package.deb.sha256")
echo "Built $deb"
echo "SHA-256: $(cut -d' ' -f1 "$out_dir/$package.deb.sha256")"
