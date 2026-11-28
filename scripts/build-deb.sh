#!/usr/bin/env bash
# Builds the SilentWire Debian package (ADR-0005, docs/plans/M6-packaging.md).
#
# Usage: scripts/build-deb.sh            # runs all mandatory checks first
#        SKIP_CHECKS=1 scripts/build-deb.sh
#
# Output: target/deb/silentwire_<version>_amd64.deb
# Uses only dpkg-deb (no fakeroot: --root-owner-group). No maintainer scripts.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."

if ! command -v cargo >/dev/null 2>&1; then
    # shellcheck source=/dev/null
    . "$HOME/.cargo/env"
fi

version=$(cargo metadata --format-version 1 --no-deps --locked |
    python3 -I -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "silentwire"))')
package="silentwire_${version}_amd64"
out_dir=target/deb
mkdir -p "$out_dir"

if [ "${SKIP_CHECKS:-0}" != "1" ]; then
    scripts/check.sh
fi

echo "==> Release build"
cargo build --release --locked -p silentwire

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
root="$stage/$package"
doc="$root/usr/share/doc/silentwire"
install -d -m 0755 "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/silentwire" \
    "$root/usr/share/applications" "$root/usr/share/icons/hicolor/scalable/apps" "$doc"

echo "==> Files"
install -m 0755 target/release/silentwire "$root/usr/lib/silentwire/silentwire"
strip --strip-unneeded "$root/usr/lib/silentwire/silentwire"
install -m 0755 packaging/silentwire-launcher.sh "$root/usr/bin/silentwire"
install -m 0644 packaging/silentwire.desktop "$root/usr/share/applications/silentwire.desktop"
install -m 0644 packaging/silentwire.svg "$root/usr/share/icons/hicolor/scalable/apps/silentwire.svg"

echo "==> Licences"
python3 -I scripts/third-party-licenses.py "$stage/third-party-licenses.txt"
gzip -9n < "$stage/third-party-licenses.txt" > "$doc/third-party-licenses.txt.gz"
gzip -9n < packaging/changelog > "$doc/changelog.Debian.gz"

fonts_dir="$(cargo metadata --format-version 1 --locked --filter-platform x86_64-unknown-linux-gnu |
    python3 -I -c 'import json,os,sys; print(next(os.path.join(os.path.dirname(p["manifest_path"]), "fonts") for p in json.load(sys.stdin)["packages"] if p["name"] == "epaint_default_fonts"))')"
# DEP-5 licence texts: one leading space per line, empty lines as " .".
dep5() { sed -e 's/^$/./' -e 's/^/ /' "$1"; }
{
    echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
    echo "Upstream-Name: silentwire"
    echo "Upstream-Contact: minte9 <noreply@localhost>"
    echo "Comment: The binary also contains third-party Rust crates; their licence"
    echo " texts are in /usr/share/doc/silentwire/third-party-licenses.txt.gz."
    echo
    echo "Files: *"
    echo "Copyright: 2026 minte9"
    echo "License: MIT"
    echo
    echo "Files: bundled-fonts/Ubuntu-Light.ttf"
    echo "Comment: Font embedded in /usr/lib/silentwire/silentwire (egui default fonts)."
    echo "Copyright: Canonical Ltd."
    echo "License: Ubuntu-font-1.0"
    echo
    echo "Files: bundled-fonts/NotoEmoji-Regular.ttf"
    echo "Comment: Font embedded in /usr/lib/silentwire/silentwire (egui default fonts)."
    echo "Copyright: Google Inc."
    echo "License: OFL-1.1"
    echo
    echo "License: MIT"
    dep5 LICENSE
    echo
    echo "License: OFL-1.1"
    dep5 "$fonts_dir/OFL.txt"
    echo
    echo "License: Ubuntu-font-1.0"
    dep5 "$fonts_dir/UFL.txt"
} > "$doc/copyright"
chmod 0644 "$doc"/*

installed_kb=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<EOF
Package: silentwire
Version: $version
Architecture: amd64
Maintainer: minte9 <noreply@localhost>
Installed-Size: $installed_kb
Depends: libc6 (>= 2.30), libgcc-s1 | libgcc1, libgl1, libglx-mesa0 | libglx-vendor, libgl1-mesa-dri, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0, libxrandr2
Section: net
Priority: optional
Description: Local network connection monitor
 SilentWire shows the computer's TCP and UDP connections, the users and
 processes behind them, and connections flagged for review with a
 plain-language explanation. It runs as the logged-in user, never blocks
 traffic and sends no data anywhere.
EOF
chmod 0644 "$root/DEBIAN/control"

echo "==> Package"
dpkg-deb --root-owner-group --build "$root" "$out_dir/$package.deb" >/dev/null
dpkg-deb --info "$out_dir/$package.deb"
dpkg-deb --contents "$out_dir/$package.deb"
ls -l "$out_dir/$package.deb"
echo "Built $out_dir/$package.deb"
