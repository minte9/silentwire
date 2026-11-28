#!/usr/bin/env python3
"""Writes the licence texts of every third-party crate in the silentwire binary.

Usage: scripts/third-party-licenses.py OUTPUT_FILE

The crate list is what is compiled into the binary: `cargo tree -p silentwire -e normal`
for x86_64 Linux (`cargo metadata`'s resolve graph also lists optional crates that are
not built, so it is used only to locate each crate's files). For each crate, the
licence expression from its manifest and the texts of its own licence files
(LICENSE*, LICENCE*, COPYING*, NOTICE*, the manifest's `license-file`, and for font
crates `fonts/*.txt`) are written.

Some crates publish no licence file. If their licence expression offers MIT, the
standard MIT licence text is written with the copyright holders from the crate's
`authors` field (marked as such). Otherwise the script exits with status 1 and lists
the crates, so a package can never be built with missing attributions.
Standard library only.
"""
import json
import os
import subprocess
import sys

TARGET = "x86_64-unknown-linux-gnu"
ROOT_PACKAGE = "silentwire"
PREFIXES = ("license", "licence", "copying", "notice")


def metadata():
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked",
         "--filter-platform", TARGET],
        check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(out)


MIT_TEXT = """MIT License

Copyright (c) {holders}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def built_crates():
    """(name, version) of every crate compiled into the binary, workspace excluded."""
    out = subprocess.run(
        ["cargo", "tree", "-p", ROOT_PACKAGE, "-e", "normal", "--prefix", "none",
         "--target", TARGET, "--locked"],
        check=True, capture_output=True, text=True,
    ).stdout
    crates = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            name, version = parts[0], parts[1][1:]
            if not name.startswith("silentwire"):
                crates.add((name, version))
    return crates


def licence_files(package):
    directory = os.path.dirname(package["manifest_path"])
    found = []
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if os.path.isfile(path) and name.lower().startswith(PREFIXES):
            found.append(path)
    if package.get("license_file"):
        path = os.path.join(directory, package["license_file"])
        if os.path.isfile(path) and path not in found:
            found.append(path)
    fonts = os.path.join(directory, "fonts")
    if os.path.isdir(fonts):
        found += [os.path.join(fonts, n) for n in sorted(os.listdir(fonts)) if n.endswith(".txt")]
    return found


def main():
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    meta = metadata()
    by_key = {(p["name"], p["version"]): p for p in meta["packages"]}
    crates = sorted(built_crates())
    unknown = [f"{n} {v}" for n, v in crates if (n, v) not in by_key]
    if unknown:
        print("crates not found in cargo metadata:", ", ".join(unknown), file=sys.stderr)
        return 1

    missing = []
    sections = []
    for key in crates:
        package = by_key[key]
        files = licence_files(package)
        texts = []
        top_level = [f for f in files if os.path.dirname(f) == os.path.dirname(package["manifest_path"])]
        if not top_level:
            expression = package.get("license") or ""
            if "MIT" not in expression.replace("(", " ").replace(")", " ").split():
                missing.append(f"{package['name']} {package['version']}")
                continue
            holders = ", ".join(package.get("authors") or []) or f"the {package['name']} authors"
            texts.append(
                "--- MIT licence (standard text; the crate publishes no licence file, "
                "copyright holders from its manifest) ---\n" + MIT_TEXT.format(holders=holders)
            )
        for path in files:
            with open(path, encoding="utf-8", errors="replace") as handle:
                texts.append(f"--- {os.path.basename(path)} ---\n{handle.read().strip()}\n")
        sections.append(
            "=" * 78 + "\n"
            f"{package['name']} {package['version']}\n"
            f"License: {package.get('license') or 'see files below'}\n"
            f"Source: https://crates.io/crates/{package['name']}\n\n"
            + "\n".join(texts)
        )

    if missing:
        print("crates without licence text:", ", ".join(missing), file=sys.stderr)
        return 1

    header = (
        "Third-party software in SilentWire\n\n"
        f"The silentwire binary includes the following {len(sections)} Rust crates.\n"
        "Their licence texts follow.\n\n"
    )
    with open(sys.argv[1], "w", encoding="utf-8") as out:
        out.write(header + "\n".join(sections))
    print(f"{len(sections)} crates written to {sys.argv[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
