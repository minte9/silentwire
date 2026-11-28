#!/usr/bin/env python3
"""Writes the licence texts of every third-party crate in the silentwire binary.

Usage: scripts/third-party-licenses.py OUTPUT_FILE
       scripts/third-party-licenses.py --self-test

The crate list is what is compiled into the binary:
`cargo tree -p silentwire -e normal,no-proc-macro` for x86_64 Linux (proc-macro crates
run only at build time) (`cargo metadata`'s resolve graph also lists optional crates that are
not built, so it is used only to locate each crate's files). For each crate, the
licence expression from its manifest and the texts of its own licence files
(LICENSE*, LICENCE*, COPYING*, NOTICE*, the manifest's `license-file`, and for font
crates `fonts/*.txt`) are written.

Licence files are read only if they are regular files inside the crate's own
directory (no symbolic links, no paths leaving the directory).

Some crates publish no licence file. If their licence expression offers MIT as a
choice (only OR operators, no AND), the standard MIT licence text is written with the copyright holders from the crate's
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
    # stderr is not captured, so cargo's own error messages reach the terminal.
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked",
         "--filter-platform", TARGET],
        check=True, stdout=subprocess.PIPE, text=True,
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


def parse_tree(output):
    """(name, version) pairs from `cargo tree --prefix none` output."""
    crates = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            crates.add((parts[0], parts[1][1:]))
    return crates


def built_crates():
    """(name, version) of every crate compiled into the binary (workspace included)."""
    out = subprocess.run(
        ["cargo", "tree", "-p", ROOT_PACKAGE, "-e", "normal,no-proc-macro",
         "--prefix", "none", "--target", TARGET, "--locked"],
        check=True, stdout=subprocess.PIPE, text=True,
    ).stdout
    return parse_tree(out)


# Licences that a crate may satisfy with its own notice files outside the crate root
# (font crates): SPDX identifier -> required file name.
EXTRA_FILE_LICENCES = {"OFL-1.1": "OFL.txt", "Ubuntu-font-1.0": "UFL.txt"}


def mit_fallback_allowed(expression, extra_names=()):
    """True if the standard MIT text plus the crate's extra notice files cover the
    whole expression: every part joined by AND must either offer MIT as an OR choice
    or be a licence listed in EXTRA_FILE_LICENCES whose file the crate ships."""
    parts = [p.strip().strip("()").strip() for p in expression.split(" AND ")]
    if not expression.strip():
        return False
    for part in parts:
        choices = part.replace("(", " ").replace(")", " ").split()
        if "MIT" in choices and "AND" not in choices:
            continue
        if EXTRA_FILE_LICENCES.get(part) in extra_names:
            continue
        return False
    return True


def safe_file(directory, relative):
    """Absolute path of a regular, non-symlink file inside `directory`, else None."""
    base = os.path.realpath(directory)
    path = os.path.join(directory, relative)
    if os.path.islink(path) or not os.path.isfile(path):
        return None
    real = os.path.realpath(path)
    if os.path.commonpath([base, real]) != base:
        return None
    return real


def licence_files(package):
    """(primary, extra): licence files of the crate itself, and font notices."""
    directory = os.path.dirname(package["manifest_path"])
    primary = []
    for name in sorted(os.listdir(directory)):
        if name.lower().startswith(PREFIXES):
            path = safe_file(directory, name)
            if path:
                primary.append(path)
    if package.get("license_file"):
        path = safe_file(directory, package["license_file"])
        if path and path not in primary:
            primary.append(path)
    extra = []
    fonts = os.path.join(directory, "fonts")
    if os.path.isdir(fonts) and not os.path.islink(fonts):
        for name in sorted(os.listdir(fonts)):
            path = safe_file(directory, os.path.join("fonts", name))
            if path and name.endswith(".txt"):
                extra.append(path)
    return primary, extra


def main():
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    if sys.argv[1] == "--self-test":
        return self_test()
    meta = metadata()
    by_key = {(p["name"], p["version"]): p for p in meta["packages"]}
    # Workspace crates have no download source.
    crates = sorted(k for k in built_crates() if k in by_key and by_key[k]["source"])
    crates += sorted(k for k in built_crates() if k not in by_key)
    unknown = [f"{n} {v}" for n, v in crates if (n, v) not in by_key]
    if unknown:
        print("crates not found in cargo metadata:", ", ".join(unknown), file=sys.stderr)
        return 1

    missing = []
    sections = []
    for key in crates:
        package = by_key[key]
        primary, extra = licence_files(package)
        files = primary + extra
        texts = []
        if not primary:
            extra_names = [os.path.basename(f) for f in extra]
            if not mit_fallback_allowed(package.get("license") or "", extra_names):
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


def self_test():
    """Checks the parsing and decision helpers; run by scripts/check.sh."""
    sample = (
        "silentwire v0.1.0 (/src/crates/silentwire)\n"
        "eframe v0.37.0\n"
        "egui v0.37.0 (*)\n"
        "bytemuck_derive v1.10.2 (proc-macro)\n"
        "\n"
    )
    assert parse_tree(sample) == {
        ("silentwire", "0.1.0"), ("eframe", "0.37.0"), ("egui", "0.37.0"),
        ("bytemuck_derive", "1.10.2"),
    }
    assert mit_fallback_allowed("MIT OR Apache-2.0")
    assert mit_fallback_allowed("Apache-2.0 WITH LLVM-exception OR MIT")
    assert not mit_fallback_allowed("MIT AND Apache-2.0")
    assert not mit_fallback_allowed("(MIT OR Apache-2.0) AND Unicode-3.0")
    fonts = "(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0"
    assert mit_fallback_allowed(fonts, ["OFL.txt", "UFL.txt", "Hack-Regular.txt"])
    assert not mit_fallback_allowed(fonts, ["OFL.txt"])
    assert not mit_fallback_allowed("")
    assert not mit_fallback_allowed("Apache-2.0")
    assert not mit_fallback_allowed("MIT/Apache-2.0")
    print("self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
