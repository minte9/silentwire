#!/usr/bin/env bash
# Runs every mandatory check from docs/DEVELOPMENT.md §2. Stops at the first failure.
# The cargo-deny advisories check needs network access to fetch the RustSec database.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v cargo >/dev/null 2>&1; then
    # rustup was installed with --no-modify-path; load its environment explicitly.
    # shellcheck source=/dev/null
    . "$HOME/.cargo/env"
fi

step() { printf '\n==> %s\n' "$*"; }

step "1. Formatting";        cargo fmt --all -- --check
step "2. Build";             cargo build --workspace --all-targets --locked
step "3. Lint";              cargo clippy --workspace --all-targets --locked -- -D warnings
step "4. Tests";             cargo test --workspace --locked
step "5. Documentation";     RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
step "6. Dependency policy"; cargo deny check
step "7. Packaging files"
desktop-file-validate packaging/silentwire.desktop
sh -n packaging/silentwire-launcher.sh
bash -n scripts/build-deb.sh
python3 -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' scripts/third-party-licenses.py

printf '\nAll mandatory checks passed.\n'
