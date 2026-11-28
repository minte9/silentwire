# ADR-0005 — Packaging and License

**Status:** Accepted — amended by ADR-0007 (on-demand privileged helper, 2026-11-28)
**Date:** 2026-11-27
**Decision reference:** D5

## Decision

- **Distribution format:** Debian package (`.deb`) for Ubuntu.
- **License:** MIT.

## Rationale

- `.deb` installs without sandbox restrictions. Snap and Flatpak confinement restrict
  access to `/proc`, which the collector depends on.
- MIT is permissive and common in the Rust ecosystem.

## Consequences

- The package must not run privileged maintainer scripts beyond standard file
  installation.
- All third-party dependencies must have MIT-compatible licenses (checked by `cargo deny`).
