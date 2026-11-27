# SilentWire

A local-first, open-source desktop application that helps Ubuntu users see which
applications are communicating over the network and highlights potentially suspicious
activity with a plain-language explanation.

SilentWire runs as a normal user, sends no data anywhere, and never blocks traffic.

**Status:** early development — no usable release yet.

## Building and Checking (development)

Requires the Rust toolchain installed per user via `rustup` (the version is pinned in
`rust-toolchain.toml`) and `cargo-deny`. No root privileges are needed.

```bash
. "$HOME/.cargo/env"                       # if cargo is not on PATH
scripts/check.sh                           # all mandatory checks
cargo run --release -p silentwire-probe    # print a socket snapshot
scripts/compare-ss.sh                      # validate the snapshot against `ss`
```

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
