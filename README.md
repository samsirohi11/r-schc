# r-schc

`r-schc` is an independent Rust implementation of Static Context Header Compression (SCHC).
It owns SCHC packet parsing, rule loading, compression, decompression, and endpoint runtime behavior.
It does not implement CORECONF management semantics, application datastores, or SCHC rule-management workflows.

The implementation supports the checked-in IPv6, UDP, CoAP, ICMPv6, generic payload, and no-compression profiles.
SCHC fragmentation and reassembly are not implemented.

## Crates

| Crate | Responsibility |
| --- | --- |
| `schc-core` | Bit-level codecs, packet models, SID and SoR loading, rule selection, compression, and decompression. |
| `schc-runtime` | Device profiles, endpoint roles, exact-bit frames, UDP packet boundaries, and Linux TUN integration. |
| `schc-cli` | The `r-schc` executable, one-shot operations, and long-running UDP or TUN endpoint loops. |

The public `r-schc-coreconf` repository remains an independent integration project.
See [Architecture](docs/ARCHITECTURE.md) for dependency direction and crate boundaries.

## CLI

Run the help command from the workspace.

```sh
cargo run -p schc-cli --bin r-schc -- --help
```

See [CLI documentation](docs/CLI.md) for rule inputs, position and direction semantics, stable output, UDP mode, and Linux TUN mode.

## Build and validation

Rust 1.85 is the minimum supported version.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps
```

## License

Licensed under either the Apache License, Version 2.0 or the MIT license, at your option.
See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT).
