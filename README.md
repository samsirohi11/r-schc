# r-schc

`r-schc` is an independent Rust implementation of Static Context Header Compression (SCHC).
It owns SCHC packet parsing, rule loading, compression, decompression, and endpoint runtime behavior.

The implementation supports the checked-in IPv6, UDP, CoAP, ICMPv6, generic payload, and no-compression profiles.
SCHC fragmentation and reassembly are not implemented.

## Crates

| Crate | Responsibility |
| --- | --- |
| `schc-core` | Bit-level codecs, packet models, SID and SoR loading, rule selection, compression, and decompression. |
| `schc-runtime` | Device profiles, endpoint roles, exact-bit frames, UDP packet boundaries, and Linux TUN integration. |
| `schc-cli` | The `r-schc` executable, one-shot operations, and long-running UDP or TUN endpoint loops. |

See [Architecture](docs/ARCHITECTURE.md) for dependency direction and crate boundaries.

## CLI

Run the help command from the workspace.

```sh
cargo run --locked -p schc-cli --bin r-schc -- --help
```

See [CLI documentation](docs/CLI.md) for rule inputs, position and direction semantics, stable output, UDP mode, and Linux TUN mode.

The complete Linux namespace, TUN, and aiocoap smoke demo is documented in the [coap-tun runbook](demo/coap-tun/README.md).

## Build and validation

Rust and Cargo 1.93.1 are the required research toolchain.

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-targets --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
```

## License

Licensed under either the Apache License, Version 2.0 or the MIT license, at your option.
See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT).
