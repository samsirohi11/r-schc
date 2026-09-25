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

For build instructions, CLI examples, supported endpoint modes, and the
CoAP-over-TUN smoke demo, see the [CLI and demo guide](docs/CLI.md).

## Build and validation

Rust and Cargo 1.93.1 are the required toolchain.

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-targets --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
```

## Optional core fixture regeneration

Builds and tests load the checked-in `fixtures/core/core.sor`.
To regenerate it after editing `core.json`, use a compatible
`rule2sor` source checkout and write to a temporary directory first:

```sh
tmpdir=$(mktemp -d)
PYTHONPATH=/path/to/rule2sor python3 -m rule2sor.cli \
  fixtures/core/core.json \
  --sid fixtures/core/ietf-schc@2026-09-22.sid \
  --output "$tmpdir/core.sor" --quiet
cmp "$tmpdir/core.sor" fixtures/core/core.sor
```

## License

Licensed under either the Apache License, Version 2.0 or the MIT license, at your option.
See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT).
