# r-schc

`r-schc` is an independent Rust implementation of Static Context Header Compression (SCHC).
The repository owns SCHC packet parsing, rule loading, compression, decompression, and endpoint runtime behavior.
It does not own CORECONF protocol semantics, application datastores, or SCHC rule-management workflows.

The current implementation supports compression and decompression for the checked-in IPv6, UDP, CoAP, ICMPv6, and payload profiles.
No-compression rules are supported.
SCHC fragmentation and reassembly are not implemented.

## Repository boundaries

| Crate | Responsibility |
| --- | --- |
| `schc-core` | Bit-level codecs, packet models, SID and SoR loading, rule selection, compression, and decompression. |
| `schc-runtime` | Device profiles, core and device roles, raw SCHC frames, UDP packet boundaries, and Linux TUN integration. |
| `schc-cli` | The `schc-node` executable, Clap argument parsing, filesystem loading, and UDP/TUN process loops. |

`schc-core` has no dependency on CORECONF or a transport runtime.
`schc-runtime` depends on `schc-core` and provides reusable endpoint behavior without CLI or management-protocol semantics.
`schc-cli` depends on both libraries and provides the current long-running node executable.
Applications may use `schc-core` or `schc-runtime` without using the CLI or `r-schc-coreconf`.

## Rule inputs

A runtime is constructed from two explicit inputs:

- A SID registry JSON document that maps the SCHC model identities used by the SoR.
- A Set of Rules CBOR document containing the rules available to the endpoint.

The canonical checked-in inputs and packet vectors are under `fixtures/core/`.
The loader validates rule identities and fields before a runtime is created.

## Standalone runtime

The `schc-node` binary runs one core-side or device-side SCHC endpoint over a raw UDP link.
Complete IPv6 packets can enter and leave through explicit UDP packet-boundary sockets or, on Linux, a TUN device.
The role, SID registry, SoR, device identity, addresses, and optional IIDs are provided explicitly.

```sh
cargo run -p schc-cli --bin schc-node -- --help
```

The current binary is a long-running endpoint runtime.
One-shot validation and packet commands are future work; the current executable remains a long-running endpoint runtime.

## Build and validation

The minimum supported Rust version is 1.85.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps
```

## License

Licensed under either of the Apache License, Version 2.0 or the MIT license, at your option.
See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT).
