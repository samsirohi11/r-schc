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
| `schc-cli` | The `r-schc` executable, Clap argument parsing, filesystem loading, one-shot operations, and UDP/TUN process loops. |

`schc-core` has no dependency on CORECONF or a transport runtime.
`schc-runtime` depends on `schc-core` and provides reusable endpoint behavior without CLI or management-protocol semantics.
`schc-cli` depends on both libraries and provides the `r-schc` validation, inspection, one-shot packet, and long-running endpoint commands.
Applications may use `schc-core` or `schc-runtime` without using the CLI or `r-schc-coreconf`.

## Rule inputs

A runtime is constructed from two explicit inputs:

- A SID registry JSON document that maps the SCHC model identities used by the SoR.
- A Set of Rules CBOR document containing the rules available to the endpoint.

The canonical checked-in inputs and packet vectors are under `fixtures/core/`.
The loader validates rule identities and fields before a runtime is created.

## Standalone runtime

The `r-schc run core` and `r-schc run device` commands run core-side or device-side SCHC endpoints over a raw UDP link.
Complete IPv6 packets can enter and leave through explicit UDP packet-boundary sockets or, on Linux, a TUN device.
The SID registry, SoR, device identity, addresses, and optional IIDs are provided explicitly.

```sh
cargo run -p schc-cli --bin r-schc -- --help
cargo run -p schc-cli --bin r-schc -- validate --sid fixtures/core/ietf-schc@2026-05-07.sid --sor fixtures/core/core.sor
cargo run -p schc-cli --bin r-schc -- inspect --sid fixtures/core/ietf-schc@2026-05-07.sid --sor fixtures/core/core.sor
cargo run -p schc-cli --bin r-schc -- compress --sid fixtures/core/ietf-schc@2026-05-07.sid --sor fixtures/core/core.sor --device-id demo-device --device-iid 0000000000000001 --application-iid 0000000000000002 --position device --packet-hex 600000000015114020010db800000000000000000000000120010db80000000000000000000000021633163300156bb742011234aabbb163118dff4f4b
cargo run -p schc-cli --bin r-schc -- decompress --sid fixtures/core/ietf-schc@2026-05-07.sid --sor fixtures/core/core.sor --device-id demo-device --device-iid 0000000000000001 --application-iid 0000000000000002 --position core --frame-hex 100848d2aaec24f4b0
cargo run -p schc-cli --bin r-schc -- run device --sid fixtures/core/ietf-schc@2026-05-07.sid --sor fixtures/core/core.sor --device-id demo-device --link-bind 127.0.0.1:30000 --link-peer 127.0.0.1:30001 --packet-ingress-bind 127.0.0.1:30002 --packet-output-peer 127.0.0.1:30003
```

The `validate` command loads and validates both rule inputs and reports their rule count.
The `inspect` command reports each rule's identifier, nature, and entry count in file order.
The `compress` and `decompress` commands process one complete packet or octet-padded SCHC frame and print stable line-oriented output.
The `run core` and `run device` commands provide long-running UDP or Linux TUN endpoint behavior.
Replace the example hexadecimal values with valid packet and SCHC frame bytes when running the one-shot commands.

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
