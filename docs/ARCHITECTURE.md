# Architecture

## Crate ownership

| Crate | Owns |
| --- | --- |
| `schc-core` | Packet and rule models, SID/SoR loading, SCHC compression and decompression. |
| `schc-runtime` | Device profiles, endpoint roles, frames, UDP and packet-device transports, Linux TUN integration. |
| `schc-cli` | Command parsing, file loading, one-shot operations, and endpoint process loops. |

`schc-runtime` depends on `schc-core`; `schc-cli` assembles both. The core
library has no dependency on runtime or CLI code.

## Data flow

```text
SID JSON + SoR CBOR
        |
        v
  schc-core
  rule loading -> compressor/decompressor
        |
        v
  schc-runtime
  endpoint node -> UDP or packet-device transport
        |
        v
  schc-cli
  one-shot commands or long-running endpoint
```

## Scope and non-goals

`r-schc` is an independent Rust implementation for the checked-in IPv6, UDP,
CoAP, ICMPv6, generic-payload, and no-compression paths. The runtime also
supports exact-bit SCHC frames and Linux TUN packet devices. Fragmentation and
reassembly are not implemented. The runtime does not configure IP addresses
or routes.
