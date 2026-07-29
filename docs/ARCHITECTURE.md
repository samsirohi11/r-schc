# Architecture

`r-schc` is an independent SCHC implementation.
It owns packet parsing, rule loading, compression, decompression, and endpoint runtime behavior.
It does not implement CORECONF management semantics, application datastores, or rule-management workflows.

## Crate ownership

| Crate | Owns | Does not own |
| --- | --- | --- |
| `schc-core` | Bit cursors, packet models, SID path loading, typed rules, decision trees, compression, decompression, and wire-level validation. | Sockets, CLI filesystem policy and orchestration, process loops, and management protocols. |
| `schc-runtime` | Device identities, profiles, endpoint roles, flow mapping, exact-bit frames, detailed RuleID results, UDP transport, packet-device transport, and Linux TUN integration. | CLI policy, application datastores, CORECONF management semantics, address configuration, and route configuration. |
| `schc-cli` | Clap parsing, filesystem loading, one-shot commands, long-running loops, output contracts, and transport setup. | SCHC algorithm implementation and rule semantics. |

The dependency direction is one-way.
`schc-core` has no dependency on `schc-runtime` or the CLI.
`schc-runtime` depends on `schc-core` and exposes reusable endpoint behavior without CLI concerns.
`schc-cli` depends on both libraries and assembles them into commands and process loops.

The public `r-schc-coreconf` repository remains an independent integration project.
It may combine versioned SCHC and CORECONF crates without changing the ownership boundary of this repository.

## Data flow

```text
SID JSON + SoR CBOR
        |
        v
  schc-core RuleContext
        |
        +--> Compressor / Decompressor
        |          |
        |          +--> exact SCHC bytes and meaningful bit length
        |          +--> reconstructed packet and matched RuleID
        |
        v
  schc-runtime Runtime and Node
        |
        +--> UDP transport
        +--> PacketDevice transport
        +--> Linux TUN transport
        |
        v
  schc-cli one-shot commands and endpoint loops
```

Rule inputs are explicit.
The SID registry is JSON.
The Set of Rules document is CBOR.
The loader resolves supported identities and rejects invalid field, target, direction, length, and RuleID combinations before runtime construction.
Supported fixed and dynamic lengths are validated during loading or resolution as applicable.
Unsupported `FunctionSid` lengths can remain loadable and fail when the length is resolved during an operation.

## Position and direction

The CLI `--position` value determines the endpoint role and the direction of one-shot operations.

| Command | Position | Runtime role | SCHC direction or receive position |
| --- | --- | --- | --- |
| `compress` | `device` | Device | Outbound `Direction::Up` |
| `compress` | `core` | Core | Outbound `Direction::Down` |
| `decompress` | `core` | Core | Inbound uplink at `Position::Core` |
| `decompress` | `device` | Device | Inbound downlink at `Position::Device` |
| `run device` | Device | Device | Uplink compression and downlink decompression |
| `run core` | Core | Core | Downlink compression and uplink decompression |

Invalid endpoint and flow combinations are rejected as typed runtime errors.
The runtime requires a matching local `DeviceId` and validates optional eight-byte Device IID and Application IID values before packet processing.

## Transport boundaries

A packet-boundary transport carries one complete IPv6 packet per packet-device read or packet-ingress datagram.
The transport validates the IPv6 header, declared payload length, and absence of trailing bytes before compression.
A short device write is an error and is never reported as successful delivery.

The SCHC link carries one raw octet-padded SCHC datagram per UDP datagram.
It carries no metadata header.
The meaningful bit length is preserved by `SchcFrame` for exact-bit frame APIs and is inferred only when a padded raw link operation requires it.
Unexpected link peers are rejected before decompression.

Linux TUN mode is an L3 packet device.
TUN packets contain no packet-information header.
The runtime validates the configured MTU and brings the temporary interface up, but it does not assign IPv6 addresses or configure routes.
TUN creation is Linux-only and normally requires interface-creation privileges.

## Identity and error boundaries

A `DeviceId` identifies the local runtime instance.
An optional Device IID identifies the device-side IPv6 identity.
An optional Application IID identifies the application-side IPv6 identity.
External IID reconstruction is explicit and fails with a typed core error when a required value is missing or has the wrong width.

Core errors remain detailed through `RuntimeError::Core`.
Unsupported fragmentation is mapped to a typed runtime error.
Invalid endpoint paths, wrong devices, malformed frames, invalid packets, short writes, and unexpected peers remain distinguishable at their owning boundary.

## Scope and non-goals

The implementation supports the checked-in IPv6, UDP, CoAP, ICMPv6, generic payload, no-compression, and exact-bit frame APIs.
SCHC fragmentation and reassembly are not implemented.
CORECONF management semantics are not implemented.
Application datastore behavior is not implemented.
The runtime does not configure addresses or routes.

## Testing ownership

`schc-core` unit tests own bit primitives, matching operators, CDAs, field storage, length resolution, packet traversal, and decompression padding.
Core integration tests own rule loading, CORECONF CBOR key semantics, SID compatibility, packet codecs, generic payloads, semantic packet behavior, and the canonical corpus.

`schc-runtime` tests own profiles, frame shape, endpoint paths, detailed errors, node routing, packet-device boundaries, UDP boundaries, the runtime corpus, and opt-in Linux TUN creation.
`schc-cli` process tests own command output, startup validation, malformed-packet handling, and two-process packet exchange.

The core corpus and runtime corpus intentionally exercise different public seams.
The core corpus validates `Compressor` and `Decompressor` wire behavior.
The runtime corpus validates `Runtime`, `Node`, exact meaningful bits, endpoint and flow mapping, RuleIDs, profiles, and reconstructed packets.
