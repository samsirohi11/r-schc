# CLI

The `r-schc` binary validates rule inputs, inspects loaded rules, performs one-shot SCHC operations, and runs long-lived core or device endpoints.

## Invocation

Use the workspace binary during development.

```sh
cargo run --locked -p schc-cli --bin r-schc -- --help
```

The installed binary has the same command shape.

```sh
r-schc --help
```

## Rule inputs and profile

Every command that processes rules requires both inputs.

- `--sid PATH` selects the SID registry JSON document.
- `--sor PATH` selects the Set of Rules CBOR document.
- `--device-id ID` selects the local runtime identity for packet operations.
- `--device-iid HEX` supplies an optional eight-byte Device IID as 16 hexadecimal digits.
- `--application-iid HEX` supplies an optional eight-byte Application IID as 16 hexadecimal digits.

The canonical development inputs are under `fixtures/core/`.
The loader validates identities, fields, targets, directions, and RuleIDs before an operation begins.
Supported fixed and dynamic lengths are validated during loading or resolution as applicable.
Unsupported `FunctionSid` lengths can remain loadable and fail when the length is resolved during an operation.

## One-shot commands

Validate a SID registry and SoR document.

```sh
r-schc validate \
  --sid fixtures/core/ietf-schc@2026-05-07.sid \
  --sor fixtures/core/core.sor
```

Inspect the compressor decision tree built from the loaded rules.

```sh
r-schc inspect \
  --sid fixtures/core/ietf-schc@2026-05-07.sid \
  --sor fixtures/core/core.sor
```

Compress one complete packet.

```sh
r-schc compress \
  --sid fixtures/core/ietf-schc@2026-05-07.sid \
  --sor fixtures/core/core.sor \
  --device-id demo-device \
  --device-iid 0000000000000001 \
  --application-iid 0000000000000002 \
  --position device \
  --packet-hex "$PACKET_HEX"
```

Decompress one octet-padded SCHC frame.

```sh
r-schc decompress \
  --sid fixtures/core/ietf-schc@2026-05-07.sid \
  --sor fixtures/core/core.sor \
  --device-id demo-device \
  --device-iid 0000000000000001 \
  --application-iid 0000000000000002 \
  --position core \
  --frame-hex "$FRAME_HEX"
```

The one-shot hexadecimal arguments must be non-empty ASCII hexadecimal text with an even number of digits.
Output hexadecimal text is lowercase and contains no separators.

## Position and direction

The `--position` value describes the endpoint that owns the operation.

| Command | Position | Meaning |
| --- | --- | --- |
| `compress --position device` | Device | Compresses an uplink packet using `Direction::Up`. |
| `compress --position core` | Core | Compresses a downlink packet using `Direction::Down`. |
| `decompress --position core` | Core | Decompresses an uplink SCHC frame. |
| `decompress --position device` | Device | Decompresses a downlink SCHC frame. |

A wrong endpoint and flow combination is rejected instead of silently reversing traffic.

## Stable output contracts

`validate` prints one line on stdout.

```text
valid rules=N
```

`inspect` prints the actual compressor decision tree built from the loaded rules.
The first line is `rules=N`, followed by `nodes=N branches=N` and a `root` line.
Shared field prefixes appear once, and divergent target or field details appear on separate nested branches.
The CLI preserves the branch order stored by `DecisionTree::build` and does not resort it.
A node can contain both a RuleID leaf and branches because compression evaluates the node candidate before traversing its branches.
RuleID details appear only on node leaves and are resolved through the exact source rule order stored by the tree.
The empty no-compression rule is therefore the root leaf fallback beside the shared compression branch in the canonical inputs.
Among matching compression candidates, the compressor selects the shortest compressed bit length and then the earliest source rule order.
Decompression selects a rule directly from the encoded RuleID instead of traversing this decision tree.
Each branch leaf contains `entry=INDEX`, `field=FAMILY:IDENTITY`, `length=LENGTH`, `position=POSITION`, `direction=bi|up|down`, `target=TARGET`, `match=MATCH`, and `cda=ACTION`.
Field families use lowercase prefixes for `ipv6`, `udp`, `coap`, `icmpv6`, and `coap-option:NUMBER`.
The other field identities are `payload`, `unused`, `synthetic:coap-marker`, and `unknown-sid:SID`.
Fixed lengths use `BITSb`, variable lengths use `variable-bytes` or `variable-bits`, token lengths use `token-length`, previous-field lengths use `previous-field:ENTRY/UNIT`, and function lengths use `function-sid:SID`.
Target byte strings use lowercase `0x` hex and mapping targets use an ordered `mapping=[...]` form.
Matching operators use `equal`, `ignore`, `mapping`, or `msb:WIDTH`.
CDA values use stable lowercase identifiers such as `not-sent`, `value-sent`, `mapping-sent`, `lsb`, `compute`, `device-iid`, and `application-iid`.

```text
rules=3
nodes=4 branches=3
root
├── rule=25/8 nature=no-compression entries=0
└── entry=0 field=ipv6:fid-ipv6-version length=4b position=1 direction=bi target=0x06 match=equal cda=not-sent
    ├── entry=1 field=ipv6:fid-ipv6-nextheader length=8b position=1 direction=bi target=0x11 match=equal cda=not-sent
    │   └── rule=16/8 nature=compression entries=2
    └── entry=1 field=ipv6:fid-ipv6-nextheader length=8b position=1 direction=bi target=0x3a match=equal cda=not-sent
        └── rule=17/8 nature=compression entries=2
```

`compress` prints the selected RuleID, meaningful bit length, and raw SCHC bytes.

```text
rule=VALUE/BITS
bits=COUNT
schc=LOWERCASE_HEX
```

`decompress` prints the matched RuleID and reconstructed packet bytes.

```text
rule=VALUE/BITS
packet=LOWERCASE_HEX
```

Long-running commands print a `READY` line on stdout after sockets or the TUN device are configured.
Successful operation reports are printed on stderr.

```text
operation=outbound rule=VALUE/BITS received=COUNT sent=COUNT
operation=inbound rule=VALUE/BITS received=COUNT sent=COUNT
```

Recoverable malformed or unexpected traffic is reported on stderr and does not terminate the endpoint loop.

```text
drop operation=inbound: ERROR
```

Stdout is reserved for readiness and one-shot results.
Stderr carries operation reports, recoverable drops, and diagnostics.

## Long-running UDP mode

`run core` and `run device` use a raw UDP SCHC link and explicit UDP packet-boundary sockets.

```sh
r-schc run device \
  --sid fixtures/core/ietf-schc@2026-05-07.sid \
  --sor fixtures/core/core.sor \
  --device-id demo-device \
  --link-bind 127.0.0.1:30000 \
  --link-peer 127.0.0.1:30001 \
  --packet-ingress-bind 127.0.0.1:30002 \
  --packet-output-peer 127.0.0.1:30003 \
  --operation-limit 2
```

`--packet-ingress-bind` and `--packet-output-peer` must be supplied together.
One complete IPv6 packet is read from each packet-ingress datagram.
One complete reconstructed IPv6 packet is sent to the packet-output peer.

The SCHC link sends one raw octet-padded SCHC datagram per UDP datagram.
The expected link peer is checked before decompression.

`--operation-limit COUNT` exits after the requested number of successful operations.
A limit of zero exits after readiness without processing an operation.
Timeouts and recoverable malformed traffic do not count as successful operations.

## Linux TUN mode

`--tun-name NAME` selects Linux TUN packet-device mode instead of UDP packet-boundary sockets.
`--tun-mtu MTU` sets the MTU and defaults to 1280 in TUN mode.
The MTU must be at least 1280 for IPv6.

```sh
r-schc run device \
  --sid fixtures/core/ietf-schc@2026-05-07.sid \
  --sor fixtures/core/core.sor \
  --device-id demo-device \
  --link-bind 127.0.0.1:30000 \
  --link-peer 127.0.0.1:30001 \
  --tun-name schc-demo0 \
  --tun-mtu 1280
```

TUN mode is supported only on Linux.
Creating and bringing up the interface normally requires the relevant operating-system privileges.
The runtime does not assign IPv6 addresses.
The runtime does not add routes.
The runtime does not add a packet-information header to TUN packets.

The UDP packet-boundary options and TUN options are mutually exclusive.

For the complete namespace and aiocoap application smoke demo, see the [coap-tun runbook](../demo/coap-tun/README.md).

## Exit codes and errors

Clap usage errors, missing subcommands, invalid argument combinations, and argument values rejected during Clap parsing use exit code 2.
Packet and frame hexadecimal decoding, rule loading, runtime, transport, operating-system, and other operation or input failures use exit code 1.
Successful validation, inspection, one-shot operations, and bounded endpoint runs use exit code 0.

## Non-goals

The CLI does not implement SCHC fragmentation or reassembly.
The CLI does not configure IPv6 addresses or routes.
