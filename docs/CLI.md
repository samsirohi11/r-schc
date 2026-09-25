# CLI and demo guide

Run these commands from the `r-schc` workspace root. The `r-schc` CLI validates
and inspects rule inputs, compresses or decompresses one packet, and runs a
long-lived core or device endpoint.

## Build and inspect commands

Build the CLI and check the supported commands and flags:

```sh
cargo build --locked -p schc-cli --bin r-schc
cargo run --locked -p schc-cli --bin r-schc -- --help
cargo run --locked -p schc-cli --bin r-schc -- run device --help
```

Every command that loads rules requires a SID registry in JSON and a Set of
Rules (SoR) in CBOR. The checked-in demo inputs are `fixtures/core/ietf-schc@2026-09-22.sid`
and `fixtures/core/core.sor`.

```sh
cargo run --locked -p schc-cli --bin r-schc -- validate \
  --sid fixtures/core/ietf-schc@2026-09-22.sid \
  --sor fixtures/core/core.sor

cargo run --locked -p schc-cli --bin r-schc -- inspect \
  --sid fixtures/core/ietf-schc@2026-09-22.sid \
  --sor fixtures/core/core.sor
```

`validate` checks the registry and rules. `inspect` prints the compressor's
decision tree.

## One-packet operations

Both operations also require `--device-id ID`. `--position` is `device` or
`core`: device compression is uplink, core compression is downlink; core
decompression receives uplink, and device decompression receives downlink.
Supply `--device-iid` or `--application-iid` as exactly 16 hexadecimal digits
when the selected rule uses that external IID.

```sh
target/debug/r-schc compress --sid fixtures/core/ietf-schc@2026-09-22.sid \
  --sor fixtures/core/core.sor --device-id demo-device \
  --position device --packet-hex "$PACKET_HEX"

target/debug/r-schc decompress --sid fixtures/core/ietf-schc@2026-09-22.sid \
  --sor fixtures/core/core.sor --device-id demo-device \
  --position core --frame-hex "$FRAME_HEX"
```

Packet and frame arguments are non-empty, even-length ASCII hex. Output hex is
lowercase; compression reports the selected RuleID, meaningful bit count, and
octet-padded SCHC bytes. Decompression reports the matched RuleID and packet
bytes.

## Long-running endpoints

`run device` and `run core` both need the rule inputs, `--device-id`,
`--link-bind ADDR`, and `--link-peer ADDR`. Choose exactly one packet boundary:

- UDP packet boundaries: provide both `--packet-ingress-bind ADDR` and
  `--packet-output-peer ADDR`.
- Linux TUN: provide `--tun-name NAME`; optional `--tun-mtu MTU` defaults to
  1280 and must be at least 1280 for IPv6.

The UDP packet options and TUN options cannot be combined. The SCHC link sends
one raw, octet-padded frame per UDP datagram and checks the expected peer. A
bounded run can use `--operation-limit COUNT`; zero exits after readiness, and
timeouts or dropped malformed traffic do not count. Endpoints print `READY` to
stdout, operation reports and recoverable drops to stderr. Usage errors exit 2;
operation and input failures exit 1.

TUN mode is Linux-only and normally requires permission to create the
interface. The runtime brings it up but does not assign addresses or routes.
For a complete network-namespace example, use the demo below.

## CoAP over TUN smoke demo

Run the wrapper as a normal user on Linux:

```sh
./demo/coap-tun/run.sh
```

It builds the release CLI, installs `aiocoap==0.4.17` into a temporary
directory, and uses `sudo` for the namespace, veth, TUN, address, and route
setup. It then runs device and core endpoints with a CoAP client and server.
The invoking user needs Cargo, Bash, Python 3.10 or newer with `python3 -m pip`,
`sudo`, and the host needs `ip`, `sysctl`, `setpriv`, and readable/writable
`/dev/net/tun`. The wrapper must not be run as root.

The client sends a CoAP GET with payload `ping` and Content-Format 141; the
server returns `2.05 Content` with payload `pong`. Success ends with
`DEMO_SUCCESS`, after checks for the two SCHC rules and reconstructed request
and response. Byte counts, message IDs, and tokens vary. The harness reports
separate role logs and topology details on failure, then cleans up processes,
temporary files, and resources created for that run.

The CLI supports the checked-in IPv6, UDP, CoAP, ICMPv6, generic-payload, and
no-compression paths, with octet-padded SCHC frame input and output. The runtime
API also supports exact-bit frames. SCHC fragmentation and reassembly are not
implemented.
