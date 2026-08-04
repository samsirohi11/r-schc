# coap-tun demo

This demo runs a complete local SCHC and CoAP exchange across two Linux network namespaces.

The device namespace and core namespace each contain one TUN interface named `rschc0`.

The namespaces are connected by a private IPv4 veth link that carries the SCHC UDP transport.

The application traffic remains IPv6 and is routed through the TUN interfaces.

## Prerequisites

Run the demo on Linux as a normal user with permission to use `sudo`.

The host needs Rust and Cargo 1.93.1, Bash, Python 3.10 or newer, and `python3 -m pip`.

The privileged phase also needs `ip`, `sysctl`, `setpriv`, and a readable and writable `/dev/net/tun`.

The checked-in core inputs must remain available at `fixtures/core/ietf-schc@2026-05-07.sid` and `fixtures/core/core.sor`.

The wrapper refuses to run as root so that the build, dependency installation, and temporary dependency cleanup remain owned by the invoking user.

## Run

From the repository root, run one command as a normal user.

```sh
./demo/coap-tun/run.sh
```

The wrapper builds `schc-cli` with `cargo build --locked --release -p schc-cli --bin r-schc` before entering the privileged phase.

It installs `aiocoap==0.4.17` from `requirements.txt` into a fresh user-owned `/tmp` directory with `pip --target`.

The temporary dependency directory is passed explicitly through `sudo` and is removed when the wrapper exits.

No repository virtual environment, `--user` installation, or global Python state is used.

The privileged harness creates unique namespaces and veth names, starts the two SCHC endpoints, and then drops the CoAP server and client to the invoking UID and GID with cleared supplementary groups.

The dropped application processes receive only the needed `HOME` and `PYTHONPATH` values.

## Topology

The device side uses `2001:db8::1/128` on its loopback and `10.253.0.1:56830` on its veth.

The core side uses `2001:db8::2/128` on its loopback and `10.253.0.2:56831` on its veth.

The veth endpoints use the `10.253.0.0/30` point-to-point subnet.

Each namespace has an explicit `/128` route to the opposite application address through its `rschc0` TUN interface with an explicit source address.

The CoAP server binds to `coap://[2001:db8::2]:5683/c`.

The CoAP client binds to `[2001:db8::1]:5683` and sends a GET to that server URI.

The client sends `b"ping"` with Content-Format option value `141`.

The server accepts that exact demo request and returns `2.05 Content` with payload `b"pong"`.

## Success evidence

`TOPOLOGY_READY` means the namespaces, links, TUN devices, IPv6 addresses, and reciprocal route lookups passed.

After the application exchange, the harness prints four raw Rule 16 and Rule 17 operation reports, reconstructed CoAP messages, and `DEMO_SUCCESS`.

The operation fields are cross-checked between each compressor and decompressor before success is printed.

A successful run has this stable shape, with dynamic MID and token values shown as an example.

```text
TOPOLOGY_READY
R_SCHC_OPERATIONS
operation=outbound rule=16/8 received=63 sent=11
operation=inbound rule=16/8 received=11 sent=63
operation=outbound rule=17/8 received=59 sent=12
operation=inbound rule=17/8 received=12 sent=59
SCHC_REQUEST device -> core
  device r-schc: IPv6/UDP/CoAP 63 bytes -> Rule 16/8 -> SCHC 11 bytes
  core r-schc: SCHC 11 bytes -> Rule 16/8 -> reconstructed IPv6/UDP/CoAP 63 bytes
  COAP_RECONSTRUCTED side=core direction=request type=CON code=GET mid=41201 token=01a2b3c4 path=/c content_format=141 payload=b'ping'
SCHC_RESPONSE core -> device
  core r-schc: IPv6/UDP/CoAP 59 bytes -> Rule 17/8 -> SCHC 12 bytes
  device r-schc: SCHC 12 bytes -> Rule 17/8 -> reconstructed IPv6/UDP/CoAP 59 bytes
  COAP_RECONSTRUCTED side=device direction=response type=ACK code=2.05 Content mid=41201 token=01a2b3c4 content_format=None payload=b'pong'
DEMO_SUCCESS
```

The `COAP_RECONSTRUCTED` lines come from aiocoap after r-schc has written the decompressed IPv6 packet into the peer TUN interface.

The core line is derived from the received request Message, including its CoAP type, code, MID, token, path, Content-Format, and payload.

The device line is derived from the received response Message, including its CoAP type, code, MID, token, Content-Format, and payload.

Rule 16 compresses the device request and reconstructs it at the core.

Rule 17 compresses the core response and reconstructs it at the device.

The byte counts above are an observed successful run, not an invariant contract.

CoAP token, message ID, options, and other packet details can change the received and sent byte counts.

Unrelated IPv6 control traffic, including Rule 25 reports, may appear in the endpoint logs.

Rule 25 traffic is intentionally ignored by the success checks.

## Failure behavior and cleanup

The harness waits boundedly for both `READY` lines, the server readiness line, the client result, the four required operation reports, and process termination.

The exact successful client line is `CLIENT_RESULT code=2.05 Content payload=b'pong'`.

On failure, the root harness prints bounded portions of separate device, core, server, and client logs.

It also prints link, address, and route state for both namespaces.

The wrapper and root harness handle normal exit and termination signals.

They terminate and reap child processes, remove only resources created by the current run, and remove temporary directories.

The privileged phase requires root because it creates namespaces, veth devices, and TUN interfaces.

The wrapper remains the supported entry point and keeps all build and Python dependency work outside the root phase.
