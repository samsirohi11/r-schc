# CoAP over TUN demo

From the workspace root, run `./demo/coap-tun/run.sh` as a normal user on
Linux. The wrapper creates a temporary two-namespace network, carries SCHC
frames over UDP between TUN-backed endpoints, and checks a CoAP `ping`/`pong`
exchange. It uses `sudo` for network setup and cleans up resources created by
the run.

See the [CLI and demo guide](../../docs/CLI.md#coap-over-tun-smoke-demo) for
prerequisites, setup details, expected success output, and failure behavior.
