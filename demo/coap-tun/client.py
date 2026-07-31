#!/usr/bin/env python3
# pyright: reportMissingImports=false
"""Small aiocoap client for the coap-tun demo."""

from __future__ import annotations

import argparse
import asyncio

import aiocoap
from aiocoap import error

DEVICE_ADDRESS = "2001:db8::1"
APPLICATION_ADDRESS = "2001:db8::2"
COAP_PORT = 5683
RESOURCE_PATH = "/c"
DEFAULT_URI = f"coap://[{APPLICATION_ADDRESS}]:{COAP_PORT}{RESOURCE_PATH}"
REQUEST_PAYLOAD = b"ping"
EXPECTED_CONTENT_FORMAT = 141
RESPONSE_PAYLOAD = b"pong"
DEFAULT_TIMEOUT = 5.0


def reconstructed_line(message: aiocoap.Message) -> str:
    content_format = message.opt.content_format
    content_format_value = "None" if content_format is None else f"{content_format.value}"
    return (
        "COAP_RECONSTRUCTED side=device direction=response "
        f"type={message.mtype} code={message.code} mid={message.mid} "
        f"token={message.token.hex()} content_format={content_format_value} "
        f"payload={message.payload!r}"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the coap-tun demo client.")
    parser.add_argument("--bind-address", default=DEVICE_ADDRESS)
    parser.add_argument("--port", type=int, default=COAP_PORT)
    parser.add_argument("--uri", default=DEFAULT_URI)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    return parser.parse_args(argv)


async def exchange(
    bind_address: str = DEVICE_ADDRESS,
    port: int = COAP_PORT,
    uri: str = DEFAULT_URI,
    timeout: float = DEFAULT_TIMEOUT,
) -> int:
    context = await aiocoap.Context.create_server_context(
        None,
        bind=(bind_address, port),
        transports=["udp6"],
    )
    try:
        print(f"CLIENT_READY bind=[{bind_address}]:{port} uri={uri}", flush=True)
        request = aiocoap.Message(
            code=aiocoap.GET,
            uri=uri,
            payload=REQUEST_PAYLOAD,
        )
        request.opt.content_format = EXPECTED_CONTENT_FORMAT

        try:
            response = await asyncio.wait_for(
                context.request(request).response,
                timeout=timeout,
            )
        except (asyncio.TimeoutError,):
            print("CLIENT_RESULT timeout", flush=True)
            return 1
        except (error.NetworkError, OSError, ValueError) as exc:
            print(f"CLIENT_RESULT error={type(exc).__name__}: {exc}", flush=True)
            return 1

        print(reconstructed_line(response), flush=True)
        if response.code != aiocoap.CONTENT or response.payload != RESPONSE_PAYLOAD:
            print(
                f"CLIENT_RESULT unexpected code={response.code} "
                f"payload={response.payload!r}",
                flush=True,
            )
            return 1

        print(
            f"CLIENT_RESULT code={response.code} payload={response.payload!r}",
            flush=True,
        )
        return 0
    finally:
        await context.shutdown()


def main() -> None:
    args = parse_args()
    raise SystemExit(asyncio.run(exchange(args.bind_address, args.port, args.uri, args.timeout)))


if __name__ == "__main__":
    main()
