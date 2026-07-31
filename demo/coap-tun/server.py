#!/usr/bin/env python3
# pyright: reportMissingImports=false
"""Small aiocoap server for the coap-tun demo."""

from __future__ import annotations

import argparse
import asyncio
import signal
from urllib.parse import urlsplit

import aiocoap
from aiocoap import resource

APPLICATION_ADDRESS = "2001:db8::2"
COAP_PORT = 5683
RESOURCE_PATH = "/c"
REQUEST_PAYLOAD = b"ping"
EXPECTED_CONTENT_FORMAT = 141
RESPONSE_PAYLOAD = b"pong"


def reconstructed_line(message: aiocoap.Message) -> str:
    original_uri = getattr(message, "_original_request_uri", None)
    if original_uri is not None:
        path = urlsplit(original_uri).path
    else:
        path = "/" + "/".join(message.opt.uri_path)
    content_format = message.opt.content_format
    content_format_value = "None" if content_format is None else f"{content_format.value}"
    return (
        "COAP_RECONSTRUCTED side=core direction=request "
        f"type={message.mtype} code={message.code} mid={message.mid} "
        f"token={message.token.hex()} path={path} "
        f"content_format={content_format_value} payload={message.payload!r}"
    )


class DemoResource(resource.Resource):
    async def render_get(self, request: aiocoap.Message) -> aiocoap.Message:
        print(reconstructed_line(request), flush=True)
        if (
            request.payload != REQUEST_PAYLOAD
            or request.opt.content_format != EXPECTED_CONTENT_FORMAT
        ):
            return aiocoap.Message(
                code=aiocoap.BAD_REQUEST,
                payload=b"expected ping with Content-Format 141",
            )

        return aiocoap.Message(code=aiocoap.CONTENT, payload=RESPONSE_PAYLOAD)


def resource_path(uri: str) -> list[str]:
    path = urlsplit(uri).path if "://" in uri else uri
    parts = [part for part in path.split("/") if part]
    if not parts:
        raise ValueError("resource URI must contain a path")
    return parts


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the coap-tun demo server.")
    parser.add_argument("--bind-address", default=APPLICATION_ADDRESS)
    parser.add_argument("--port", type=int, default=COAP_PORT)
    parser.add_argument("--uri", default=RESOURCE_PATH, help="resource path or URI")
    return parser.parse_args(argv)


async def serve(
    bind_address: str = APPLICATION_ADDRESS,
    port: int = COAP_PORT,
    uri: str = RESOURCE_PATH,
) -> None:
    site = resource.Site()
    site.add_resource(resource_path(uri), DemoResource())
    context = await aiocoap.Context.create_server_context(
        site,
        bind=(bind_address, port),
        transports=["udp6"],
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    signals = (signal.SIGINT, signal.SIGTERM)
    for signum in signals:
        loop.add_signal_handler(signum, stop.set)

    try:
        print(f"SERVER_READY bind=[{bind_address}]:{port} uri={uri}", flush=True)
        await stop.wait()
    finally:
        for signum in signals:
            loop.remove_signal_handler(signum)
        await context.shutdown()


def main() -> None:
    args = parse_args()
    asyncio.run(serve(args.bind_address, args.port, args.uri))


if __name__ == "__main__":
    main()
