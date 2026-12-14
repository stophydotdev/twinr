"""A local HTTP/2 server over TLS, with a certificate only the test's CA signs."""

import asyncio
import json
import socket
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
import trustme
from hypercorn.asyncio import serve
from hypercorn.config import Config

FLAKY: list[str] = []
PAGE = b"<html><head><title>hi</title></head><body><p>hello from the test server</p></body></html>"


@dataclass(frozen=True)
class Server:
    url: str
    roots: bytes


async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
    if scope["type"] != "http":
        return
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    path = scope["path"]
    status, headers, content = 200, [(b"content-type", b"text/html")], PAGE
    if path == "/echo":
        seen = [[name.decode(), value.decode()] for name, value in scope["headers"]]
        reply = {"method": scope["method"], "headers": seen, "body": body.decode()}
        headers, content = [(b"content-type", b"application/json")], json.dumps(reply).encode()
    elif path == "/throttled":
        status, headers = 429, [*headers, (b"retry-after", b"7")]
    elif path == "/walled":
        status, headers = 403, [*headers, (b"cf-mitigated", b"challenge")]
    elif path == "/hollow":
        content = b"<html><head></head><body></body></html>"
    elif path == "/redirect":
        status, headers = 302, [(b"location", b"/")]
    elif path == "/slow":
        await asyncio.sleep(5)
    elif path == "/flaky":
        FLAKY.append(path)
        status = 502 if len(FLAKY) % 2 == 1 else 200
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": content})


@pytest.fixture(scope="session")
def server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Server]:
    ca = trustme.CA()
    certificate = ca.issue_cert("localhost")
    directory = tmp_path_factory.mktemp("tls")
    certfile, keyfile = directory / "cert.pem", directory / "key.pem"
    certificate.private_key_and_cert_chain_pem.write_to_path(str(certfile))
    certificate.private_key_pem.write_to_path(str(keyfile))
    config = Config()
    with socket.socket() as probe:
        probe.bind(("localhost", 0))
        port = probe.getsockname()[1]
    config.bind = [f"localhost:{port}"]
    config.certfile, config.keyfile = str(certfile), str(keyfile)
    config.alpn_protocols = ["h2"]
    config.accesslog = config.errorlog = None
    ready, stop = threading.Event(), threading.Event()

    async def run() -> None:
        async def until_stopped() -> None:
            while not stop.is_set():
                await asyncio.sleep(0.05)

        task = asyncio.ensure_future(serve(app, config, shutdown_trigger=until_stopped))  # type: ignore[arg-type]
        while socket.socket().connect_ex(("localhost", port)) != 0:
            await asyncio.sleep(0.01)
        ready.set()
        await task

    thread = threading.Thread(target=asyncio.run, args=(run(),), daemon=True)
    thread.start()
    ready.wait(10)
    yield Server(url=f"https://localhost:{port}", roots=ca.cert_pem.bytes())
    stop.set()
    thread.join(5)
