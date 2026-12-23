"""A local HTTP/2 server over TLS, with a certificate only the test's CA signs."""

import asyncio
import json
import os
import socket
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
import trustme
from hypercorn.asyncio import serve
from hypercorn.config import Config

os.environ["no_proxy"] = "*"
FLAKY: list[str] = []
HINTED: list[str] = []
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
    if path.startswith(("/echo", "/hinted")):
        seen = [[name.decode(), value.decode()] for name, value in scope["headers"]]
        reply = {"method": scope["method"], "headers": seen, "body": body.decode()}
        reply["target"] = scope["raw_path"].decode() + "?" + scope["query_string"].decode()
        headers, content = [(b"content-type", b"application/json")], json.dumps(reply).encode()
    if path == "/hinted":
        HINTED.append(path)
        hints = b"sec-ch-ua-arch, sec-ch-ua-bitness"
        headers = [*headers, (b"accept-ch", hints), (b"critical-ch", hints)]
    elif path == "/shift-jis":
        headers, content = [(b"content-type", b"text/html; charset=shift_jis")], "日本語".encode("shift_jis")
    elif path == "/throttled":
        status, headers = 429, [*headers, (b"retry-after", b"7")]
    elif path == "/walled":
        status, headers = 403, [*headers, (b"cf-mitigated", b"challenge")]
    elif path == "/hollow":
        content = b"<html><head></head><body></body></html>"
    elif path == "/redirect":
        status, headers = 302, [(b"location", b"/")]
    elif path == "/loop":
        status, headers = 302, [(b"location", b"/loop")]
    elif path == "/to-echo":
        status, headers = 303, [(b"location", b"/echo"), (b"set-cookie", b"hop=1")]
    elif path == "/cookies":
        headers = [*headers, (b"set-cookie", b"a=1; Path=/"), (b"set-cookie", b'b="two"; Path=/; Secure')]
    elif path == "/missing":
        status = 404
    elif path == "/json-latin":
        headers, content = [(b"content-type", b"application/json")], '{"é": [1, null]}'.encode()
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
    certificate = ca.issue_cert("localhost", "shop.test", "other.test")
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


@dataclass(frozen=True)
class Socks:
    port: int
    asked: list[str]


async def _socks(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, target: int, asked: list[str]
) -> None:
    _, methods = await reader.readexactly(2)
    await reader.readexactly(methods)
    writer.write(bytes([5, 2]))
    _, length = await reader.readexactly(2)
    user = await reader.readexactly(length)
    password = await reader.readexactly((await reader.readexactly(1))[0])
    accepted = (user, password) == (b"alice", b"s3cret")
    writer.write(bytes([1, 0 if accepted else 1]))
    if not accepted:
        writer.close()
        return
    _, _, _, kind = await reader.readexactly(4)
    size = (await reader.readexactly(1))[0] if kind == 3 else 4 if kind == 1 else 16
    host = await reader.readexactly(size)
    port = int.from_bytes(await reader.readexactly(2), "big")
    asked.append(f"{host.decode() if kind == 3 else host.hex()}:{port}")
    up_reader, up_writer = await asyncio.open_connection("127.0.0.1", target)
    writer.write(bytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))

    async def pipe(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
        while chunk := await source.read(65536):
            sink.write(chunk)
            await sink.drain()
        sink.close()

    await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer), return_exceptions=True)


@pytest.fixture
def socks(server: Server) -> Iterator[Socks]:
    """A SOCKS5 proxy that wants `alice:s3cret` and tunnels every destination to the server."""
    target = int(server.url.rsplit(":", 1)[1])
    asked: list[str] = []
    started: list[int] = []
    ready, stop = threading.Event(), threading.Event()

    async def run() -> None:
        listening = await asyncio.start_server(
            lambda reader, writer: _socks(reader, writer, target, asked), "127.0.0.1", 0
        )
        started.append(listening.sockets[0].getsockname()[1])
        ready.set()
        while not stop.is_set():
            await asyncio.sleep(0.05)
        listening.close()

    thread = threading.Thread(target=asyncio.run, args=(run(),), daemon=True)
    thread.start()
    ready.wait(10)
    yield Socks(port=started[0], asked=asked)
    stop.set()
    thread.join(5)
