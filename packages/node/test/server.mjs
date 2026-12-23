import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { createServer } from "node:https";
import { createSecureServer } from "node:http2";
import { once } from "node:events";
import { connect, createServer as createNetServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const NEWEST_CHROME = Math.max(
  ...readdirSync(new URL("../../../crates/twinr/profiles/chrome", import.meta.url))
    .map((file) => Number.parseInt(file, 10))
    .filter(Number.isFinite),
);

function certificate() {
  const dir = mkdtempSync(join(tmpdir(), "twinr-node-"));
  const [key, cert] = [join(dir, "key.pem"), join(dir, "cert.pem")];
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-days", "1",
    "-keyout", key, "-out", cert,
  ], { stdio: "ignore" });
  return { key: readFileSync(key), cert: readFileSync(cert) };
}

/** An HTTP/2-only TLS server on localhost; `handler(request, response)` answers every request. */
export async function h2Server(handler, options = {}) {
  const tls = certificate();
  const server = createSecureServer({ ...tls, allowHTTP1: false, ...options }, handler);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const sockets = new Set();
  server.on("secureConnection", (socket) => sockets.add(socket));
  const close = () => {
    server.close();
    sockets.forEach((socket) => socket.destroy());
  };
  return { url: `https://localhost:${server.address().port}`, ca: tls.cert, close };
}

/** A TLS server that only speaks HTTP/1.1. */
export async function http1Server() {
  const tls = certificate();
  const server = createServer(tls, (_, response) => response.end("old"));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return { url: `https://localhost:${server.address().port}`, ca: tls.cert, close: () => server.close() };
}

/**
 * A SOCKS5 server on 127.0.0.1 that wants `user`:`password` and tunnels every destination to
 * `port`; `asked` lists each destination as the client named it.
 */
export async function socksServer(port, user, password) {
  const asked = [];
  const server = createNetServer(async (client) => {
    const read = readerOf(client);
    const [, methods] = await read(2);
    await read(methods);
    client.write(Buffer.from([5, 2]));
    const [, userLength] = await read(2);
    const login = (await read(userLength)).toString();
    const [passwordLength] = await read(1);
    const ok = login === user && (await read(passwordLength)).toString() === password;
    client.write(Buffer.from([1, ok ? 0 : 1]));
    if (!ok) return client.end();
    const [, , , kind] = await read(4);
    const host = kind === 3 ? (await read((await read(1))[0])).toString() : (await read(kind === 1 ? 4 : 16)).join(".");
    asked.push(`${host}:${(await read(2)).readUInt16BE()}`);
    const upstream = connect(port, "127.0.0.1", () => {
      client.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
      client.pipe(upstream).pipe(client);
    });
    upstream.on("error", () => client.destroy());
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return { port: server.address().port, asked, close: () => server.close() };
}

function readerOf(socket) {
  let buffered = Buffer.alloc(0);
  let waiting;
  socket.on("data", (chunk) => {
    buffered = Buffer.concat([buffered, chunk]);
    waiting?.();
  });
  socket.on("error", () => {});
  return async (length) => {
    while (buffered.length < length) await new Promise((resolve) => { waiting = resolve; });
    const taken = buffered.subarray(0, length);
    buffered = buffered.subarray(length);
    return taken;
  };
}
