import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { createServer } from "node:https";
import { createSecureServer } from "node:http2";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const NEWEST_CHROME = Math.max(
  ...readdirSync(new URL("../../../profiles/chrome", import.meta.url))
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
export async function h2Server(handler) {
  const tls = certificate();
  const server = createSecureServer({ ...tls, allowHTTP1: false }, handler);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return { url: `https://localhost:${server.address().port}`, ca: tls.cert, close: () => server.close() };
}

/** A TLS server that only speaks HTTP/1.1. */
export async function http1Server() {
  const tls = certificate();
  const server = createServer(tls, (_, response) => response.end("old"));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return { url: `https://localhost:${server.address().port}`, ca: tls.cert, close: () => server.close() };
}
