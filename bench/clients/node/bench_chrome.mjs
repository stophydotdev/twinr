// Real Chrome for bench/sites.py: `page <url> <prefix>` starts Chrome for Testing headful under
// Xvfb with a fresh profile, navigates once, and writes the first document response's status,
// headers and body to <prefix>.head and <prefix>.body, as every client does. After SETTLE_MS it
// also writes <prefix>.js.head and <prefix>.js.body: the last document response and the page's
// HTML once JavaScript ran, which a challenge that solves itself has replaced. CHROME names the
// binary; Chrome is driven over the DevTools protocol without --enable-automation. It runs with
// --disable-field-trial-config, as profiles are recorded: Chrome for Testing otherwise turns on
// the field trials it ships for testing, which add a TLS extension stable Chrome does not send.
// BENCH_PROXY, when set, is reached through a relay on 127.0.0.1 that sends each CONNECT on with
// the proxy's credentials, so neither its address nor its credentials are on Chrome's command line.
import { spawn } from "node:child_process";
import { resolve4 } from "node:dns/promises";
import { createServer } from "node:http";
import { connect as dial } from "node:net";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const SETTLE_MS = 15_000;
const START_MS = 15_000;
const TIMEOUT_MS = 30_000;

async function display() {
  const xvfb = spawn("Xvfb", ["-displayfd", "1", "-screen", "0", "1920x1080x24", "-nolisten", "tcp"], {
    stdio: ["ignore", "pipe", "ignore"],
  });
  const number = await new Promise((done) => xvfb.stdout.once("data", (data) => done(String(data).trim())));
  return { xvfb, name: `:${number}` };
}

async function devtools(profile) {
  const deadline = Date.now() + START_MS;
  while (Date.now() < deadline) {
    try {
      const [port, path] = readFileSync(join(profile, "DevToolsActivePort"), "utf8").split("\n");
      return `ws://127.0.0.1:${port}${path}`;
    } catch {
      await sleep(100);
    }
  }
  throw new Error("Chrome did not open its DevTools port");
}

function connect(url) {
  const socket = new WebSocket(url);
  const pending = new Map();
  const listeners = [];
  let next = 0;
  socket.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.id && pending.has(message.id)) {
      const { done, fail } = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) fail(new Error(message.error.message));
      else done(message.result);
    } else if (message.method) {
      for (const listener of listeners) listener(message);
    }
  });
  const send = (method, params = {}, sessionId) =>
    new Promise((done, fail) => {
      next += 1;
      pending.set(next, { done, fail });
      socket.send(JSON.stringify({ id: next, method, params, sessionId }));
    });
  const opened = new Promise((done) => socket.addEventListener("open", done, { once: true }));
  return { opened, send, on: (listener) => listeners.push(listener), close: () => socket.close() };
}

function headerLines(headers) {
  return Object.entries(headers).flatMap(([name, value]) => value.split("\n").map((line) => [name, line]));
}

function write(prefix, status, url, headers, body) {
  const lines = [`${status} ${url}`, ...headerLines(headers).map(([name, value]) => `${name.toLowerCase()}: ${value}`)];
  writeFileSync(`${prefix}.head`, `${lines.join("\n")}\n`);
  writeFileSync(`${prefix}.body`, body);
}

const PROXY = process.env.BENCH_PROXY ? new URL(process.env.BENCH_PROXY) : undefined;

async function relay() {
  if (PROXY.protocol !== "http:") throw new Error("the relay speaks only to an http:// proxy");
  const credentials = `${decodeURIComponent(PROXY.username)}:${decodeURIComponent(PROXY.password)}`;
  const authorization = `Proxy-Authorization: Basic ${Buffer.from(credentials).toString("base64")}\r\n`;
  const server = createServer();
  server.on("connect", (request, client) => {
    const upstream = dial(Number(PROXY.port || 80), PROXY.hostname, () => {
      upstream.write(`CONNECT ${request.url} HTTP/1.1\r\nHost: ${request.url}\r\n${PROXY.username ? authorization : ""}\r\n`);
      upstream.pipe(client);
      client.pipe(upstream);
    });
    upstream.on("error", () => client.destroy());
    client.on("error", () => upstream.destroy());
  });
  await new Promise((listening) => server.listen(0, "127.0.0.1", listening));
  return server;
}

// Every other client dials IPv4 here, and this host's IPv6 leaves from another address, so the
// page's host, with and without `www.`, is mapped to its IPv4 addresses.
async function ipv4Rules(url) {
  const host = new URL(url).hostname.replace(/^www\./, "");
  const rules = [];
  for (const name of [host, `www.${host}`]) {
    const addresses = await resolve4(name).catch(() => []);
    if (addresses.length) rules.push(`MAP ${name} ${addresses[0]}`);
  }
  return rules.length ? [`--host-resolver-rules=${rules.join(",")}`] : [];
}

async function page(url, prefix) {
  const { xvfb, name } = await display();
  const pinned = PROXY ? [] : await ipv4Rules(url);
  const local = PROXY ? await relay() : undefined;
  const proxy = local ? [`--proxy-server=http://127.0.0.1:${local.address().port}`] : [];
  const profile = mkdtempSync(join(tmpdir(), "bench-chrome-"));
  const chrome = spawn(
    process.env.CHROME,
    ["--no-sandbox", "--disable-field-trial-config", "--no-first-run", "--no-default-browser-check", "--lang=en-US", "--remote-debugging-port=0",
      `--user-data-dir=${profile}`, ...proxy, ...pinned, "about:blank"],
    { env: { ...process.env, DISPLAY: name }, stdio: "ignore" },
  );
  try {
    const cdp = connect(await devtools(profile));
    await cdp.opened;
    const { targetInfos } = await cdp.send("Target.getTargets");
    const tab = targetInfos.find((target) => target.type === "page");
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId: tab.targetId, flatten: true });
    const send = (method, params) => cdp.send(method, params, sessionId);
    const documents = [];
    const raw = new Map();
    let first;
    const firstDone = new Promise((done) => {
      cdp.on(({ method, params }) => {
        if (method === "Network.responseReceivedExtraInfo") raw.set(params.requestId, params);
        if (method === "Network.responseReceived" && params.type === "Document" && params.frameId === tab.targetId) {
          documents.push(params);
          first ??= params;
        }
        if (method === "Network.loadingFinished" && params.requestId === first?.requestId) done();
      });
    });
    await send("Network.enable");
    await send("Page.enable");
    await send("Page.navigate", { url });
    await Promise.race([firstDone, sleep(TIMEOUT_MS).then(() => Promise.reject(new Error("timed out")))]);
    const headersOf = (doc) => raw.get(doc.requestId)?.headers ?? doc.response.headers;
    const { body, base64Encoded } = await send("Network.getResponseBody", { requestId: first.requestId });
    write(prefix, first.response.status, first.response.url, headersOf(first), Buffer.from(body, base64Encoded ? "base64" : "utf8"));
    await sleep(SETTLE_MS);
    const last = documents.at(-1);
    const html = await send("Runtime.evaluate", { expression: "document.documentElement.outerHTML", returnByValue: true });
    write(`${prefix}.js`, last.response.status, last.response.url, headersOf(last), String(html.result.value ?? ""));
    cdp.close();
  } finally {
    chrome.kill("SIGKILL");
    xvfb.kill("SIGKILL");
    local?.close();
    await sleep(200);
    rmSync(profile, { recursive: true, force: true });
  }
}

const [scenario, url, prefix] = process.argv.slice(2);
if (scenario !== "page") throw new Error(`unknown scenario ${scenario}`);
await page(url, prefix);
process.exit(0);
