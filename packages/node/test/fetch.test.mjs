import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { promisify } from "node:util";

import { createFetch } from "../fetch.mjs";
import { h2Server } from "./server.mjs";

const OWN = /^(:|sec-|accept|user-agent$|priority$|upgrade-insecure|cache-control$|pragma$|connection$|host$|origin$|transfer-encoding$)/;
const REPLIES = {
  "/": [200, { "content-type": "text/html; charset=utf-8", "x-many": ["1", "2"], "set-cookie": ["a=1", "b=2"] }, "<p>hi</p>"],
  "/json": [200, { "content-type": "application/json" }, '{"a":[1]}'],
  "/empty": [204, {}, ""],
  "/named": [200, { "x-many": Buffer.from("日本 é").toString("latin1") }, "x"],
  "/missing": [404, {}, "gone"],
  "/redirect": [302, { location: "/json#part" }, ""],
  "/to-echo": [303, { location: "/echo" }, ""],
  "/walled": [403, { "cf-mitigated": "challenge" }, "<title>Just a moment...</title>"],
};

let server;
let ours;
let slowClosed;

/** What the server answers, over HTTP/1.1 for Node's own fetch and HTTP/2 for twinr's. */
function answer(request, response) {
  const chunks = [];
  request.on("data", (chunk) => chunks.push(chunk));
  request.on("end", () => {
    if (request.url === "/slow") return void response.on("close", () => slowClosed?.());
    if (request.url.startsWith("/echo")) {
      const headers = Object.entries(request.headers).filter(([name]) => !OWN.test(name));
      const heard = { method: request.method, url: request.url, headers: Object.fromEntries(headers), body: Buffer.concat(chunks).toString() };
      response.writeHead(200, { "content-type": "application/json" });
      return void response.end(JSON.stringify(heard));
    }
    const [status, headers, body] = REPLIES[request.url];
    response.writeHead(status, headers);
    response.end(request.method === "HEAD" ? undefined : body);
  });
}

before(async () => {
  server = await h2Server(answer, { allowHTTP1: true });
  ours = createFetch({ browser: "chrome", os: "linux", ca: server.ca, allowPrivateAddresses: true });
});

after(() => server.close());

/** Runs `script`, the body of an async function of `fetch` and `url`, on Node's own fetch. */
async function node(script) {
  const ca = join(mkdtempSync(join(tmpdir(), "twinr-fetch-")), "ca.pem");
  writeFileSync(ca, server.ca);
  const code = `(async (fetch, url) => {${script}})(fetch, ${JSON.stringify(server.url)}).then((value) => console.log(JSON.stringify(value)))`;
  const env = { ...process.env, NODE_EXTRA_CA_CERTS: ca, NODE_USE_ENV_PROXY: "0" };
  const { stdout } = await promisify(execFile)(process.execPath, ["-e", code], { env });
  return JSON.parse(stdout);
}

async function same(script) {
  const run = new Function("fetch", "url", `return (async () => {${script}})()`);
  const [mine, theirs] = await Promise.all([run(ours, server.url), node(script)]);
  assert.deepEqual(JSON.parse(JSON.stringify(mine)), theirs, script);
}

const ASKED = [
  `"/echo?q=a b"`,
  `"/echo", { headers: { "X-One": "1", "x-two": "2" } }`,
  `"/echo", { headers: { cookie: "a=1; __Secure-b=2=3" } }`,
  `"/echo", { method: "post", body: "text" }`,
  `"/echo", { method: "POST", body: new URLSearchParams({ a: "1 2" }) }`,
  `"/echo", { method: "PUT", body: JSON.stringify({ a: 1 }), headers: { "content-type": "application/json" } }`,
  `"/echo", { method: "POST", body: new Blob(["<a/>"], { type: "text/xml" }) }`,
  `"/echo", { method: "DELETE" }`,
  `"/to-echo", { method: "POST", body: "x" }`,
];

describe("fetch against Node's own", () => {
  for (const asked of ASKED) {
    test(`the server hears the same from ${asked}`, () => same(`return (await fetch(url + ${asked})).json()`));
  }

  for (const [path, init] of [["/", "{}"], ["/json", "{}"], ["/empty", "{}"], ["/named", "{}"], ["/missing", "{}"], ["/redirect", "{}"], ["/", "{ method: 'HEAD' }"], ["/redirect", "{ redirect: 'manual' }"]]) {
    test(`${path} with ${init} reads the same`, () =>
      same(`const page = await fetch(url + "${path}", ${init});
        const { status, ok, url: ended, redirected, bodyUsed } = page;
        const headers = ["content-type", "x-many", "set-cookie", "location"].map((name) => page.headers.get(name));
        return { status, ok, ended, redirected, bodyUsed, headers, cookies: page.headers.getSetCookie(), text: await page.text(), used: page.bodyUsed };`));
  }

  test("failures have the same names", async () => {
    const name = (call) => `try { await ${call}; } catch (error) { return error.name; }`;
    await same(name(`fetch("no url")`));
    await same(name(`fetch("https://localhost:1/")`));
    await same(name(`fetch(url + "/redirect", { redirect: "error" })`));
    await same(name(`fetch(url + "/slow", { signal: AbortSignal.timeout(100) })`));
    await same(name(`fetch(url + "/slow", { signal: AbortSignal.abort() })`));
    await same(name(`fetch(url + "/", { method: "GET", body: "x" })`));
  });
});

describe("twinr's fetch", () => {
  test("an abort stops the request itself", async () => {
    const closed = new Promise((resolve) => (slowClosed = resolve));
    const stop = new AbortController();
    const asked = ours(`${server.url}/slow`, { signal: stop.signal });
    setTimeout(() => stop.abort(new Error("enough")), 50);
    await assert.rejects(asked, /enough/);
    await closed;
    const stuck = { method: "POST", body: new ReadableStream(), duplex: "half", signal: AbortSignal.timeout(50) };
    await assert.rejects(ours(server.url, stuck), { name: "TimeoutError" });
  });

  test("names the wall, keeps no cookies between calls and refuses a dispatcher", async () => {
    const walled = await ours(`${server.url}/walled`);
    assert.deepEqual([walled.verdict.kind, walled.verdict.vendor], ["walled", "cloudflare"]);
    await ours(`${server.url}/`);
    assert.equal((await (await ours(`${server.url}/echo`)).json()).headers.cookie, undefined);
    await assert.rejects(ours(server.url, { dispatcher: {} }), /createFetch a proxy/);
  });
});
