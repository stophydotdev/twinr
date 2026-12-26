// Records what Chromium sends for a page's request that DevTools' Fetch.continueRequest changes, for
// crates/twinr/fixtures/changes. Run with Playwright and openssl at hand:
//   node xtask/changes.mjs crates/twinr/fixtures/changes
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createSecureServer } from "node:http2";
import { createRequire } from "node:module";
import { createServer as createTlsServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { chromium } = createRequire(import.meta.url)("playwright");
const HOSTS = { a: "a.example.com", b: "b.example.org", c: "c.example.net" };
const NAMED = ["user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "accept-encoding",
  "accept-language", "upgrade-insecure-requests", "host", "connection"];
const dir = mkdtempSync(join(tmpdir(), "changes-"));
const [key, cert] = [join(dir, "key.pem"), join(dir, "cert.pem")];
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
  "-days", "2", "-subj", "/CN=changes"], { stdio: "ignore" });
const tls = { key: readFileSync(key), cert: readFileSync(cert) };

const FILES = { document: "text/html", frame: "text/html", script: "text/javascript", style: "text/css" };
const loads = (tag, set) => (url) =>
  `new Promise(d=>{const e=document.createElement('${tag}');e.onload=e.onerror=d;${set}=${url};document.body.append(e)})`;
const KINDS = {
  document: (url) => `void(location.href=${url})`,
  frame: loads("iframe", "e.src"),
  script: loads("script", "e.src"),
  style: loads("link", "e.rel='stylesheet';e.href"),
  image: loads("img", "e.src"),
  font: (url) => `new FontFace('f','url('+${url}+')').load().catch(()=>0)`,
  fetch: (url) => `fetch(${url}).then(r=>r.url,()=>'refused')`,
  xhr: (url) => `new Promise(d=>{const x=new XMLHttpRequest;x.open('GET',${url});x.onloadend=()=>d(x.responseURL||'refused');x.send()})`,
};
const body = (text) => Buffer.from(text).toString("base64");
const headers = (request) => {
  const kept = Object.entries(request.headers).filter(([name]) => name.toLowerCase() !== "cookie");
  return [...kept, ["X-Own", "1"], ["authorization", "token"]].map(([name, value]) => ({ name, value }));
};
const CHANGES = {
  none: () => ({}),
  path: (_, at) => ({ url: at.asked("/other") }),
  url: (_, at) => ({ url: at.away("/other") }),
  home: (_, at) => ({ url: at.a("/other") }),
  post: () => ({ method: "POST", postData: body("new") }),
  headers: (request) => ({ headers: headers(request) }),
  all: (request, at) => ({ url: at.away("/other"), method: "PUT", postData: body("new"), headers: headers(request) }),
  moved: (request, at) => ({ url: at.away("/moved"), headers: headers(request) }),
  resent: (_, at) => ({ url: at.away("/resent"), method: "POST", postData: body("new") }),
};

async function serve(kind, seen) {
  const answer = (method, host, target, raw, text, send) => {
    const [, id, path] = target.split("/");
    const sent = [];
    for (let at = 0; at < raw.length; at += 2) if (!raw[at].startsWith(":")) sent.push([raw[at], raw[at + 1]]);
    if (id !== "page" && path) seen(id, { method, host, path, sent, text });
    const origin = sent.find(([name]) => name.toLowerCase() === "origin")?.[1] ?? "*";
    const reply = { "access-control-allow-origin": origin, "cache-control": "no-store", "content-type": FILES[id.split("-")[0]] ?? "text/plain" };
    if (path === "moved" || path === "resent") reply.location = `/${id}/landed`;
    if (method === "OPTIONS") reply["access-control-allow-methods"] = "POST, PUT";
    send(path === "moved" ? 302 : path === "resent" ? 307 : 200, reply);
  };
  const read = (from, done) => {
    const parts = [];
    from.on("data", (part) => parts.push(part)).on("end", () => done(Buffer.concat(parts).toString()));
  };
  const plain = (request, response) => read(request, (text) =>
    answer(request.method, request.headers.host, request.url, request.rawHeaders, text, (status, reply) => {
      response.writeHead(status, reply);
      response.end();
    }));
  const server = kind === "h2" ? createSecureServer(tls) : kind === "http1" ? createTlsServer(tls, plain) : createServer(plain);
  if (kind === "h2") server.on("stream", (stream, head, _, raw) => read(stream, (text) =>
    answer(head[":method"], head[":authority"], head[":path"], raw, text, (status, reply) => {
      stream.respond({ ":status": status, ...reply });
      stream.end();
    })));
  await new Promise((ready) => server.listen(0, "127.0.0.1", ready));
  return server;
}

const short = (text) => text.replace(/https?:\/\/(\w)\.example\.\w+(:\d+)?/g, "$1").replace(/\/\w+-\w+-\w+\//g, "/");
function line({ method, host, path, sent, text }) {
  const cookies = sent.filter(([name]) => name.toLowerCase() === "cookie").map(([, value]) => value).join("; ");
  let listed = sent.filter(([name], at) => name.toLowerCase() !== "cookie" || sent.findIndex(([first]) => first === name) === at);
  listed = listed.map(([name, value]) => {
    const lower = name.toLowerCase();
    if (NAMED.includes(lower)) return name;
    if (lower === "cookie") return `${name}=${cookies.replaceAll(" ", "")}`;
    return `${name}=${lower === "accept" ? value.split(",")[0] : short(value)}`;
  });
  return `${method} ${host[0]}/${path}${text && ` ${text}`} | ${listed.join(" ")}`;
}

async function record(kind) {
  const requests = new Map();
  const server = await serve(kind, (id, request) => requests.get(id)?.push(request));
  const { port } = server.address();
  const browser = await chromium.launch({ channel: "chromium", args: ["--host-resolver-rules=MAP * 127.0.0.1", "--no-proxy-server"] });
  const origin = (host) => `${kind === "http" ? "http" : "https"}://${HOSTS[host]}:${port}`;
  const lines = {};
  const one = async (load, from, change) => {
    const id = `${load}-${from}-${change}`;
    requests.set(id, []);
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const cookies = Object.keys(HOSTS).flatMap((host) => (kind === "http" ? ["Lax"] : ["None", "Lax", "Strict"]).map((sameSite) =>
      ({ name: host + sameSite[0], value: "1", url: origin(host), sameSite, secure: kind !== "http" })));
    await context.addCookies(cookies);
    const page = await context.newPage();
    await page.goto(`${origin("a")}/page`);
    const devtools = await context.newCDPSession(page);
    const at = { a: (path) => `${origin("a")}/${id}${path}`, asked: (path) => `${origin(from)}/${id}${path}`,
      away: (path) => `${origin(from === "a" ? "b" : "c")}/${id}${path}` };
    // Chromium pauses a font's request twice, and only a change made both times goes out.
    devtools.on("Fetch.requestPaused", ({ requestId, request }) => {
      const asked = request.method !== "OPTIONS" && request.url.endsWith("/asked");
      devtools.send("Fetch.continueRequest", { requestId, ...(asked ? CHANGES[change](request, at) : {}) }).catch(() => {});
    });
    await devtools.send("Fetch.enable");
    const expression = KINDS[load](JSON.stringify(at.asked("/asked")));
    const { result } = await devtools.send("Runtime.evaluate", { expression, awaitPromise: true, userGesture: load === "document" });
    if (load === "document") await page.waitForURL((url) => !url.pathname.endsWith("/page"));
    await page.waitForTimeout(150);
    const shown = load === "document" ? page.url() : result.value;
    const sent = requests.get(id).filter(({ path }) => path !== "favicon.ico").map(line);
    lines[id] = [`${load} ${from} ${change}${typeof shown === "string" ? ` = ${short(shown)}` : ""}`, ...sent.map((each) => `  ${each}`)].join("\n");
    await context.close();
  };
  const all = Object.keys(KINDS).flatMap((load) => ["a", "b"].flatMap((from) => Object.keys(CHANGES)
    .filter((change) => change !== "home" || from === "b").map((change) => [load, from, change])));
  const queue = [...all];
  await Promise.all(Array.from({ length: 6 }, async () => {
    for (let next = queue.shift(); next; next = queue.shift()) await one(...next);
  }));
  const version = browser.version();
  await browser.close();
  server.close();
  return { version, lines: all.map((each) => [each[0], lines[each.join("-")]]) };
}

const target = process.argv[2];
const recorded = await Promise.all(["h2", "http1", "http"].map(async (kind) => [kind, await record(kind)]));
for (const [kind, { version, lines }] of recorded) {
  const xhr = lines.filter(([load]) => load === "xhr").map(([, text]) => text.replaceAll("xhr", "fetch"));
  const fetches = lines.filter(([load]) => load === "fetch").map(([, text]) => text);
  const odd = xhr.filter((text, at) => text !== fetches[at]);
  if (odd.length) throw new Error(`${kind}: an XMLHttpRequest differs from a fetch():\n${odd.join("\n")}`);
  for (const load of Object.keys(KINDS).filter((load) => load !== "xhr")) {
    const texts = lines.filter(([of]) => of === load).map(([, text]) => text);
    writeFileSync(join(target, `${load}.${kind}.txt`), `Chromium ${version}\n${texts.join("\n")}\n`);
  }
}
