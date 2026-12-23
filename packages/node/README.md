# @stophy/twinr

The HTTP client for Node.js that looks like a real browser, down to the bytes.

[![npm](https://img.shields.io/npm/v/@stophy/twinr.svg)](https://www.npmjs.com/package/@stophy/twinr) [![CI](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml/badge.svg)](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml) [![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/stophydotdev/twinr/blob/main/LICENSE)

Its TLS handshake, HTTP/2 frames, header order and client hints match a real Chrome or Firefox byte for byte, and every response tells you whether a bot wall answered instead of the page. It runs on [twinr](https://github.com/stophydotdev/twinr)'s Rust engine.

## Install

```sh
npm install @stophy/twinr
```

Node.js 20 or later, ESM and CommonJS, written in TypeScript. Prebuilt for Linux (x64 and arm64, glibc and musl), macOS (x64 and arm64) and Windows x64.

## Features

- Chrome 155 to 159, Edge, Brave, Opera, Firefox 160 to 162 and Safari 27, each checked against bytes captured from the real browser
- A verdict on every response, for 17 bot-wall vendors and captcha gates
- Parallel requests share one HTTP/2 connection, as Chrome's do
- Sessions built from a real browser's `User-Agent`, for cookie handoff
- HTTP, SOCKS5 and SOCKS5h proxies with login
- A shared per-site limiter, client-hint memory and DNS cache
- `browser`, `os` and `version` typed from the bundled profiles, so a typo fails type-checking

## Quick start

```ts
import { Session } from "@stophy/twinr";

const session = new Session({ browser: "chrome", os: "linux" });
const page = await session.get("https://example.com");

switch (page.verdict.kind) {
  case "ok":
    console.log(page.text());
    break;
  case "walled":
    console.log("blocked by", page.verdict.vendor, page.verdict.signal);
    break;
  case "throttled":
    console.log(`retry in ${page.verdict.retryAfter ?? "?"} s`);
    break;
  default:
    console.log(page.status, page.verdict.kind); // "refused" or "hollow"
}
```

## Coming from fetch

```ts
import { fetch } from "@stophy/twinr/fetch";

const page = await fetch("https://example.com");
console.log(page.status, await page.text(), page.verdict.kind);
```

It takes what `fetch` takes and gives back a standard `Response` with a `verdict`. `createFetch(options)` makes one with a proxy, another browser or any other session option. It is not a complete replacement. What differs:

- It sends as Chrome, so Chrome's own headers go out too.
- The whole body is read before the promise resolves, and one past 20 MiB fails; `maxBodySize` moves the limit.
- A request stops after 120 seconds unless `timeout` says otherwise.
- `localhost` and private addresses are refused unless `allowPrivateAddresses` is true.
- `dispatcher` throws; give `createFetch` a `proxy`. `cache`, `mode`, `credentials` and `keepalive` do nothing.
- `clone()` loses `url` and `verdict`.

## Sessions

A session is one browser identity for life: its profile, cookie jar, connection pool, proxy and locale.

```ts
const session = new Session({
  browser: "chrome",        // "chrome" | "firefox"
  os: "windows",            // "linux" | "windows" | "macos"
  version: 157,             // leave it out for the newest
  locale: "de-DE",
  timeout: 60,              // seconds, the whole request
  connectTimeout: 10,
  maxBodySize: 10 * 1024 * 1024,
  retries: 2,
});

const created = await session.request("POST", "https://api.example.com/items", {
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ q: "shoes" }),
});
```

## Cookie handoff

A clearance cookie only keeps working from a client that presents the same browser. Build the session from the browser's own `User-Agent`, then import its cookies in the DevTools or Playwright format:

```ts
const session = new Session({
  userAgent: await page.evaluate(() => navigator.userAgent),
  userAgentData: await page.evaluate(async () =>
    await navigator.userAgentData.getHighEntropyValues(["platformVersion"]),
  ),
});
session.importCookies(await browserContext.cookies());
```

A mobile browser, Edge, Opera or any user agent no bundled profile sends throws `UserAgentError` with its `reason`.

## Proxies

```ts
new Session({ browser: "chrome", os: "linux", proxy: "socks5h://user:pass@de.proxy.example:1080" });
```

`http://` (CONNECT), `socks5://` and `socks5h://`. A refused tunnel throws `ProxyRefusedError` with `status`.

## Shared across sessions

```ts
import { HintMemory, Limiter, Session } from "@stophy/twinr";

const limiter = new Limiter({ max: 64 });     // learns each site's limit, backs off on throttles
const hintMemory = new HintMemory();          // sends the client hints a site asked for up front
const session = new Session({
  browser: "chrome", os: "linux",
  limiter, lane: "search", hintMemory,
  resolve: { "lab.example": ["10.0.0.5"] },   // pin a host, like curl --resolve
});
limiter.snapshot("example.com", "search");
```

## Errors

Bot walls, throttles and 403s are responses with verdicts, not errors. Failures are classes named for each error, such as `NoProfileError`, `TimeoutError` or `ProxyRefusedError`, all extending `TwinrError` with the name in `code`:

```ts
import { ProxyRefusedError, TimeoutError } from "@stophy/twinr";

try {
  await session.get(url);
} catch (error) {
  if (error instanceof ProxyRefusedError) console.log("proxy said", error.status);
  else if (!(error instanceof TimeoutError)) throw error;
}
```

## Performance

From twinr's [bench/results.md](https://github.com/stophydotdev/twinr/blob/main/bench/results.md): 64 requests in flight on one session, one local HTTPS server, the median of 5 runs.

| | @stophy/twinr | wreq-js 3.3.0 |
|---|--:|--:|
| Newest Chrome it matches | 159 | 149 |
| req/s | **58,312** | 39,470 |
| CPU µs per request | **25.0** | 46.4 |
| Cold start | **64.8 ms** | 74.6 ms |
| Live sites behind bot walls passed | **13/27** | 12/27 |

## Documentation

- [Repository](https://github.com/stophydotdev/twinr): profiles, verdicts, benchmarks
- [llms.txt](https://github.com/stophydotdev/twinr/blob/main/llms.txt) for coding agents

MIT licensed. Use twinr to collect public data, test, research and automate your own accounts, within each site's terms and the law where you run it.
