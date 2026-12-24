# @stophy/twinr

[![npm](https://img.shields.io/npm/v/@stophy/twinr)](https://www.npmjs.com/package/@stophy/twinr) [![Node.js 20+](https://img.shields.io/badge/node-20%2B-blue)](https://www.npmjs.com/package/@stophy/twinr) [![CI](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml/badge.svg)](https://github.com/stophydotdev/twinr/actions/workflows/ci.yml) [![MIT license](https://img.shields.io/badge/license-MIT-blue)](https://github.com/stophydotdev/twinr/blob/main/LICENSE)

An HTTP client for Node.js that sends the same bytes as a real browser. Use it when a page loads in your browser but your code gets a 403.

- **Looks like the browser it names.** The TLS handshake, HTTP/2 frames, header order and client hints are those of Chrome, Edge, Brave, Opera, Firefox or Safari.
- **Tells you when you are blocked.** Ask any response for its verdict, which names the bot wall that answered instead of the page.
- **Fast.** 1.5 times the requests per second of wreq-js, for about half the CPU.
- **Safer by default.** Private addresses are refused after every redirect, and your credentials stay with the site you sent them to.
- **Typed.** ESM and CommonJS. A browser or system twinr does not have fails type-checking.

![Requests per second, CPU per request and cold start of twinr, wreq, primp and curl_cffi](https://raw.githubusercontent.com/stophydotdev/twinr/main/docs/speed.svg)

Measured before 0.2.0, with 64 requests at once on one session, against a server on the same machine. [Performance](#performance) has the numbers.

twinr does not run JavaScript. For a page that needs it, use a browser such as [stophwright](https://github.com/stophydotdev/stophwright), then [hand its cookies to twinr](https://github.com/stophydotdev/twinr/blob/main/docs/guide/cookies.md#take-over-from-a-real-browser).

This package does not send a page's own `fetch` and script requests or open WebSockets. Only the Rust crate does.

## Quick start

```bash
npm install @stophy/twinr
```

```js
import { Session } from "@stophy/twinr";

const session = new Session({ browser: "chrome", os: "linux" });
const page = await session.get("https://quotes.toscrape.com");
console.log(page.status, page.verdict.kind);
console.log(page.text());
```

A session is one browser for its whole life: its fingerprint, cookies, connections, proxy and language. To try again after a block, make a new one.

**Coming from fetch, axios or got?** [Switching](https://github.com/stophydotdev/twinr/blob/main/docs/switching.md#from-fetch-axios-or-got) lists what to change and what behaves differently.

## Browsers

Chrome 155 to 159 on Linux, 155 to 157 on Windows and 155 to 158 on macOS. Edge 159, Brave 159, Opera 142 and Firefox 160 to 162 on Linux. Safari 27 on macOS and iOS.

You get the newest unless you set `version`.

## Examples

These use the `session` from above.

### Know when you are blocked

```js
const read = await session.get("https://quotes.toscrape.com");
switch (read.verdict.kind) {
  case "ok":
    console.log(read.text());
    break;
  case "walled":
    console.log("blocked by", read.verdict.vendor, read.verdict.signal);
    break;
  case "throttled":
    console.log("too fast, wait", read.verdict.retryAfter);
    break;
  default: // "refused" or "hollow"
    console.log("no page", read.status);
}
```

| Verdict | What it means |
|---|---|
| `ok` | No sign of a block. A 404 is `ok` too, so check the status |
| `walled` | A bot wall answered. Names the vendor, such as Cloudflare, Akamai or DataDome, and the rule that matched |
| `throttled` | You are too fast. Says how long to wait, if the site did |
| `refused` | A 403, 418 or 999 from no wall we know |
| `hollow` | A page with nothing to see, usually because it needs JavaScript |

### Send JSON

```js
const answer = await session.request("POST", "https://httpbin.org/post", {
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ q: "shoes" }),
});
console.log(answer.json());
```

### Use a proxy

Match the language to the proxy's country:

```js
const german = new Session({
  browser: "chrome",
  os: "windows",
  locale: "de-DE",
  proxy: "http://user:pass@proxy.example:8080",
});
```

`http://`, `socks5://` and `socks5h://` work.

### Take over from a real browser

Pass a wall in a browser, then go on without it. The cookies work only for the browser that earned them, so build the session from its user agent. `page` is a page of Playwright or stophwright:

```js
async function takeOver(page) {
  const session = new Session({ userAgent: await page.evaluate(() => navigator.userAgent) });
  session.importCookies(await page.context().cookies());
  return session;
}
```

It must be a browser and version from the [list above](#browsers). Headless Playwright calls itself `HeadlessChrome`, which twinr refuses.

### Read many pages at once

They share one connection to each site, as tabs do:

```js
const urls = [1, 2, 3, 4].map((n) => `https://quotes.toscrape.com/page/${n}/`);
const pages = await Promise.all(urls.map((url) => session.get(url)));
```

### Hold every site to its limit

A `Limiter` learns how many requests at once each site takes, and waits when a site says so. Share one between all your sessions:

```js
import { Limiter } from "@stophy/twinr";

const limiter = new Limiter({ max: 64 });
const limited = new Session({ browser: "chrome", os: "linux", limiter });
```

## Error handling

A block, a 404 or a 500 is a response. An error means no response came:

```js
import { ProxyRefusedError, TimeoutError, TwinrError } from "@stophy/twinr";

try {
  await session.get("https://quotes.toscrape.com");
} catch (error) {
  if (error instanceof ProxyRefusedError) console.log("the proxy said", error.status);
  else if (error instanceof TimeoutError) console.log("too slow");
  else if (error instanceof TwinrError) console.log("no response:", error.code, error.message);
  else throw error;
}
```

[Errors](https://github.com/stophydotdev/twinr/blob/main/docs/guide/errors.md) lists them all.

## Performance

| | @stophy/twinr | wreq-js |
|---|---:|---:|
| Newest Chrome | **159** | 149 |
| Requests per second, 64 at once | **58,312** | 39,470 |
| CPU per request | **25.0 µs** | 46.4 µs |
| 99% of the requests are faster than | 4.0 ms | **3.4 ms** |
| Start Node.js and read a page | **64.8 ms** | 74.6 ms |
| Memory of one idle session | 239 KiB | **65 KiB** |
| Live pages, most behind bot walls | **13 of 27** | 12 of 27 |

Medians on a server with 4 cores, measured before 0.2.0. Idle sessions have since become smaller in the Rust core; this package has not been measured again. The slowest requests and the memory of idle sessions are where we lose. The live pages were opened from one datacenter address, which 12 of them refuse whatever the client.

## Documentation

- [Quick start](https://github.com/stophydotdev/twinr/blob/main/docs/guide/quick-start.md): installing, and reading a first page
- [Choosing the browser](https://github.com/stophydotdev/twinr/blob/main/docs/guide/browsers.md): which browsers, versions and systems, and the language
- [Knowing when a site blocked you](https://github.com/stophydotdev/twinr/blob/main/docs/guide/verdicts.md): the five verdicts, and what to do about each
- [Requests and responses](https://github.com/stophydotdev/twinr/blob/main/docs/guide/requests.md): headers, forms, JSON, text and redirects
- [Cookies and logins](https://github.com/stophydotdev/twinr/blob/main/docs/guide/cookies.md): saving them, and taking over from a real browser
- [Proxies](https://github.com/stophydotdev/twinr/blob/main/docs/guide/proxies.md): one per session, with its language
- [Many requests at once](https://github.com/stophydotdev/twinr/blob/main/docs/guide/many-requests.md): parallel requests, and a limit for each site
- [Addresses you do not trust](https://github.com/stophydotdev/twinr/blob/main/docs/guide/untrusted.md): private networks, redirects and large bodies
- [Errors](https://github.com/stophydotdev/twinr/blob/main/docs/guide/errors.md): what can fail, timeouts and retries
- [Running on a server](https://github.com/stophydotdev/twinr/blob/main/docs/guide/servers.md): platforms, Docker, certificates
- [Switching](https://github.com/stophydotdev/twinr/blob/main/docs/switching.md) from fetch, axios or got
- [Benchmarks](https://github.com/stophydotdev/twinr/blob/main/docs/benchmarks.md): every number, how we measured it, where we lose and what a site can still notice
- [llms-full.txt](https://raw.githubusercontent.com/stophydotdev/twinr/main/llms-full.txt): all of it in one file, for AI tools
- The other packages: [Python](https://github.com/stophydotdev/twinr/blob/main/packages/python/README.md) and [Rust](https://github.com/stophydotdev/twinr/blob/main/crates/twinr/README.md)

Runs on Linux and macOS, x64 and arm64, and on Windows x64, with Node.js 20 or later. Nothing to compile.

## License

[MIT](https://github.com/stophydotdev/twinr/blob/main/LICENSE). The names twinr and Stophy and the logo are [trademarks](https://github.com/stophydotdev/twinr/blob/main/.github/TRADEMARK.md). Please respect the terms of the websites you visit.
