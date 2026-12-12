# @stophy/twinr

An HTTP client for Node.js whose TLS handshake, HTTP/2 frames and header order match a real Chrome byte for byte, with a verdict on every response. It runs on twinr's Rust core.

```sh
npm install @stophy/twinr
```

Node.js 20 or later, ESM and CommonJS. `browser`, `os` and `version` are typed from the bundled profiles, so a typo fails type-checking. Until it is on npm, build it from the repository with `npm install && npm run build` in `packages/node`.

```ts
import { Session } from "@stophy/twinr";

const session = new Session({
  browser: "chrome",
  os: "linux",
  version: 159, // leave it out for the newest
  locale: "de-DE",
  proxy: "socks5h://user:pass@de.proxy.example:1080",
});

const page = await session.get("https://example.com");
switch (page.verdict.kind) {
  case "ok":
    console.log(page.text());
    break;
  case "walled":
    console.log(page.verdict.vendor, page.verdict.signal);
    break;
  case "throttled":
    console.log(`retry in ${page.verdict.retryAfter} s`);
    break;
}
```

Every method has a shortcut, and a request takes query parameters, a form, JSON, auth, and its own timeout and redirect rule:

```ts
const found = await session.get("https://shop.example/search", { params: { q: "lamp", page: 2 } });
const login = await session.post("https://shop.example/login", { form: { user: "ann", password: "pw" } });
const api = await session.put("https://api.example/items/1", { json: { price: 9 }, bearer: token, timeout: 10 });
const hop = await session.get("https://example.com/old", { redirect: "manual" }); // the 301 itself
```

`auth: [user, password]` sends `authorization: Basic`. A `content-type` header replaces the one `form` or `json` sets.

A verdict is `ok`, `hollow`, `walled`, `refused` or `throttled`. `session.importCookies` and `exportCookies` carry cookies a real browser earned, in the DevTools format. Errors are classes named for each `twinr::Error` variant, such as `NoProfileError` or `ConnectTimeoutError`, all extending `TwinrError` with the variant's name in `code`.

## Performance

From twinr's [bench/results.md](https://github.com/stophydotdev/twinr/blob/main/bench/results.md): one 4-core AMD EPYC 9684X VM, twinr at git cfb7d20 with uncommitted changes, the median of 5 runs against one local HTTPS server.

| | twinr-node | wreq-js 3.3.0 |
|---|---:|---:|
| Newest Chrome vs the real one | 159: matches | 149: matches |
| req/s, 64 in flight, one session | **61,232** | 40,523 |
| Engine-thread CPU µs/req, 64 in flight | **14.7** | 23.9 |
| Cold start, ms | **48.2** | 72.3 |
| KiB per idle session | **49.1** | 65.0 |

See the [repository](https://github.com/stophydotdev/twinr) for what twinr matches, what it doesn't, and how each profile is proven. MIT licensed.
