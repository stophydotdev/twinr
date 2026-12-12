# Parity: sessions, cookies, hooks and fingerprints

The second half of [parity.md](parity.md), with the same columns and legend: ✅ twinr has it in Rust, Python (async and blocking) and Node; ❌ missing, built by thread 5 unless a number names another thread; 🚫 left out on purpose.

## Sessions

| Feature | curl_cffi | wreq-python | wreq-js | twinr |
|---|---|---|---|---|
| Browser profile | `impersonate=` | `emulation=Emulation(profile, platform)` | `browser`, `os` | ✅ `browser`, `os`, `version`; more browsers and devices: 2 |
| Random profile | ❌ | `Emulation.random()` | `randomProfile()` | 2 |
| Proxy: HTTP and SOCKS5 | ✅, plus `proxy_auth`, `proxies` per scheme | `Proxy.http/https/all/unix`, `no_proxy` | `proxy` | ✅ `http://`, `socks5://`, `socks5h://` |
| Proxy from the environment | `trust_env=` | system proxies | ❌ | ❌ |
| Default headers | `headers=` | `headers=` | `defaultHeaders` | ❌ |
| Base URL | `base_url=` | ❌ | ❌ | ❌ |
| Default query parameters | `params=` | ❌ | ❌ | ❌ |
| Default auth | `auth=` | ❌ | ❌ | ❌ |
| Total and connect timeouts | `timeout=` | `timeout`, `connect_timeout`, `read_timeout` | `timeout`; transport `connectTimeout`, `readTimeout` | ✅ `timeout`, `connect_timeout`; ❌ read timeout |
| Turn off certificate checks | `verify=False` | `tls_verify=False`, `tls_verify_hostname=False` | `insecure` | ❌ |
| Custom CA bundle | `verify=path` | `tls_verify=CertStore` | `trustStore` | ✅ `roots` (PEM) |
| Client certificate | `cert=` | `tls_identity=` | ❌ | ❌ |
| TLS key log | `debug`, `SSLKEYLOGFILE` | `tls_keylog=` | ❌ | ❌ |
| Local address or interface | `interface=` | `local_address(es)=`, `interface=` | ❌ | ❌ |
| DNS overrides | `curl_options={RESOLVE: …}` | `DnsOptions.add_resolve` | `resolve` | ❌ |
| DNS servers, DoH | `dns=`, `doh_url=` | `DnsOptions(lookup_ip_strategy=)` | ❌ | ❌ |
| Redirect policy | `allow_redirects=` incl. `"safe"`, `max_redirects=` | `redirect=Policy.limited/none/custom(cb)` | `redirect` | ✅ `max_redirects`; ❌ off or custom |
| Refuse private addresses | `allow_redirects="safe"` | ❌ | ❌ | ✅ on by default, every hop |
| Retries | `retry=RetryStrategy` | ❌ | ❌ | ✅ `retries`, safe-to-repeat only, with every try listed |
| Per-site rate limits | ❌ | ❌ | ❌ | ✅ `Limiter` |
| Connection pool | `max_clients` | `pool_idle_timeout`, `pool_max_idle_per_host`, `pool_max_size` | transport `pool*` | ✅ `max_connections`, `idle_timeout` |
| Body size cap | ❌ | ❌ | `maxResponseSize` | ✅ `max_body_size` |
| Force HTTP/1.1 or HTTP/2 | `http_version=` | `http1_only`, `http2_only` | ❌ | ❌ |
| HTTP/3 | `http_version="v3"` | ❌ | ❌ | 3 |
| WebSockets | `ws_connect` | `websocket()` | `websocket()`, `WebSocket` | 4 |
| Auto `raise_for_status` | `raise_for_status=` | `raise_for_status=` | ❌ | ❌ |
| Close, context manager | ✅ | ✅ | `close()`, `asyncDispose`, `withSession` | ✅ Python; ❌ Node `close()` |
| Locale and `accept-language` | ❌ | ❌ | ❌ | ✅ `locale`, `accept_language` |
| Client hints, `critical-ch` restarts | ❌ | ❌ | ❌ | ✅ |
| Crawling with robots and sitemaps | ❌ | ❌ | ❌ | ✅ Rust `crawl` feature |
| Response cache | `cache=` (sync) | ❌ | ❌ | ❌ |
| TCP keepalive, nodelay, buffers | `curl_options` | `tcp_*` | ❌ | ❌ (nodelay always on) |
| Raw curl options | `curl_options=`, `Curl.setopt` | ❌ | ❌ | 🚫 there is no curl underneath |

## Cookies

| Feature | curl_cffi | wreq-python | wreq-js | twinr |
|---|---|---|---|---|
| Session jar | ✅ | `cookie_store=True` | ✅ | ✅ Chrome's rules: public suffixes, prefixes, SameSite, order |
| Import and export | `Cookies` mapping, pickle | `Jar.add`, `get_all` | `setCookies`, `getAllCookies` | ✅ DevTools format |
| Get, set, delete one cookie | `get`, `set`, `delete` | `get`, `add`, `remove` | `getCookies(url)`, `setCookie` | ❌ |
| Clear | `clear(domain, path)` | `clear()` | `clearCookies()` | ❌ |
| Cookies for one URL | `get_dict(domain)` | `get(name, url)` | `getCookies(url)` | ❌ |
| Shared or custom jar | `cookies=CookieJar` | `cookie_provider=Jar` | ❌ | ❌ |
| Don't keep cookies | `discard_cookies=` | `cookie_store=False` | `cookieMode: "ephemeral"` | ❌ |

## Hooks and diagnostics

| Feature | curl_cffi | wreq-python | wreq-js | twinr |
|---|---|---|---|---|
| Request lifecycle events | ❌ | ❌ | `onRequestEvent` | ❌ |
| Redirect callback | ❌ | `Policy.custom(cb)` | ❌ | ❌ |
| Debug output | `debug=True` | ❌ | `captureDiagnostics` | ❌ |
| Custom response class | `response_class=` | ❌ | ❌ | 🚫 wrap the response instead |

## Custom fingerprints

| Feature | curl_cffi | wreq-python | wreq-js | twinr |
|---|---|---|---|---|
| JA3 string | `ja3=` | ❌ | ❌ | ❌ (needs a hook in `crates/tls`, shared with 2) |
| Akamai HTTP/2 string | `akamai=` | ❌ | ❌ | ❌ |
| TLS fields one by one | `extra_fp=`, `Fingerprint(tls_*)` | `TlsOptions(…)` | `emulation.tlsOptions` | ✅ Rust `Persona` from JSON; ❌ packages |
| HTTP/2 fields one by one | `extra_fp`, `Fingerprint(http2_*)` | `Http2Options(…)` | `emulation.http2Options` | ✅ Rust `Persona` from JSON; ❌ packages |
| Header order | `extra_fp.header_order` | `orig_headers=` | `emulation.origHeaders` | ✅ from the persona |
| Fingerprint catalogue online | `FingerprintManager` | ❌ | ❌ | 🚫 profiles ship as data in the repository |

## Module-level API

| Feature | curl_cffi | wreq-python | wreq-js | twinr |
|---|---|---|---|---|
| `get`, `post`, … without a session | `curl_cffi.get(…)`, `requests.get(…)` | `wreq.get(…)`, `wreq.blocking.get(…)` | `fetch`, `get`, `post` | ❌ |
| One-off session helper | ❌ | ❌ | `withSession(fn)` | ✅ context managers in Python |
| Profile listing | `BrowserType` enum | `Emulation` enums | `getProfiles()` | ✅ `Browser.versions_for(os)` in Rust; 2 for the packages |
| Low-level handle | `Curl`, `CurlMime`, `CurlShare`, `AsyncCurl` | ❌ | `createTransport` | 🚫 the session is the handle |
