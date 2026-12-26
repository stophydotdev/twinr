# Changelog

Every release of the `twinr` crates, `@stophy/twinr` on npm and `twinr` on PyPI shares one version. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html); before 1.0, a minor version may break the API.

## [Unreleased]

### Added

- `https://` proxies, spoken to as Chrome 159 speaks to them. A failed handshake is `Error::ProxyTls`.
- `Resolver::with_lookup` asks a function of yours for a host's addresses in place of the system's resolver. Its answers are held to `PrivateAddresses` too.
- `Decision::Change` sends an intercepted request with another URL, method, headers or body, given as `Changes`. The page sees the URL it asked for. The new URL is checked like any other.

### Fixed

- The cache no longer answers a `GET` or `HEAD` that has a body with the response to one without it.
- Under `PrivateAddresses::AllowPinned`, an `http://` or `socks5h://` proxy got the name of a pinned host and looked it up itself. It now gets the pinned address, `connect_to`'s port included.

## [0.4.0]

There is no 0.3.0.

### Added

- `Session::post`, and `RequestBuilder::query` and `RequestBuilder::form` for URL-encoded query pairs and form bodies.
- `Response::is_success`, a 2xx whose verdict is `Ok`, and `Response::retry_after`, the server's `Retry-After` whatever the status.
- `Tab::fetch`, `Tab::script` and `Tab::async_script` send what an open page sends without leaving it: a `fetch()` or `XMLHttpRequest`, and classic scripts that do or do not block the parser. Header order, `accept`, `sec-fetch-*`, `origin`, `referer`, `priority` and the HTTP/2 weight are persona data captured from Chrome 155 to 159 on Linux with `cargo xtask subresources`. `RequestBuilder::credentials` takes a `Credentials`, and `RequestBuilder::json` sends a JSON body from a fetch. An `https` page cannot request `http://`.
- `twinr_h2::Request::weight` gives one request its own priority weight, and `Dependency::LatestOpen` now depends on the latest open stream at least as heavy, as Chrome does. Navigations send what they sent before.
- A session resumes TLS where it connected before, as its browser does: Chrome 155 to 159, Edge 159, Brave 159 and Opera 142, each checked against its own capture. It keeps the last two tickets per host, port and proxy, offers each once, and keeps 1,024 such routes; it never sends early data. Tickets stay in their session and its forks, and the certificates behind one are verified again before it is offered. Firefox and Safari personas still make full handshakes. A resumed handshake costs the client 1.70 ms of CPU, a full one 2.35 ms (`twinr-tls`'s `resume` example, i5-10310U).
- `twinr_tls::Tickets`, and `resumption` in a profile's `tls`, off unless set, so your own persona opts in.
- `twinr-capture --resume` and `--resume-tls12` issue session tickets.
- `Session::websocket(url, page)` opens a WebSocket as Chrome opens one from `page`: `wss://` and `ws://` through the session's proxy, cookies, persona and private-address check, with subprotocols and `permessage-deflate`. The handshake matches the bytes captured from Chrome 155 to 159, Edge 159, Brave 159 and Opera 142; other personas fail with `Error::Http1`. A message is capped by `max_body_size`, as sent and once decompressed.
- `RequestBuilder::stream` returns a `ResponseStream` at the response's head and hands the body over in decoded chunks as it arrives. A caller that stops reading stops the server, dropping the stream cancels it, and only a request's own `max_body_size` caps the whole. `ResponseStream::events` reads a `text/event-stream` as `EventSource` does. A stream read to its end is kept in the cache, unless it is larger than `max_body_size`.
- `SessionBuilder::cache(max_bytes)` keeps responses in memory as Chromium's HTTP cache does, off unless set: freshness, `vary`, validators and 304s, one partition per top page and frame. A hit or a 304 downloads no body. A response that came through one proxy answers a request through another only once the server confirms its `etag`. Forks start with an empty cache. `RequestBuilder::cache_mode` reloads or goes past it, and `Response::cached` says how a response was served.
- `Tab::fetch` follows CORS as Chrome does. It asks with an `OPTIONS` when a request needs leave, on the connection for requests without cookies and through the same proxy, and reuses the leave for as long as Chrome does. An answer the page may not read fails with `Error::Cors`, and one it may read shows only the headers a page sees. `RequestBuilder::no_cors` sends without asking, and `ignore_cors` gives a caller that is no page the whole answer.
- `Tab::load` sends what a page loads: module scripts, stylesheets, images, fonts, worker scripts, `EventSource` and `sendBeacon`, beside the classic scripts. `Tab::frame` is an `<iframe>`, whose requests carry the cookies and `sec-fetch-*` of a page inside another. All of it, and the preflight, is persona data captured from Chrome 155 to 159 on Linux.
- `Tab::cookie` and `Tab::set_cookie` read and write `document.cookie` on the open page or frame. `HttpOnly` cookies are neither shown nor replaced, domain, path, `Secure`, `SameSite` and partition rules hold, and an expired cookie deletes its namesake.
- A WebSocket opens on the page's own HTTP/2 connection when the server allows it (RFC 8441), as Chrome does, also through an HTTP or SOCKS5 proxy, and so needs no tunnel of its own. Otherwise it speaks HTTP/1.1. The handshake matches the bytes captured from Chrome 155 to 159, Edge 159, Brave 159 and Opera 142.
- `Tab::open_stream` and `Tab::follow_stream` navigate as `open` and `follow` do and return at the response's head, so a page can be parsed, and send its own requests, while it downloads.
- `Tab::websocket` opens a WebSocket from the open page. In a frame it sends and keeps the cookies of a page inside another.
- `Tab::update_url` gives the open page a new URL without a request, as `history.pushState` and `replaceState` do. The page keeps its referrer policy and its place in the pages above it.
- `RequestBuilder::referrer_policy` sets one request's referrer policy ahead of its page's, and `Tab::with_referrer_policy` one frame's or navigation's. `ReferrerPolicy` and its `from_name` are public.
- `CacheMode::ForceCache` and `CacheMode::OnlyIfCached`, as `fetch()` has them, and `Error::NotCached`. `Session::cache_entries`, `Session::invalidate_cached` and `Session::clear_cache` list, drop and empty what the cache holds.
- `Session::on_event` and `Tab::on_event` report each request as it starts, goes out, is answered, downloads and ends, and `Session::intercept` and `Tab::intercept` let it go, block it with `Error::Blocked` or answer it. A `fork` and WebSockets are left out.
- `Attempt::timing` says when a try's DNS lookup, connection, TLS handshake and request happened.
- `RequestBuilder::body_reader` sends a body while it reads it, holding at most 64 KiB, over HTTP/2 and HTTP/1.1. A body of unknown length goes only with a `Tab::fetch` over HTTP/2, as in Chrome. It fails with `Error::Upload` or `Error::UploadSpent`. `twinr_h2::upload` and `twinr_h2::Request::upload` do the same for one connection.
- Chrome 158 and 159 on Windows and 159 on macOS. Every Chrome on both is now recorded from Google Chrome itself, so a server that asks also gets `sec-ch-ua-platform-version`, and `sec-ch-ua-arch` on macOS, which were left out before.
- `Load::Audio`, `Video`, `Track`, `Manifest`, `Prefetch` and `SharedWorker`, captured from Chrome 155 to 159 on Linux.

### Changed

- A 1 KB page takes 17 to 33% less client CPU than in 0.2.0: 47,653 requests per second from 32,626 with 32 sessions of 8 requests each, and 40,455 from 31,895 through an HTTP proxy (medians of 3 runs, client on one core of an i5-10310U).
- **Breaking** for Rust code that builds these with every field named: `Persona` has `subresources`, `HeaderTemplates` has `websocket` and `websocket_h2`, `twinr_tls::TlsSpec` has `resumption`, and `twinr_h2::Request` has `weight` and `upload`. `None`, `Vec::new()` and `false` keep what 0.2.0 did. Persona JSON needs no change.
- `Session::request` writes `delete`, `get`, `head`, `options`, `post` and `put` in capitals, as `fetch()` does. A lowercase `get` or `head` is now retried like any other.
- A connection's `idle_timeout` counts from the end of its last request, so a long request no longer costs its connection.
- **Breaking:** `Partitioned` cookies are kept apart by the page they were set under, as Chrome keeps them; they were plain cookies. `Cookie` has a new `partition_key`, a `CookiePartitionKey`, so Rust code that builds one names it. Imports read it as DevTools or Playwright writes it, exports carry it as DevTools does.
- **Breaking:** `Response::verdict` is a method that reads the page only when called, not a field filled in for every response. Node and Python keep `page.verdict`. A `Limiter` judges a 200 by its headers alone.
- HTTP/2 over TLS 1.3 reads many records at once, in a record layer adapted from Leyline's that sends what BoringSSL sends: 10 to 25% less CPU per page.
- An idle session holds about 20 KiB, its TLS tickets included, from 47 KiB (`bench/clients/twinr idle`, 100 sessions): an HTTP/2 connection frees its read and write buffers while no request is open, live sessions with an equal persona and `accept-language` share one copy of both, and an HPACK table entry no longer keeps the whole read buffer it arrived in.
- Cookies are read by RFC 6265's own rules, no longer by the `cookie` crate. An `Expires` in any form a browser reads now counts, so `expires=Thu, 01 Jan 1970 00:00:00 UTC` deletes a cookie instead of keeping it empty. A cookie without a name is kept and sent as its value alone, and `__Http-` cookies need `Secure` and `HttpOnly`.

### Fixed

- Every wheel and every npm platform package carries `THIRD_PARTY_NOTICES`. The 0.2.0 ones were published without it.
- A zstd body fails with `Error::Decode`, as in Chrome, when a frame does not match its checksum or declared size.
- An error for a redirect to an invalid URL or an unknown scheme no longer repeats the URL, and `Debug` of a `Tab` or a `WebSocketBuilder` shows only origins: both could carry a password or a token.
- Chrome names `Google Chrome` in `sec-ch-ua` and `sec-ch-ua-full-version-list`, in the order each version sends its brands. It named only `Chromium`, as the test builds it was captured from did. The Linux profiles are recorded again from Google Chrome itself, 159 from 159.0.8154.112. Hints given to `user_agent_data` or `user_agent_hint` must now name `Google Chrome` too, or `build` fails with `Error::UserAgent`.
- A form sent over HTTP/2 as Chrome, Edge, Brave or Opera has `content-type` and `origin` where Chrome has them. They came before `upgrade-insecure-requests`, which no such browser sends.
- A request that never gets a slot from the limiter fails with `Overloaded`; now and then it was `Timeout`.
- `https://` URLs whose host ends in a dot connect; the certificate was matched with the dot.
- A server that floods a TLS 1.3 connection with session tickets no longer holds up other sessions: past 32 on a connection they are passed over.
- A navigation restarted for `critical-ch` keeps the referrer policy it started with.
- A crawl no longer ends early when a `Crawl-delay` passes just as it looks for the next page, sends nothing more once `max_pages` is spent, and reads pages whose `content-type` is in capitals.
- The docs said a `socks5h://` proxy resolves every name. By default twinr looks the host up first and gives the proxy an address, as it does with an `http://` proxy; `PrivateAddresses::Allow` gives it the name.

Earlier releases are in [CHANGELOG-0.2.md](CHANGELOG-0.2.md) and [CHANGELOG-0.1.md](CHANGELOG-0.1.md).

[Unreleased]: https://github.com/stophydotdev/twinr/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/stophydotdev/twinr/compare/v0.2.0...v0.4.0
