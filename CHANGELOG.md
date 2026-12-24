# Changelog

Every release of the `twinr` crates, `@stophy/twinr` on npm and `twinr` on PyPI shares one version. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html); before 1.0, a minor version may break the API.

## [Unreleased]

### Added

- `Session::post`, and `RequestBuilder::query` and `RequestBuilder::form` for URL-encoded query pairs and form bodies.
- `Response::is_success`, a 2xx whose verdict is `Ok`, and `Response::retry_after`, the server's `Retry-After` whatever the status.
- `Tab::fetch`, `Tab::script` and `Tab::async_script` send what an open page sends without leaving it: a `fetch()` or `XMLHttpRequest`, and classic scripts that do or do not block the parser. Header order, `accept`, `sec-fetch-*`, `origin`, `referer`, `priority` and the HTTP/2 weight are persona data captured from Chrome 155 to 159 on Linux with `cargo xtask subresources`. `RequestBuilder::credentials` takes a `Credentials`, and `RequestBuilder::json` sends a JSON body from a fetch. An `https` page cannot request `http://`.
- `twinr_h2::Request::weight` gives one request its own priority weight, and `Dependency::LatestOpen` now depends on the latest open stream at least as heavy, as Chrome does. Navigations send what they sent before.
- A session resumes TLS where it connected before, as its browser does: Chrome 155 to 159, Edge 159, Brave 159 and Opera 142, each checked against its own capture. It keeps the last two tickets per host, port and proxy, offers each once, and keeps 1,024 such routes; it never sends early data. Tickets stay in their session and its forks, and the certificates behind one are verified again before it is offered. Firefox and Safari personas still make full handshakes. A resumed handshake costs the client 1.70 ms of CPU, a full one 2.35 ms (`twinr-tls`'s `resume` example, i5-10310U).
- `twinr_tls::Tickets`, and `resumption` in a profile's `tls`, off unless set, so your own persona opts in.
- `twinr-capture --resume` and `--resume-tls12` issue session tickets.
- `Session::websocket(url, page)` opens a WebSocket as Chrome opens one from `page`: `wss://` and `ws://` through the session's proxy, cookies, persona and private-address check, with subprotocols and `permessage-deflate`. The handshake matches the bytes captured from Chrome 155 to 159, Edge 159, Brave 159 and Opera 142; other personas fail with `Error::Http1`. A message is capped by `max_body_size`, as sent and once decompressed.
- `RequestBuilder::stream` returns a `ResponseStream` at the response's head and hands the body over in decoded chunks as it arrives. A caller that stops reading stops the server, dropping the stream cancels it, and only a request's own `max_body_size` caps the whole. `ResponseStream::events` reads a `text/event-stream` as `EventSource` does. A stream is never kept in the cache.
- `SessionBuilder::cache(max_bytes)` keeps responses in memory as Chromium's HTTP cache does, off unless set: freshness, `vary`, validators and 304s, one partition per top page and frame. A hit or a 304 downloads no body. A response that came through one proxy answers a request through another only once the server confirms its `etag`. Forks start with an empty cache. `RequestBuilder::cache_mode` reloads or goes past it, and `Response::cached` says how a response was served.
- `Tab::fetch` follows CORS as Chrome does. It asks with an `OPTIONS` when a request needs leave, on the connection for requests without cookies and through the same proxy, and reuses the leave for as long as Chrome does. An answer the page may not read fails with `Error::Cors`, and one it may read shows only the headers a page sees. `RequestBuilder::no_cors` sends without asking, and `ignore_cors` gives a caller that is no page the whole answer.
- `Tab::load` sends what a page loads: module scripts, stylesheets, images, fonts, worker scripts, `EventSource` and `sendBeacon`, beside the classic scripts. `Tab::frame` is an `<iframe>`, whose requests carry the cookies and `sec-fetch-*` of a page inside another. All of it, and the preflight, is persona data captured from Chrome 155 to 159 on Linux.
- A WebSocket opens on the page's own HTTP/2 connection when the server allows it (RFC 8441), as Chrome does, also through an HTTP or SOCKS5 proxy, and so needs no tunnel of its own. Otherwise it speaks HTTP/1.1. The handshake matches the bytes captured from Chrome 155 to 159, Edge 159, Brave 159 and Opera 142.

### Changed

- **Breaking:** `Response::verdict` is a method that reads the page only when called, not a field filled in for every response. Node and Python keep `page.verdict`. A `Limiter` judges a 200 by its headers alone.
- HTTP/2 over TLS 1.3 reads many records at once, in a record layer adapted from Leyline's that sends what BoringSSL sends: 10 to 25% less CPU per page.
- An idle session holds about 20 KiB, its TLS tickets included, from 47 KiB (`bench/clients/twinr idle`, 100 sessions): an HTTP/2 connection frees its read and write buffers while no request is open, live sessions with an equal persona and `accept-language` share one copy of both, and an HPACK table entry no longer keeps the whole read buffer it arrived in.

## [0.2.0]

### Added

- `RedirectPolicy`: `Follow` (the default), `SameOrigin`, which returns the first 3xx to another origin, or `Manual`, per session or request. Node takes `redirect` and `sensitiveHeaders`, Python `redirect=` and `sensitive_headers=`.
- `twinr::warm()` builds the bundled roots, trust anchors and wall rules on the caller's thread, which a session otherwise builds on a thread of its own; a process that forks after building a session calls it first. The Python package does.
- Every npm package, wheel and crate ships `THIRD_PARTY_NOTICES`: the licence of each linked crate and of BoringSSL, and where the profiles came from.
- `Resend::StaleConnection`: a `GET`, `HEAD` or `OPTIONS` whose pooled connection fails before any response byte, or whose stream it refuses, goes out once more on another connection, as Chrome sends it, without spending a retry.
- `Response::text` decodes the body as Chrome decodes a page: by its byte order mark, then the `content-type` charset, then a `<meta charset>` in the first 1,024 bytes, else UTF-8. It was UTF-8 only, so a Shift_JIS, GBK or windows-1251 page came out as mojibake. `Response::charset` names the encoding, and the Node and Python packages decode the same way.
- Safari 27 on iOS, checked against a third-party capture of a real iPhone: `Browser::SafariIos`, `Os::Ios`, and `"safari-ios"` and `"ios"` in the packages. `SessionBuilder::user_agent` takes a bundled mobile browser's user agent; an unbundled one is still `Unmatched::Mobile`.
- Edge 159, Brave 159 and Opera 142 on Linux, byte-captured from the real browsers with `twinr-capture`: `Browser::Edge`, `Browser::Brave`, `Browser::Opera`, and `"edge"`, `"brave"`, `"opera"` in the Node and Python packages. `cargo xtask capture` and `land` download and record them.
- Profiles checked against a third-party capture are labelled: `profiles/<browser>/third-party.<os>.json`, separate from the byte captures.
- `crates/twinr/examples`: a GET with its verdict, a sticky proxy session, a fork with imported cookies, and a crawl.

Earlier releases are in [CHANGELOG-0.1.md](CHANGELOG-0.1.md).

### Changed

- `RequestBuilder::on_head` is called with each head's status and headers and returns a `ControlFlow`; `Break` stops the request before that head's body is read, so a caller can refuse a download by its `content-type`. It fails with `Error::Cancelled { status }`, never retried; an HTTP/2 stream is reset with `CANCEL`, an HTTP/1.1 connection closed.
- Every public error enum in the three crates is `#[non_exhaustive]`.
- `BodyBudget` charges a body as it arrives and as it decodes, instead of reserving `max_body_size` before each request, so a `HEAD`, 204 or 304 is charged nothing, a peer that announces a large body and stalls holds only what it sent, and a small compressed body cannot decode past the budget. A request that is cancelled, times out or is dropped gives back what it held at once, and a decode nobody waits for stops. A body that does not fit fails with `Error::BodyBudgetExceeded` after its head; `requested` is what it needed. `twinr_h2::Client::send_charged` takes the `Charge` called with each DATA payload.
- The BoringSSL forks are pinned at `92f4753`, published as 5.6.3, the cc build twinr is tested with; `xtask/package.py` refuses to skip a published fork crate whose files differ.
- Fewer round trips: a followed redirect's body of up to 16 KiB is read, within 5 s and the deadline, so an HTTP/1.1 connection carries the next hop and an HTTP/2 stream ends without a reset; a proxy's name is resolved through the session's resolver and its 60 s cache, each address but the last given 2 s; the private-address check runs while the proxy is dialed and still passes before any byte reaches it.
- Dialed sockets send TCP keepalives every 45 s, Chrome's interval.
- Less work per response: wall markers are searched in the first 16 KiB of a page that is not refused, the only part its rules read; a one-chunk HTTP/1.1 body is kept without a copy; a jar of 180 cookies or fewer skips the per-site purge; a full pool evicts its least recently used connection without sorting every route.
- BoringSSL builds with the `cc` crate from its `gen/sources.cmake` lists, without CMake: a cold release build of `boring-sys` takes 91 s, from 154 s. A BoringSSL written once with `BORING_BSSL_INSTALL_DIR` is reused with `BORING_BSSL_PATH`. Windows keeps BoringSSL's assembly: NASM assembles it when installed, and otherwise the fork links committed objects NASM made from the pinned source.
- The crates live in folders named after them: `crates/twinr` (was `crates/core`), `crates/twinr-h2`, `crates/twinr-tls` and `crates/twinr-capture`. The profiles moved into `crates/twinr/profiles`, and `build.rs` reads them from there.
- `firefox/162.json` is the base `cargo xtask profiles firefox` derives every Firefox profile from, in place of the hand-made 153; 160 to 162 come out of their captures identically from either.
- The `twinr` crate's build script hands the Node and Python packages the browsers and operating systems it bundles, as `DEP_TWINR_BROWSERS` and `DEP_TWINR_SYSTEMS`, so `packages/shared` is gone.
- `llms.txt` moved to the repository root, and `QUALIFICATION.md` is the README's Qualification section.

### Fixed

- A body may stack at most 5 content codings; more fail with `Error::Decode`.
- A body that stops arriving fails with `Error::BodyIdleTimeout` once no byte of it has come for `body_idle_timeout`, 30 seconds by default, instead of holding the request to its total timeout: `BodyIdleTimeoutError` in Node, `errors.BodyIdleTimeout` in Python. Over HTTP/2 a frame's padding is not progress, a second frame trickling in after a first one is, and a body already whole is read even when no idle time is left.
- An HTTP/2 peer allowing 0 concurrent streams no longer holds requests to their deadline: the pool dials another connection. The HPACK encoder keeps at most 64 KiB of dynamic table whatever the peer allows.
- The `Limiter`'s baseline probe ends after 15 seconds even with fewer than 10 samples, instead of holding the site at 3 requests in flight for good, and a sample that arrives after that is not one of its samples.
- Python: a process forked after twinr started builds its own runtime instead of hanging every request; a session made before the fork raises `RuntimeError` in the child, and closing or dropping it there never waits on a lock the parent held.
- Node: `Response.text()` decodes in Rust a charset `TextDecoder` refuses, such as `ISO-2022-KR`, instead of throwing.
- Verdicts: Amazon's "Click the button below to continue shopping" page and Reddit's "Prove your humanity" challenge are walls, and x.com's "JavaScript is not available" shell is hollow; each was `ok`. A page is that shell only when it shows no text and no form, so a short page whose `<noscript>` says the same is not.
- A DNS lookup cancelled with its request no longer stays in the resolver's cache unanswered, holding a place and pushing out answered hosts.
- An HTTP/1.1 response head over 256 KiB is refused when its end arrives in the same read, and a whole chunk size line over 4 KiB is refused; trailers are no longer searched from their start on every read.

### Security

- A redirect to another origin drops the caller's `authorization`, `cookie`, `proxy-authorization` and every `SessionBuilder::sensitive_header`; before, only `authorization`.
- Through an `http://` proxy, `CONNECT` names the address that passed the private-address check, so the proxy cannot resolve the host again to a private one; TLS and `Host` still name the host. A `socks5h://` proxy gets the same address for a host the session does not trust.

The repository takes the shape of one main crate with its profiles beside it, and keeps only the newest browser releases. Sessions, verdicts, the limiter, `BodyBudget`, cookie handoff, `crawl` and the Node and Python packages work as before.

### Removed

- Chrome 100 to 154 and Firefox 115 to 159. twinr bundles Chrome 155 to 159 on Linux, 155 to 157 on Windows and 155 to 158 on macOS, Firefox 160 to 162 on Linux, and Safari 27 on macOS. Asking for an older version fails with `Error::NoProfile`, naming the range there. `cargo xtask profiles` still captures any older release.
- `twinr-h3`, and `QuicTls`, `TlsSpec::is_quic`, `Extension::QuicTransportParameters`, `Alpn::H3`, `Invalid::WrongTransport` and `Invalid::AlpnTransport` from `twinr-tls`. Nothing in a session used them, and Chrome doesn't use QUIC through a `CONNECT` proxy.

[Unreleased]: https://github.com/stophydotdev/twinr/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/stophydotdev/twinr/compare/v0.1.2...v0.2.0
