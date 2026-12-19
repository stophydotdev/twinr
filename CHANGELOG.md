# Changelog

Every release of the `twinr` crates, `@stophy/twinr` on npm and `twinr` on PyPI shares one version. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html); before 1.0, a minor version may break the API.

## [Unreleased]

### Added

- `Resend::StaleConnection`: a `GET`, `HEAD` or `OPTIONS` whose pooled connection fails before any response byte, or whose stream it refuses, goes out once more on another connection, as Chrome sends it, without spending a retry.

### Changed

- Fewer round trips: a followed redirect's body of up to 16 KiB is read, within 5 s and the deadline, so an HTTP/1.1 connection carries the next hop and an HTTP/2 stream ends without a reset; a proxy's name is resolved through the session's resolver and its 60 s cache, each address but the last given 2 s; the private-address check runs while the proxy is dialed and still passes before any byte reaches it.
- Dialed sockets send TCP keepalives every 45 s, Chrome's interval.
- Less work per response: wall markers are searched in the first 16 KiB of a page that is not refused, the only part its rules read; a one-chunk HTTP/1.1 body is kept without a copy; a jar of 180 cookies or fewer skips the per-site purge; a full pool evicts its least recently used connection without sorting every route.

### Fixed

- A DNS lookup cancelled with its request no longer stays in the resolver's cache unanswered, holding a place and pushing out answered hosts.
- An HTTP/1.1 response head over 256 KiB is refused when its end arrives in the same read, and a whole chunk size line over 4 KiB is refused; trailers are no longer searched from their start on every read.

### Security

- Through an `http://` proxy, `CONNECT` names the address that passed the private-address check, not the host, so the proxy cannot resolve the name again to a private address. TLS's server name and `Host` still name the host. A host the session trusts, under `PrivateAddresses::Allow` or a pin under `AllowPinned`, is still named as the URL names it.

## [0.2.0]

The repository takes the shape of one main crate with its profiles beside it, and keeps only the newest browser releases. Sessions, verdicts, the limiter, `BodyBudget`, cookie handoff, `crawl` and the Node and Python packages work as before.

### Removed

- Chrome 100 to 154 and Firefox 115 to 159. twinr bundles Chrome 155 to 159 on Linux, 155 to 157 on Windows and 155 to 158 on macOS, Firefox 160 to 162 on Linux, and Safari 27 on macOS. Asking for an older version fails with `Error::NoProfile`, naming the range there. `cargo xtask profiles` still captures any older release.
- `twinr-h3`, and `QuicTls`, `TlsSpec::is_quic`, `Extension::QuicTransportParameters`, `Alpn::H3`, `Invalid::WrongTransport` and `Invalid::AlpnTransport` from `twinr-tls`. Nothing in a session used them, and Chrome doesn't use QUIC through a `CONNECT` proxy.

### Changed

- BoringSSL builds with the `cc` crate from its `gen/sources.cmake` lists, without CMake: a cold release build of `boring-sys` takes 91 s, from 154 s. A BoringSSL written once with `BORING_BSSL_INSTALL_DIR` is reused with `BORING_BSSL_PATH`. Windows keeps BoringSSL's assembly: NASM assembles it when installed, and otherwise the fork links committed objects NASM made from the pinned source.
- The crates live in folders named after them: `crates/twinr` (was `crates/core`), `crates/twinr-h2`, `crates/twinr-tls` and `crates/twinr-capture`. The profiles moved into `crates/twinr/profiles`, and `build.rs` reads them from there.
- `firefox/162.json` is the base `cargo xtask profiles firefox` derives every Firefox profile from, in place of the hand-made 153; 160 to 162 come out of their captures identically from either.
- The `twinr` crate's build script hands the Node and Python packages the browsers and operating systems it bundles, as `DEP_TWINR_BROWSERS` and `DEP_TWINR_SYSTEMS`, so `packages/shared` is gone.
- `llms.txt` moved to the repository root, and `QUALIFICATION.md` is the README's Qualification section.

### Added

- `Response::text` decodes the body as Chrome decodes a page: by its byte order mark, then the `content-type` charset, then a `<meta charset>` in the first 1,024 bytes, else UTF-8. It was UTF-8 only, so a Shift_JIS, GBK or windows-1251 page came out as mojibake. `Response::charset` names the encoding, and the Node and Python packages decode the same way.
- Safari 27 on iOS, checked against a third-party capture of a real iPhone: `Browser::SafariIos`, `Os::Ios`, and `"safari-ios"` and `"ios"` in the packages. `SessionBuilder::user_agent` takes a bundled mobile browser's user agent; an unbundled one is still `Unmatched::Mobile`.
- Edge 159, Brave 159 and Opera 142 on Linux, byte-captured from the real browsers with `twinr-capture`: `Browser::Edge`, `Browser::Brave`, `Browser::Opera`, and `"edge"`, `"brave"`, `"opera"` in the Node and Python packages. `cargo xtask capture` and `land` download and record them.
- Profiles checked against a third-party capture are labelled: `profiles/<browser>/third-party.<os>.json`, separate from the byte captures.
- `crates/twinr/examples`: a GET with its verdict, a sticky proxy session, a fork with imported cookies, and a crawl.

## [0.1.2]

### Added

- `Session::fork`: a session with its own empty cookie jar that shares everything else, connections included, so independent callers can share a pool without sharing cookies.
- `RequestBuilder::follow_redirects`: `false` answers a redirect with the redirect itself.
- `RequestBuilder::proxy` and `RequestBuilder::no_proxy`: one request through another proxy, or none, in place of the session's. The pool keys connections by origin and proxy, credentials included, so a connection opened through one proxy or username never carries a request for another, or a direct one.
- `RequestBuilder::override_header`: sends a `user-agent`, `accept-language`, `priority` or `sec-ch-ua*` value the persona doesn't, in the persona's slot, for a caller that forwards another client's headers. `header` still refuses them with `Conflict`.
- `RequestBuilder::on_head`: a callback each response head calls as it arrives, before its body, so a caller racing routes can tell one that answered from one still waiting.
- `SessionBuilder::connect_to`: dials a host at an address and port of your own, as curl's `--connect-to` does, while `Host` and the TLS server name keep the URL's, as for a test server on a port of its own.
- `PrivateAddresses::AllowPinned`: refuses private addresses as `Block` does, except at host names pinned with `SessionBuilder::resolve`, so a test server on loopback can sit beside URLs from untrusted users. IP literals and every other name stay refused.
- Safari 27.2 on macOS: `Browser::Safari`, and `"safari"` in the Node and Python packages, captured from real Safari 27.2 (21625.2.8.18.4) on macOS 26.7.3 over HTTP/2, HTTP/1.1 by TLS and plain `http`, with its link navigations, cookies and form submissions.
- Templates for a form submitted with `POST`, `navigation_post`, `http1_post` and `http1_insecure_post`, for a browser that orders a form otherwise than a navigation, as Safari does. The capture tool writes them only then.
- `connection_window_update_percent` in an HTTP/2 spec: when the connection returns received bytes, where that differs from the streams, as Safari returns a stream's past 24% of its window and the connection's past 50%.
- A BoringSSL patch for Safari's `ClientHello`: its two ECDHE 3DES suites, and a signature algorithm it lists twice.

### Changed

- A failed DNS lookup is `Error::NoSuchHost` when the name has no address, which is not retried, or `Error::ResolverUnavailable` when the resolver gave no answer, which is retried as before; both were `Error::Io`. The Node and Python packages have an error class for each.
- A TLS spec may list a signature scheme twice, as Safari does: `Invalid::DuplicateSignatureScheme` is gone.

## [0.1.1]

### Fixed

- The `twinr` crate itself is on crates.io: 0.1.0 published its dependencies, then crates.io's limit on new crates refused `twinr`.
- A release publishes only the crates whose version crates.io doesn't have, so the patched `boring` crates, whose version follows BoringSSL's, are not published twice, and a release that stopped partway can run again.
- The release no longer ties the staging of `twinr` to one version of the `twinr-capture` dev-dependency.

### Changed

- New README, and new pages on npm, PyPI and crates.io.

## [0.1.0]

The first release.

### Profiles

- Chrome 100 to 159 and Firefox 115 to 162 on Linux, Chrome 145 to 157 on Windows and 145 to 158 on macOS, each a JSON file made from that release's own build and proven in CI against bytes captured from it: the TLS `ClientHello`, HTTP/2 SETTINGS, `WINDOW_UPDATE`, priorities, HPACK, header order, client hints and the HTTP/1.1 head.
- A setting BoringSSL can't send fails `build` with a typed `Gap`, unless `accept_tls_gaps` lists it.
- A session can be built from a real browser's `User-Agent`, and its `userAgentData` or `sec-ch-ua*` headers, picking the bundled persona with the same browser, major version and OS, so cookies that browser earned keep working.

### Sessions and requests

- One identity per session: profile, Chrome-faithful cookie jar, connection pool, proxy (`http://`, `socks5://`, `socks5h://`) and locale.
- HTTP/2 and HTTP/1.1, one HTTP/2 connection per origin as Chrome keeps, strict HTTP/1.1 parsing, gzip, brotli, zstd and deflate.
- Cookie import and export in the DevTools and Playwright format.
- Session limits: timeouts, body size on the wire and decoded, redirects, connections, and repeats of failed tries that are safe to repeat.
- Per-request `timeout`, `header_timeout` and `max_body_size`, with `Error::HeaderTimeout`.
- `BodyBudget`: a body memory budget shared across sessions, with `Error::BodyBudgetExceeded`.
- `Response::attempts`: every try with its protocol, connection reuse, time to headers and encoded body bytes.
- `Limiter`: an adaptive in-flight limit per site and lane, shared across sessions.
- `HintMemory`: the client hints origins asked for, shared across sessions, so a new session sends them up front as Chrome does on a later visit.
- `Resolver`: a shared DNS answer cache with coalesced lookups, and `resolve` pins like curl's `--resolve`.
- Private and loopback addresses refused on every redirect hop.
- Crawling with scopes, `robots.txt`, sitemaps and checkpoints, behind the `crawl` feature.

### TLS

- Certificates are verified against the bundled Chrome Root Store on every OS, as Chrome does.
- twinr's BoringSSL is built with every symbol prefixed `TWINR_`, so a binary can also link another BoringSSL, such as `wreq`'s.

### Verdicts

- `Ok`, `Hollow`, `Walled { vendor, signal }`, `Refused` and `Throttled { retry_after }` on every response, for Cloudflare, Akamai, DataDome, HUMAN, Kasada, Imperva, AWS WAF, Fastly, Vercel, Sucuri, Anubis, SiteGround, Hostinger, SafeLine, Amazon, Google, Alibaba and generic captcha gates, including walls served with a 200.
- `twinr::verdict` judges a response fetched by any client.

### Packages

- `@stophy/twinr` for Node.js 20+, ESM and CommonJS, typed, prebuilt for Linux, macOS and Windows.
- `twinr` for Python 3.10+, asyncio and `twinr.blocking`, typed, prebuilt for Linux and macOS.
- One error class per `twinr::Error` variant in each.

[Unreleased]: https://github.com/stophydotdev/twinr/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/stophydotdev/twinr/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/stophydotdev/twinr/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/stophydotdev/twinr/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/stophydotdev/twinr/releases/tag/v0.1.0
