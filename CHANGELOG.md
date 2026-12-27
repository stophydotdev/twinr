# Changelog

One version covers the Rust crates, the npm package and the Python package.

## Unreleased

### New

- Rust: a proxy can get the name of a site instead of its address, after the same check for private addresses.

## v0.5.0

### New

- Proxies that speak TLS, given as https:// addresses, reached the way Chrome 159 reaches them.
- Rust: change an intercepted request before it is sent: its URL, method, headers or body.
- Rust: look up host names with a function of your own.

### Fixed

- The cache no longer answers a request that has a body with a response saved for one without.
- A proxy gets the address you chose for a host, not its name.

## v0.4.0

There was no v0.3.0.

### New

The new page, WebSocket, streaming, cache and request-watching features are for Rust only so far.

- Pages can load everything a real Chrome page loads: scripts, styles, images, fonts, audio, video, workers and iframes.
- Pages can use fetch, follow Chrome's rules for reading other sites (CORS), and read and write their own cookies.
- WebSockets, opened the way Chrome opens them.
- Responses can be read while they arrive, and uploads can be sent while they are read.
- A cache in memory that works like Chrome's. Off unless you turn it on.
- Watch a session's requests, block them, or answer them yourself.
- Faster reconnects to sites visited before, for Chrome, Edge, Brave and Opera.
- See how long the DNS lookup, connection, TLS and request took.
- Simple helpers for POST, forms, query values and Retry-After.
- Chrome 158 and 159 on Windows, and Chrome 159 on macOS.

### Faster and lighter

- Small pages use 17 to 33% less processor time.
- An idle session uses about 20 KB of memory, down from 47 KB.

### Changed

- Cookie dates are read in every form a browser accepts, so cookies end when they should.
- The idle timeout starts after the last request ends, so a long request keeps its connection.

### May break your code

- Rust: response.verdict is now a method, response.verdict().
- Rust: Persona, HeaderTemplates, TlsSpec, Cookie and the HTTP/2 Request have new fields.
- Partitioned cookies are kept apart by site, as in Chrome.
- Your own client hints must name Google Chrome, not only Chromium.

### Fixed

- Chrome now calls itself Google Chrome, as the real one does.
- Form headers are sent in the same order as the real browsers send them.
- Addresses whose host ends in a dot now connect.
- Error messages and debug output no longer show passwords or tokens from a URL.
- Damaged zstd responses fail instead of being accepted.
- A server can no longer slow other sessions by flooding one with TLS tickets.
- Crawls no longer end early or read more pages than you allowed.
- Every Python and npm package includes the third-party licences.

## v0.2.0

### New

- Edge 159, Brave 159 and Opera 142 on Linux, and Safari 27 on iOS.
- Choose which redirects to follow: all, same site address only, or none.
- Page text is decoded as Chrome does it, not only as UTF-8.
- A safe request is sent again when an old connection turns out to be closed.

### Changed

- Fewer round trips, and less work for each response.
- Memory limits count what really arrives, not the largest size allowed.
- Builds no longer need CMake.

### May break your code

- Chrome before 155 and Firefox before 160 are gone.
- The unused HTTP/3 crate, twinr-h3, is gone.
- Rust: on_head now returns whether to go on, and error types can gain new cases.

### Fixed

- A response that stops arriving fails after 30 seconds instead of hanging.
- Python no longer hangs after a fork.
- Amazon and Reddit challenge pages are recognised as walls.

### Security

- A redirect to another site no longer carries your cookie header, proxy login or the headers you mark as secret.
- A proxy gets the checked address, so it cannot look the name up again and reach a private one.

## v0.1.2

### New

- Safari 27 on macOS.
- Sessions that share connections but not cookies.
- Use another proxy, or none, for one request.
- Connect a host to an address of your choice, for test servers.

### Changed

- "No such host" and "DNS not working" are now separate errors.

## v0.1.1

### Fixed

- The twinr crate is on crates.io. v0.1.0 had published only its parts.

## v0.1.0

The first release.

- Requests that look like real Chrome and Firefox.
- One identity per session: cookies, connections, proxy and language.
- HTTP/1.1 and HTTP/2, with http and SOCKS5 proxies.
- Private addresses are blocked, on redirects too.
- Detects bot walls, empty pages and rate limits.
- Crawling with robots.txt, sitemaps and saved progress.
- Packages for Rust, Node.js and Python.
