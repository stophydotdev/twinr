# Parity with curl_cffi, wreq-python and wreq-js

Every public feature of the three clients scrapers switch from, and where twinr stands on it. Read from their source at curl_cffi 0.17.2b1 (`bf4523f`), wreq-python 0.13.1 (`8b40edf`, on wreq 0.16.1) and wreq-js 3.3.0 (`4858197`, on wreq 0.16.5).

**twinr** column: ✅ twinr has it in Rust, Python (async and blocking) and Node; ❌ missing; 🚫 left out on purpose, with the reason; a number is the parity thread that owns it:

1. idle memory and new-session latency
2. browser and device profiles
3. HTTP/3 in sessions and packages
4. WebSockets
5. the request API, streaming and session options (this table's thread)
6. bot walls on residential IPs

A ❌ row without an owner belongs to thread 5. Rows are in order of how much scrapers use them.

## Requests

| Feature | curl_cffi | wreq-python | wreq-js | twinr |
|---|---|---|---|---|
| `GET` with headers | `get(url, headers=)` | `get(url, headers=)` | `fetch(url, {headers})` | ✅ |
| Any method | `request(method, …)`, `post`, `put`, `patch`, `delete`, `head`, `options`, `trace`, `query` | `request(Method, …)`, a function per method | `fetch(url, {method})`, `post` | ✅ `request(method, …)`; ❌ `post`, `put`, `patch`, `delete`, `head`, `options` shortcuts |
| Query parameters | `params=` | `query=` | ❌ | ❌ |
| JSON body | `json=` | `json=` | ❌ (stringify yourself) | ❌ |
| Form body | `data=` dict or pairs | `form=` | `URLSearchParams` body | ❌ |
| Raw body | `data=`/`content=` bytes, str, file, iterator | `body=` bytes, str, generator | string, buffer, `Blob`, stream (buffered) | ✅ bytes or str; ❌ file or iterator |
| Multipart upload | `multipart=CurlMime` (`files=` raises) | `multipart=Multipart(Part…)` | `FormData` body | ❌ |
| Basic auth | `auth=(user, pass)` | `basic_auth=` | ❌ | ❌ |
| Bearer and raw `Authorization` | ❌ (header) | `bearer_auth=`, `auth=` | ❌ (header) | ❌ (header works) |
| Per-request timeout | `timeout=` total or `(connect, read)` | `timeout=`, `read_timeout=` | `timeout`, `signal` | ❌ (session only) |
| Cancel a request | ❌ | drop the coroutine | `signal: AbortSignal` | ✅ cancel the Python future; ❌ Node `AbortSignal` |
| Per-request redirects | `allow_redirects=`, `max_redirects=` | `redirect=Policy` | `redirect: "follow" \| "manual" \| "error"` | ❌ (session `max_redirects` only) |
| Per-request proxy | `proxy=`, `proxies=` | `proxy=` | `proxy` | ❌ (session only) |
| Per-request cookies | `cookies=` | `cookies=` | `cookieMode: "ephemeral"` | ❌ |
| `referer` shortcut | `referer=` | `Client(referer=True)` | ❌ | ✅ `referer` header, which twinr turns into a navigation from that page |
| Raw URL, no re-quoting | `quote=False` | ❌ | ❌ | ❌ |
| Download speed cap | `max_recv_speed=` | ❌ | ❌ | ❌ |
| Per-request impersonation | `impersonate=`, `ja3=`, `akamai=` | `emulation=` | `browser`, `os`, `emulation` | 🚫 a session is one browser for life; open another session |
| Per-request default headers off | `default_headers=False` | `default_headers=False` | `disableDefaultHeaders` | 🚫 the persona's headers are the fingerprint |

## Responses

| Feature | curl_cffi | wreq-python | wreq-js | twinr |
|---|---|---|---|---|
| Status, URL, headers, body, text | ✅ | ✅ | ✅ | ✅ |
| `json()` | `json()` | `json()` | `json()` | ✅ Node; ❌ Python |
| Charset detection for text | `encoding`, `charset_encoding`, `default_encoding=` | `text(encoding=)` from `content-type` | ❌ UTF-8 only | ❌ UTF-8 only |
| `ok`, `reason` | `ok`, `reason` | `status.is_success()` | `ok`, `statusText` | ❌ |
| `raise_for_status()` | ✅, and session `raise_for_status=` | ✅, and client `raise_for_status=` | ❌ | ❌ |
| Elapsed time | `elapsed` | ❌ | `diagnostics.totalDurationMs` | ❌ (per try in `attempts`, Rust only) |
| Redirect history | `history` (responses without bodies), `redirect_count` | `history` (status, URL, headers) | `redirected` | ❌ (URL and status per try in `attempts`, Rust only) |
| Remote and local address | `primary_ip`, `primary_port`, `local_ip`, `local_port` | `remote_addr`, `local_addr` | `diagnostics.remoteAddr`, `localAddr` | ❌ |
| HTTP version used | `http_version` | `version` | ❌ | ❌ |
| Response cookies | `cookies` | `cookies` | `cookies` | ❌ (they land in the jar) |
| Peer certificate | `curl_infos=[CERTINFO]` | `tls_info.peer_certificate()` | `diagnostics.tlsPeerCertificatePresent` | ❌ |
| Transfer sizes | `download_size`, `header_size`, … | `content_length` | `contentLength` | ❌ |
| Verdict on bot walls | ❌ | ❌ | ❌ | ✅ |
| Every try, retries and redirects | ❌ | ❌ | ❌ | ✅ Rust `attempts`; ❌ packages |

## Streaming

| Feature | curl_cffi | wreq-python | wreq-js | twinr |
|---|---|---|---|---|
| Stream a response body | `stream=True`, `iter_content`, `aiter_content`, `Session.stream()` | `resp.stream()`, sync and async iterator | `body` `ReadableStream`, `readable()`, `textStream()` | ❌ |
| Lines | `iter_lines`, `aiter_lines` | ❌ | ❌ | ❌ |
| Push callback | `content_callback=` | ❌ | `onRequestEvent` `body_progress` | ❌ |
| Download to a file | `iter_content` loop | `stream()` loop | `readable().pipe()` | ❌ |
| Stream a request body | iterator, async iterator, file | generator, async generator | buffered first | ❌ |
| Trailers | ❌ | last item of `stream()` | ❌ | ❌ (h2 reads them; not surfaced) |

Sessions, cookies, hooks, custom fingerprints and the module-level API are in [parity-sessions.md](parity-sessions.md).

## Where the others lead in this thread's area

- **curl_cffi** has the widest request surface: `params`, `json`, `data`, auth, per-request timeouts, redirects and proxies, `stream=True` with sync and async iterators, `elapsed`, `history`, charset detection, `raise_for_status`, the remote and local addresses, `verify=False`, `interface`, `ja3` and `akamai` strings, and module-level `get`/`post` that make it a drop-in for `requests`.
- **wreq-python** has the cleanest streaming (`resp.stream()` as a sync and async iterator), basic and bearer auth, multipart parts from files and generators, `remote_addr` and `local_addr`, a cookie `Jar` you can edit, DNS overrides, and local address and interface binding.
- **wreq-js** has a WHATWG-shaped `fetch`, a `ReadableStream` body, `AbortSignal`, cookie get, set and clear, per-request `resolve`, request lifecycle events and per-session `insecure`.

twinr leads on what none of them do: byte-for-byte golden tests, verdicts, safe retries with every try listed, per-site rate limits, private-address refusal on every hop, locale and client-hint handling, and crawling.
