# twinr against other browser-impersonating clients

Machine: AMD EPYC 9684X 96-Core Processor, 4 cores, Linux 6.18.66-cloudflare-microvm-2026.12.2. Every number is a median over 5 runs per client (cold start: 10), with the range in brackets in the detailed tables; bold marks the best.

| Client | Runs through | Version | Newest Chrome vs the real one | req/s, sequential | req/s, 64 in flight, one session | req/s, 32 sessions x 8 in flight | CPU µs/req, 64 in flight | Engine-thread CPU µs/req, 64 in flight | Cold start, ms | KiB per idle session |
|---|---|---|---|---|---|---|---|---|---|---|
| twinr | Rust API | git a35d121 with uncommitted changes | 159: matches | **22,356** | **81,458** | **104,298** | **21.4** | 21.4 | **7.7** | **44.4** |
| curl_cffi | Python | 0.17.1 | 154: mismatch in header order | 2,742 | 4,387 | 3,502 | 227.9 | n/a | 117.7 | 94.1 |
| wreq-python | Python | 0.13.0 | 154: matches | 10,661 | 54,398 | 50,825 | 32.4 | **19.2** | 69.5 | 108.8 |
| primp | Python | 2.0.2 | 158: mismatch in header order | 12,076 | 16,173 | 14,759 | 107.9 | 85.1 | 106.4 | 122.4 |
| wreq-js | Node.js | 3.3.0 | 149: matches | 6,066 | 33,388 | 29,871 | 54.8 | 31.1 | 92.3 | 63.2 |

## Looks like Chrome (live on tls.peet.ws)

| Client | Newest Chrome | Compared with | JA4 | Akamai HTTP/2 | Header order | Connections for 64 parallel first requests (Chrome opens 1) |
|---|---|---|---|---|---|---|
| twinr | 159 | real Chrome 159 | yes | yes | yes | 1 |
| curl_cffi | 154 | real Chrome 154 | yes | yes | **no** | 64 |
| wreq-python | 154 | real Chrome 154 | yes | yes | yes | 64 |
| primp | 158 | real Chrome 158 | yes | yes | **no** | 1 |
| wreq-js | 149 | real Chrome 149 | yes | yes | yes | 64 |

- curl_cffi sent its headers in this order: `sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform, upgrade-insecure-requests, user-agent, accept, sec-fetch-site, sec-fetch-mode, sec-fetch-user, sec-fetch-dest, accept-encoding, accept-language, priority, cache-control`.
- primp sent its headers in this order: `upgrade-insecure-requests, user-agent, accept, sec-fetch-site, sec-fetch-mode, sec-fetch-user, sec-fetch-dest, sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform, accept-encoding, accept-language, priority`.

## Throughput and latency, local HTTPS server

### sequential

Load average 2.35 before, 1.56 after.

| Client | req/s | p50 ms | p99 ms | CPU µs/req | Engine-thread CPU µs/req | Peak RSS MiB | Connections | Failed handshakes | Server cores busy |
|---|---|---|---|---|---|---|---|---|---|
| twinr | **22,356 (15,732–23,025)** | **0.042 (0.041–0.049)** | **0.079 (0.073–0.303)** | **26.8 (26.3–33.3)** | **26.8 (26.3–33.3)** | **14.1 (14.0–14.1)** | 1 (1–1) | 0 (0–0) | 0.54 (0.49–0.55) |
| curl_cffi | 2,742 (2,345–3,042) | 0.356 (0.325–0.388) | 0.654 (0.492–1.197) | 306.1 (280.5–333.5) | n/a | 30.2 (30.0–30.3) | 1 (1–1) | 0 (0–0) | 0.18 (0.18–0.19) |
| wreq-python | 10,661 (9,357–12,033) | 0.089 (0.079–0.097) | 0.158 (0.143–0.260) | 84.5 (75.7–91.8) | 66.6 (59.8–72.0) | 29.9 (29.8–30.1) | 1 (1–1) | 0 (0–0) | 0.30 (0.30–0.30) |
| primp | 12,076 (11,915–12,679) | 0.079 (0.075–0.082) | 0.144 (0.137–0.158) | 62.7 (60.2–64.1) | n/a | 30.1 (30.1–30.2) | 1 (1–1) | 0 (0–0) | 0.32 (0.32–0.33) |
| wreq-js | 6,066 (4,923–6,264) | 0.155 (0.153–0.172) | 0.262 (0.255–0.704) | 153.2 (151.9–171.6) | 93.0 (92.9–104.3) | 75.8 (73.7–76.2) | 1 (1–1) | 0 (0–0) | 0.20 (0.19–0.21) |

### 64 in flight, one session

Load average 1.56 before, 3.38 after.

| Client | req/s | p50 ms | p99 ms | CPU µs/req | Engine-thread CPU µs/req | Peak RSS MiB | Connections | Failed handshakes | Server cores busy |
|---|---|---|---|---|---|---|---|---|---|
| twinr | **81,458 (78,738–88,520)** | **0.747 (0.702–0.765)** | **1.424 (1.063–1.565)** | **21.4 (20.1–21.8)** | 21.4 (20.1–21.8) | **18.5 (17.7–21.1)** | 1 (1–1) | 0 (0–0) | 1.12 (1.11–1.14) |
| curl_cffi | 4,387 (4,213–4,703) | 14.455 (13.620–15.475) | 24.697 (21.744–25.781) | 227.9 (212.4–237.1) | n/a | 31.9 (31.7–32.0) | 1 (1–1) | 0 (0–0) | 0.13 (0.12–0.13) |
| wreq-python | 54,398 (47,680–56,852) | 1.151 (1.097–1.312) | 1.989 (1.939–2.553) | 32.4 (31.0–36.6) | **19.2 (18.4–21.9)** | 41.0 (40.1–41.7) | 1 (1–1) | 0 (0–0) | 0.72 (0.66–0.73) |
| primp | 16,173 (15,155–17,809) | 3.957 (3.587–4.144) | 7.392 (6.677–8.730) | 107.9 (98.3–113.8) | 85.1 (77.0–87.0) | 38.4 (37.9–38.5) | 1 (1–1) | 0 (0–0) | 0.30 (0.29–0.30) |
| wreq-js | 33,388 (29,668–34,045) | 1.818 (1.778–2.007) | 3.924 (3.850–4.994) | 54.8 (53.2–60.4) | 31.1 (30.7–34.1) | 113.0 (112.1–115.8) | 1 (1–1) | 0 (0–0) | 0.52 (0.52–0.53) |

### 32 sessions x 8 in flight

Load average 3.38 before, 3.99 after.

| Client | req/s | p50 ms | p99 ms | CPU µs/req | Engine-thread CPU µs/req | Peak RSS MiB | Connections | Failed handshakes | Server cores busy |
|---|---|---|---|---|---|---|---|---|---|
| twinr | **104,298 (90,765–112,462)** | **2.440 (2.259–2.783)** | **4.795 (4.521–5.734)** | **19.0 (17.5–21.5)** | **19.0 (17.5–21.5)** | **28.5 (27.3–29.5)** | 32 (32–32) | 0 (0–0) | 1.48 (1.46–1.54) |
| curl_cffi | 3,502 (3,096–3,648) | 69.657 (67.357–80.445) | 117.057 (114.243–136.527) | 285.4 (274.0–321.0) | n/a | 38.4 (38.3–38.6) | 32 (32–32) | 0 (0–0) | 0.15 (0.14–0.15) |
| wreq-python | 50,825 (45,860–53,495) | 4.726 (4.511–5.121) | 10.721 (9.732–13.489) | 36.1 (34.4–38.8) | 23.1 (22.0–25.0) | 58.5 (55.6–63.2) | 32 (32–32) | 0 (0–0) | 0.80 (0.79–0.82) |
| primp | 14,759 (14,143–15,747) | 16.330 (15.579–17.364) | 37.110 (33.373–39.476) | 127.2 (121.2–136.2) | 86.2 (79.3–97.1) | 51.1 (49.9–52.5) | 32 (32–32) | 0 (0–0) | 0.38 (0.38–0.39) |
| wreq-js | 29,871 (28,789–31,752) | 7.917 (7.474–8.309) | 18.718 (17.214–19.255) | 63.4 (59.1–65.6) | 37.4 (34.8–38.8) | 155.1 (151.9–157.8) | 32 (32–32) | 0 (0–0) | 0.57 (0.56–0.58) |

## Cold start and memory

| Client | Process start → first response, ms | New session → first response, ms | RSS per idle session, KiB |
|---|---|---|---|
| twinr | **7.7 (6.8–10.7)** | **4.0 (3.8–5.8)** | **44.4 (44.2–44.4)** |
| curl_cffi | 117.7 (112.6–124.8) | 5.3 (4.5–6.1) | 94.1 (93.8–94.2) |
| wreq-python | 69.5 (65.2–74.1) | 4.7 (4.0–5.5) | 108.8 (108.7–109.0) |
| primp | 106.4 (100.4–110.3) | 45.1 (40.4–46.7) | 122.4 (122.1–123.6) |
| wreq-js | 92.3 (89.4–99.7) | 6.5 (6.4–9.0) | 63.2 (62.7–63.6) |

## Method

`bench/run.sh` builds the server and twinr's client, installs the other clients at pinned versions from prebuilt wheels and npm packages into `$BENCH_ENV` (`/tmp/bench-env`), and runs `bench/run.py`, which writes this file and keeps every sample in `/tmp/bench-run/measured.json`.

**Server.** One Rust server for every client (`bench/server`): `h2` 0.4 over `rustls` 0.23 with the ring provider, TLS 1.3, ALPN `h2` only, at most 256 concurrent streams. It answers every path with the same 1,021-byte HTML page, uncompressed. Each run it makes a fresh self-signed certificate for `localhost`, and every client trusts it as a root through its own API: twinr `Roots::Pem`, curl_cffi `verify=`, wreq-python `tls_verify=`, primp `ca_cert_file=`, wreq-js `trustStore: "defaultPaths"` with `SSL_CERT_FILE`. The server runs on CPUs 2–3 and each client on CPUs 0–1 (`taskset`). The server drives each connection from one task, so on a single connection it serves at most one core's worth: at 64 in flight on one session, twinr's request rate sits at that ceiling ("Server cores busy" just over 1), and its CPU per request is the client-side figure to compare there.

**Clients.** Each client uses the newest Chrome profile it ships, on Linux where it has an OS switch. twinr runs through its Rust API, one tokio task per request in flight on tokio's default multi-thread runtime. The Python clients use their blocking session for the sequential test and their asyncio client otherwise (curl_cffi's `AsyncSession` with `max_clients` raised to the requests in flight); wreq-js uses `createSession` and `session.fetch`.

**Throughput and latency.** Every session first sends one request, so each multiplexes its requests over one connection, then runs closed-loop workers for 1 s of warmup and 3 s measured: sequential is one session with one request in flight, then 64 in flight on one session, then 32 sessions with 8 in flight each. A response counts only with status 200 and the page's exact length; the runner stops on any error, and checks that the server saw at least as many requests as the client reported. Latency is per request, nearest rank. CPU per request is the client process's user and system CPU over the measured window divided by its requests. Peak RSS is the process's `ru_maxrss`. Each client runs 5 times per scenario, the order rotating every round.

**Engine-thread CPU** is the CPU of the library's own native worker threads over the window (threads named `wreq-python` for wreq-python, `tokio-rt-worker` for primp and wreq-js), so it leaves out the Python or JavaScript thread and is a lower bound on what each engine spends per request. twinr has no binding, so its column is its whole process. curl_cffi drives libcurl on the Python thread, so it has no separate figure.

**Cold start** is the wall time from spawning the client process to reading its first response, interpreter start and imports included, over 10 rounds after one discarded round; "new session" is the same client's own clock from creating a session to that response. **Memory per idle session** is the RSS growth after 100 more sessions each made one request and held its connection open, measured 0.5 s after the last; the server confirms the connections stayed open.

**Looks like Chrome.** Each client fetches `https://tls.peet.ws/api/all` once with its newest Chrome profile. JA4, the Akamai HTTP/2 fingerprint and the order of the request's header names are compared with a capture of the real Chrome for Testing build of the same major version, recorded by `twinr-capture` in `profiles/chrome/<version>.capture.json`; the Chrome 156 capture matches what tls.peet.ws itself reported for real Chromium 156.

### What the numbers do not show

- twinr's row is its Rust API; every other row goes through a Python or Node binding, whose interpreter, GIL and FFI costs are part of its numbers. The engine-thread column is the nearest engine-to-engine view this benchmark has. The engine under wreq-python and wreq-js ships no prebuilt Rust-level package, so its own Rust benchmark was not rebuilt or reproduced here.
- twinr also classifies every response for bot walls, and that work is in its numbers.
- twinr does not resume TLS sessions: every new connection is a full handshake. Each session here dials once, so resumption would only help a client that shares tickets across sessions; cold start is a full handshake for every client.
- The server's ring provider has no post-quantum key exchange, so every client agrees on X25519 here, where a Cloudflare or Google server would pick X25519MLKEM768.
- The machine is shared: another workload ran during the runs. Each table shows the load average around its scenario, and the rotating order spreads that noise over every client.
