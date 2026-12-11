# twinr against other browser-impersonating clients

Machine: AMD EPYC 9684X 96-Core Processor, 4 cores, Linux 6.18.66-cloudflare-microvm-2026.12.2. Every number is a median over 5 runs per client (cold start: 10), with the range in brackets in the detailed tables; bold marks the best.

| Client | Runs through | Version | Newest Chrome vs the real one | req/s, sequential | req/s, 64 in flight, one session | req/s, 32 sessions x 8 in flight | CPU µs/req, 64 in flight | Engine-thread CPU µs/req, 64 in flight | Cold start, ms | KiB per idle session |
|---|---|---|---|---|---|---|---|---|---|---|
| twinr | Rust API | git cfb7d20 with uncommitted changes | 159: matches | **17,568** | **87,475** | **127,911** | **15.7** | 15.7 | **5.8** | **44.6** |
| curl_cffi | Python | 0.17.1 | 154: mismatch in header order | 2,204 | 7,908 | 6,663 | 126.4 | n/a | 91.8 | 92.5 |
| wreq-python | Python | 0.13.0 | 154: matches | 5,152 | 65,420 | 64,454 | 24.8 | 15.2 | 56.5 | 106.5 |
| primp | Python | 2.0.2 | 158: mismatch in header order | 4,571 | 19,563 | 19,388 | 80.9 | 61.4 | 84.1 | 122.3 |
| twinr-node | Node.js | git cfb7d20 with uncommitted changes | 159: matches | 4,848 | 61,232 | 49,656 | 26.8 | **14.7** | 48.2 | 49.1 |
| wreq-js | Node.js | 3.3.0 | 149: matches | 3,390 | 40,523 | 37,730 | 42.4 | 23.9 | 72.3 | 65.0 |

## Gets through bot walls (live sites)

Each client fetched 27 public home pages once per round, a fresh session each time with its newest Chrome on Linux and no retries, in 3 rounds starting 2026-12-11 21:30, 2026-12-11 21:50, 2026-12-11 22:10 UTC. Every answer is judged by `twinr::verdict`; a page counts as passed when the verdict is `ok` in most rounds. The requests leave from a Cloudflare datacenter address, which some walls refuse whatever the fingerprint. The pages and how each wall was confirmed are in [sites.json](sites.json).

| Client | Pages passed | Cloudflare | Akamai | DataDome | HUMAN | Kasada | Imperva | AWS WAF | no wall (control) |
|---|---|---|---|---|---|---|---|---|---|
| twinr | **13/27** | 2/4 | 4/4 | 1/4 | 2/3 | 0/3 | 1/3 | 0/3 | 3/3 |
| twinr-python | **13/27** | 2/4 | 4/4 | 1/4 | 2/3 | 0/3 | 1/3 | 0/3 | 3/3 |
| curl_cffi | 11/27 | 1/4 | 4/4 | 1/4 | 1/3 | 0/3 | 1/3 | 0/3 | 3/3 |
| wreq-python | 10/27 | 1/4 | 2/4 | 1/4 | 2/3 | 0/3 | 1/3 | 0/3 | 3/3 |
| primp | 11/27 | 1/4 | 3/4 | 1/4 | 2/3 | 0/3 | 1/3 | 0/3 | 3/3 |
| twinr-node | **13/27** | 2/4 | 4/4 | 1/4 | 2/3 | 0/3 | 1/3 | 0/3 | 3/3 |
| wreq-js | 12/27 | 2/4 | 3/4 | 1/4 | 2/3 | 0/3 | 1/3 | 0/3 | 3/3 |
| leyline-http | 10/27 | 1/4 | 2/4 | 1/4 | 2/3 | 0/3 | 1/3 | 0/3 | 3/3 |
| chrome | 12/27 | 1/4 | 4/4 | 1/4 | 2/3 | 0/3 | 1/3 | 0/3 | 3/3 |
| chrome after JS | **13/27** | 1/4 | 4/4 | 1/4 | 2/3 | 0/3 | 1/3 | 1/3 | 3/3 |

Pages that blocked a twinr client but let another client through:

- glassdoor.com (Cloudflare): blocked twinr, twinr-python, twinr-node; let through wreq-js.

Pages real Chrome got through only by running their JavaScript challenge, which no HTTP client here runs: binance.com.

Pages that blocked every client, real Chrome included, the datacenter address rather than the fingerprint: bunnings.com.au, etsy.com, leboncoin.fr, reuters.com, wayfair.com, hyatt.com, realestate.com.au, realcommercial.com.au, davidjones.com, harveynorman.com.au, imdb.com, officeworks.com.au.

Each page, each client's rounds passed and its most common failure, is in [sites-results.md](sites-results.md).

## Looks like Chrome (live on tls.peet.ws)

| Client | Newest Chrome | Compared with | JA4 | Akamai HTTP/2 | Header order | Connections for 64 parallel first requests (Chrome opens 1) |
|---|---|---|---|---|---|---|
| twinr | 159 | real Chrome 159 | yes | yes | yes | 1 |
| curl_cffi | 154 | real Chrome 154 | yes | yes | **no** | 64 |
| wreq-python | 154 | real Chrome 154 | yes | yes | yes | 44–64 |
| primp | 158 | real Chrome 158 | yes | yes | **no** | 1 |
| twinr-node | 159 | real Chrome 159 | yes | yes | yes | 1 |
| wreq-js | 149 | real Chrome 149 | yes | yes | yes | 10–17–64 |

- curl_cffi sent its headers in this order: `sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform, upgrade-insecure-requests, user-agent, accept, sec-fetch-site, sec-fetch-mode, sec-fetch-user, sec-fetch-dest, accept-encoding, accept-language, priority, cache-control`.
- primp sent its headers in this order: `upgrade-insecure-requests, user-agent, accept, sec-fetch-site, sec-fetch-mode, sec-fetch-user, sec-fetch-dest, sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform, accept-encoding, accept-language, priority`.

## Throughput and latency, local HTTPS server

### sequential

Load average 4.77 before, 6.45 after.

| Client | req/s | p50 ms | p99 ms | CPU µs/req | Engine-thread CPU µs/req | Peak RSS MiB | Connections | Failed handshakes | Server cores busy |
|---|---|---|---|---|---|---|---|---|---|
| twinr | **17,568 (10,548–22,938)** | **0.036 (0.033–0.045)** | **0.528 (0.144–1.139)** | **22.7 (20.7–26.2)** | **22.7 (20.7–26.2)** | **14.3 (14.1–14.3)** | 1 (1–1) | 0 (0–0) | 0.34 (0.23–0.42) |
| curl_cffi | 2,204 (1,779–3,697) | 0.232 (0.205–0.418) | 3.530 (1.329–5.118) | 214.6 (205.1–237.1) | n/a | 31.5 (31.4–31.6) | 1 (1–1) | 0 (0–0) | 0.08 (0.06–0.12) |
| wreq-python | 5,152 (1,907–13,724) | 0.063 (0.053–0.140) | 2.808 (0.345–5.113) | 53.6 (47.1–72.3) | 42.0 (37.2–57.7) | 29.4 (29.0–31.1) | 1 (1–1) | 0 (0–0) | 0.13 (0.06–0.24) |
| primp | 4,571 (3,480–10,212) | 0.099 (0.058–0.123) | 1.789 (0.630–3.930) | 62.4 (46.7–71.4) | n/a | 29.8 (29.7–30.6) | 1 (1–1) | 0 (0–0) | 0.13 (0.08–0.26) |
| twinr-node | 4,848 (4,039–5,598) | 0.124 (0.102–0.135) | 1.698 (1.646–2.310) | 80.4 (71.4–84.7) | 45.4 (39.2–47.9) | 68.4 (68.3–68.8) | 1 (1–1) | 0 (0–0) | 0.13 (0.12–0.14) |
| wreq-js | 3,390 (3,112–3,812) | 0.152 (0.143–0.161) | 3.121 (2.224–3.877) | 122.5 (118.6–128.0) | 73.7 (71.7–79.3) | 73.4 (73.2–74.0) | 1 (1–1) | 0 (0–0) | 0.10 (0.09–0.11) |

### 64 in flight, one session

Load average 6.45 before, 4.43 after.

| Client | req/s | p50 ms | p99 ms | CPU µs/req | Engine-thread CPU µs/req | Peak RSS MiB | Connections | Failed handshakes | Server cores busy |
|---|---|---|---|---|---|---|---|---|---|
| twinr | **87,475 (53,501–104,741)** | **0.640 (0.549–0.875)** | **1.577 (1.325–6.035)** | **15.7 (14.2–16.1)** | 15.7 (14.2–16.1) | **20.5 (17.1–24.6)** | 1 (1–1) | 0 (0–0) | 1.00 (0.67–1.09) |
| curl_cffi | 7,908 (6,247–8,278) | 7.851 (7.517–8.831) | 13.599 (12.412–25.374) | 126.4 (120.8–141.9) | n/a | 33.8 (33.5–33.8) | 1 (1–1) | 0 (0–0) | 0.16 (0.11–0.17) |
| wreq-python | 65,420 (30,797–71,744) | 0.899 (0.878–1.770) | 2.524 (1.468–6.878) | 24.8 (23.8–25.7) | 15.2 (14.7–15.8) | 45.0 (38.9–45.9) | 1 (1–1) | 0 (0–0) | 0.68 (0.33–0.73) |
| primp | 19,563 (12,559–21,760) | 3.147 (2.931–4.473) | 8.017 (5.505–13.414) | 80.9 (79.3–82.8) | 61.4 (52.2–65.7) | 40.5 (39.4–40.8) | 1 (1–1) | 0 (0–0) | 0.27 (0.18–0.29) |
| twinr-node | 61,232 (28,610–62,117) | 0.922 (0.878–1.751) | 5.085 (4.534–8.719) | 26.8 (24.8–27.4) | **14.7 (13.8–15.5)** | 119.0 (91.8–121.8) | 1 (1–1) | 0 (0–0) | 0.72 (0.38–0.78) |
| wreq-js | 40,523 (20,853–41,516) | 1.474 (1.391–2.644) | 3.718 (3.442–8.376) | 42.4 (40.1–45.1) | 23.9 (23.3–25.3) | 116.5 (110.9–117.7) | 1 (1–1) | 0 (0–0) | 0.48 (0.25–0.51) |

### 32 sessions x 8 in flight

Load average 4.43 before, 4.70 after.

| Client | req/s | p50 ms | p99 ms | CPU µs/req | Engine-thread CPU µs/req | Peak RSS MiB | Connections | Failed handshakes | Server cores busy |
|---|---|---|---|---|---|---|---|---|---|
| twinr | **127,911 (117,210–132,547)** | **1.974 (1.906–2.155)** | **4.175 (3.969–4.608)** | **15.2 (14.2–16.4)** | **15.2 (14.2–16.4)** | **31.3 (29.9–31.6)** | 32 (32–32) | 0 (0–0) | 1.39 (1.37–1.45) |
| curl_cffi | 6,663 (6,301–6,982) | 36.532 (35.637–39.442) | 67.368 (59.307–71.928) | 148.6 (143.2–158.7) | n/a | 40.4 (40.4–40.5) | 32 (32–32) | 0 (0–0) | 0.16 (0.14–0.16) |
| wreq-python | 64,454 (39,024–72,643) | 3.705 (3.313–5.603) | 9.693 (7.803–22.981) | 27.5 (25.0–28.4) | 18.0 (16.5–18.5) | 60.2 (59.2–62.2) | 32 (32–32) | 0 (0–0) | 0.79 (0.47–0.83) |
| primp | 19,388 (17,357–20,394) | 12.641 (12.084–13.456) | 27.372 (26.397–36.922) | 98.1 (92.4–103.0) | 63.1 (56.2–67.0) | 55.8 (55.5–57.3) | 32 (32–32) | 0 (0–0) | 0.34 (0.29–0.35) |
| twinr-node | 49,656 (29,886–52,721) | 4.647 (4.436–6.920) | 18.110 (17.371–42.902) | 32.8 (31.8–34.7) | 18.7 (17.9–19.7) | 122.4 (119.5–122.6) | 32 (32–32) | 0 (0–0) | 0.79 (0.41–0.82) |
| wreq-js | 37,730 (29,449–42,578) | 6.274 (5.633–8.119) | 16.146 (13.324–21.048) | 47.9 (44.2–50.5) | 27.9 (26.5–29.9) | 160.8 (158.3–161.3) | 32 (32–32) | 0 (0–0) | 0.54 (0.29–0.56) |

## Cold start and memory

| Client | Process start → first response, ms | New session → first response, ms | RSS per idle session, KiB |
|---|---|---|---|
| twinr | **5.8 (5.3–10.1)** | **3.0 (2.7–7.0)** | **44.6 (44.5–44.8)** |
| curl_cffi | 91.8 (88.2–135.0) | 4.3 (3.9–11.5) | 92.5 (91.2–92.5) |
| wreq-python | 56.5 (53.2–67.9) | 3.6 (3.2–4.1) | 106.5 (105.8–106.8) |
| primp | 84.1 (80.5–92.5) | 35.3 (33.1–38.0) | 122.3 (122.1–122.9) |
| twinr-node | 48.2 (44.5–52.9) | 3.2 (3.1–5.7) | 49.1 (49.1–49.4) |
| wreq-js | 72.3 (66.9–85.9) | 5.1 (4.8–6.0) | 65.0 (64.1–66.5) |

## Method

How each number is measured, and what the numbers do not show, is in [method.md](method.md).
