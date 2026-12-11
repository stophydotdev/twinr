# twinr against other browser-impersonating clients

Machine: AMD EPYC 9684X 96-Core Processor, 4 cores, Linux 6.18.66-cloudflare-microvm-2026.12.2. Every number is a median over 5 runs per client (cold start: 10), with the range in brackets in the detailed tables; bold marks the best.

| Client | Runs through | Version | Newest Chrome vs the real one | req/s, sequential | req/s, 64 in flight, one session | req/s, 32 sessions x 8 in flight | CPU µs/req, 64 in flight | Engine-thread CPU µs/req, 64 in flight | Cold start, ms | KiB per idle session |
|---|---|---|---|---|---|---|---|---|---|---|
| twinr | Rust API | git 6d958fa | 159: matches | **25,639** | **102,999** | **117,955** | **17.3** | 17.3 | **8.2** | 247.8 |
| twinr-python | Python | git 6d958fa (Python wheel) | 159: matches | 16,279 | 86,165 | 81,654 | 19.5 | **14.2** | 64.0 | 234.5 |
| twinr-node | Node.js | git 6d958fa | 159: matches | 15,640 | 58,312 | 53,864 | 25.0 | 16.1 | 64.8 | 239.2 |
| wreq-python | Python | 0.13.0 | 154: matches | 14,510 | 64,953 | 62,939 | 27.0 | 16.7 | 62.8 | 106.4 |
| curl_cffi | Python | 0.17.1 | 154: mismatch in header order | 4,071 | 7,052 | 5,321 | 141.8 | n/a | 107.2 | 92.0 |
| primp | Python | 2.0.2 | 158: mismatch in header order | 15,456 | 20,195 | 17,604 | 86.6 | 67.8 | 89.4 | 122.4 |
| wreq-js | Node.js | 3.3.0 | 149: matches | 7,083 | 39,470 | 35,812 | 46.4 | 26.5 | 74.6 | **64.8** |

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
| twinr-python | 159 | real Chrome 159 | yes | yes | yes | 1 |
| twinr-node | 159 | real Chrome 159 | yes | yes | yes | 1 |
| wreq-python | 154 | real Chrome 154 | yes | yes | yes | 64 |
| curl_cffi | 154 | real Chrome 154 | yes | yes | **no** | 64 |
| primp | 158 | real Chrome 158 | yes | yes | **no** | 1 |
| wreq-js | 149 | real Chrome 149 | yes | yes | yes | 53–64 |

- curl_cffi sent its headers in this order: `sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform, upgrade-insecure-requests, user-agent, accept, sec-fetch-site, sec-fetch-mode, sec-fetch-user, sec-fetch-dest, accept-encoding, accept-language, priority, cache-control`.
- primp sent its headers in this order: `upgrade-insecure-requests, user-agent, accept, sec-fetch-site, sec-fetch-mode, sec-fetch-user, sec-fetch-dest, sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform, accept-encoding, accept-language, priority`.

## Throughput and latency, local HTTPS server

### sequential

Load average 1.46 before, 1.12 after.

| Client | req/s | p50 ms | p99 ms | CPU µs/req | Engine-thread CPU µs/req | Peak RSS MiB | Connections | Failed handshakes | Server cores busy |
|---|---|---|---|---|---|---|---|---|---|
| twinr | **25,639 (23,743–28,351)** | **0.037 (0.032–0.040)** | **0.066 (0.059–0.072)** | **23.9 (22.0–25.8)** | **23.9 (22.0–25.8)** | **14.6 (14.5–14.6)** | 1 (1–1) | 0 (0–0) | 0.52 (0.52–0.53) |
| twinr-python | 16,279 (15,065–17,376) | 0.058 (0.054–0.063) | 0.099 (0.091–0.107) | 48.2 (45.2–52.7) | 30.1 (28.8–32.7) | 28.5 (28.4–28.9) | 1 (1–1) | 0 (0–0) | 0.35 (0.34–0.35) |
| twinr-node | 15,640 (14,910–16,607) | 0.060 (0.055–0.063) | 0.110 (0.106–0.125) | 49.9 (46.8–51.7) | 32.8 (30.7–33.5) | 81.9 (79.1–82.7) | 1 (1–1) | 0 (0–0) | 0.34 (0.34–0.35) |
| wreq-python | 14,510 (12,333–15,454) | 0.065 (0.060–0.077) | 0.112 (0.103–0.127) | 62.8 (59.3–73.1) | 49.8 (47.5–57.6) | 31.2 (30.9–31.5) | 1 (1–1) | 0 (0–0) | 0.29 (0.29–0.31) |
| curl_cffi | 4,071 (3,678–4,576) | 0.232 (0.208–0.268) | 0.350 (0.328–0.384) | 220.5 (203.7–238.1) | n/a | 31.8 (31.5–36.1) | 1 (1–1) | 0 (0–0) | 0.15 (0.12–0.17) |
| primp | 15,456 (14,276–18,463) | 0.059 (0.049–0.066) | 0.110 (0.092–0.119) | 49.8 (41.2–53.8) | n/a | 31.4 (31.3–31.8) | 1 (1–1) | 0 (0–0) | 0.33 (0.33–0.34) |
| wreq-js | 7,083 (6,925–7,511) | 0.137 (0.128–0.140) | 0.204 (0.198–0.211) | 135.8 (128.9–138.6) | 82.6 (78.1–83.7) | 77.0 (76.6–78.4) | 1 (1–1) | 0 (0–0) | 0.18 (0.18–0.19) |

### 64 in flight, one session

Load average 1.12 before, 4.22 after.

| Client | req/s | p50 ms | p99 ms | CPU µs/req | Engine-thread CPU µs/req | Peak RSS MiB | Connections | Failed handshakes | Server cores busy |
|---|---|---|---|---|---|---|---|---|---|
| twinr | **102,999 (99,088–105,662)** | **0.598 (0.580–0.625)** | **1.036 (0.975–1.084)** | **17.3 (16.8–17.9)** | 17.3 (16.8–17.9) | **23.5 (22.3–23.8)** | 1 (1–1) | 0 (0–0) | 1.14 (1.14–1.16) |
| twinr-python | 86,165 (77,864–90,333) | 0.716 (0.688–0.792) | 1.354 (1.254–1.530) | 19.5 (18.5–21.3) | **14.2 (13.5–15.5)** | 43.1 (42.4–45.0) | 1 (1–1) | 0 (0–0) | 0.94 (0.93–0.95) |
| twinr-node | 58,312 (56,655–61,128) | 1.025 (0.968–1.053) | 3.993 (3.572–4.232) | 25.0 (23.4–25.6) | 16.1 (15.4–16.5) | 119.4 (117.3–128.5) | 1 (1–1) | 0 (0–0) | 0.88 (0.86–0.90) |
| wreq-python | 64,953 (59,468–68,442) | 0.964 (0.918–1.053) | 1.669 (1.550–1.847) | 27.0 (25.7–29.6) | 16.7 (16.1–18.2) | 44.6 (44.3–45.6) | 1 (1–1) | 0 (0–0) | 0.73 (0.73–0.74) |
| curl_cffi | 7,052 (6,397–7,772) | 9.056 (7.829–9.865) | 14.963 (14.106–16.683) | 141.8 (128.6–156.3) | n/a | 33.7 (33.4–33.7) | 1 (1–1) | 0 (0–0) | 0.15 (0.15–0.16) |
| primp | 20,195 (19,447–21,011) | 3.171 (3.082–3.287) | 5.909 (5.514–6.239) | 86.6 (83.3–90.5) | 67.8 (65.7–71.3) | 40.4 (40.4–40.6) | 1 (1–1) | 0 (0–0) | 0.30 (0.29–0.30) |
| wreq-js | 39,470 (37,878–42,517) | 1.529 (1.417–1.594) | 3.361 (3.103–3.551) | 46.4 (42.5–48.3) | 26.5 (24.8–27.2) | 116.1 (115.0–117.2) | 1 (1–1) | 0 (0–0) | 0.53 (0.52–0.53) |

### 32 sessions x 8 in flight

Load average 4.22 before, 5.15 after.

| Client | req/s | p50 ms | p99 ms | CPU µs/req | Engine-thread CPU µs/req | Peak RSS MiB | Connections | Failed handshakes | Server cores busy |
|---|---|---|---|---|---|---|---|---|---|
| twinr | **117,955 (99,185–122,218)** | **2.140 (2.051–2.574)** | **4.600 (4.313–6.694)** | **16.7 (16.0–18.4)** | 16.7 (16.0–18.4) | **32.7 (31.0–34.2)** | 32 (32–32) | 0 (0–0) | 1.39 (1.24–1.51) |
| twinr-python | 81,654 (68,110–90,020) | 3.040 (2.832–3.308) | 7.360 (5.360–11.839) | 21.8 (20.1–22.8) | **16.6 (15.4–17.4)** | 53.9 (51.4–54.7) | 32 (32–32) | 0 (0–0) | 1.08 (0.91–1.13) |
| twinr-node | 53,864 (50,124–55,167) | 4.457 (4.333–4.937) | 14.026 (13.607–14.113) | 28.7 (28.1–31.3) | 17.5 (17.1–18.9) | 137.5 (135.9–141.5) | 32 (32–32) | 0 (0–0) | 0.84 (0.79–0.86) |
| wreq-python | 62,939 (55,767–68,859) | 3.705 (3.505–4.128) | 9.866 (7.926–11.401) | 28.4 (27.2–30.3) | 18.5 (17.7–19.0) | 63.3 (61.7–63.7) | 32 (32–32) | 0 (0–0) | 0.81 (0.65–0.85) |
| curl_cffi | 5,321 (4,813–6,488) | 47.177 (38.589–51.924) | 78.952 (66.152–88.017) | 187.8 (154.1–206.7) | n/a | 40.2 (40.0–40.3) | 32 (32–32) | 0 (0–0) | 0.16 (0.12–0.17) |
| primp | 17,604 (16,957–17,667) | 13.957 (13.872–14.471) | 30.524 (30.391–31.882) | 108.8 (106.7–112.7) | 71.8 (64.0–75.5) | 54.6 (54.0–55.5) | 32 (32–32) | 0 (0–0) | 0.36 (0.36–0.37) |
| wreq-js | 35,812 (26,917–37,597) | 6.572 (6.358–8.625) | 15.840 (14.702–25.740) | 52.9 (49.6–55.6) | 30.8 (28.8–32.3) | 158.7 (156.7–159.9) | 32 (32–32) | 0 (0–0) | 0.52 (0.41–0.56) |

## Cold start and memory

| Client | Process start → first response, ms | New session → first response, ms | RSS per idle session, KiB |
|---|---|---|---|
| twinr | **8.2 (7.2–17.6)** | 5.2 (4.7–8.3) | 247.8 (247.5–247.9) |
| twinr-python | 64.0 (57.8–75.0) | 5.8 (5.2–9.8) | 234.5 (234.4–235.1) |
| twinr-node | 64.8 (52.6–76.6) | 6.1 (5.6–9.7) | 239.2 (239.0–239.4) |
| wreq-python | 62.8 (56.1–150.2) | **3.9 (3.6–12.7)** | 106.4 (104.2–106.6) |
| curl_cffi | 107.2 (90.3–186.1) | 4.4 (3.9–5.8) | 92.0 (90.6–93.3) |
| primp | 89.4 (82.7–115.3) | 35.5 (33.7–52.1) | 122.4 (121.9–122.8) |
| wreq-js | 74.6 (69.0–89.0) | 5.4 (4.7–9.1) | **64.8 (64.0–65.4)** |

## Method

How each number is measured, and what the numbers do not show, is in [method.md](method.md).
