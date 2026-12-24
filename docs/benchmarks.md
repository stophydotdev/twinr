# Benchmarks

The live sites were measured on 11 December 2026, and everything with the same build from before 0.2.0, commit `6d958fa`. Every client used the newest Chrome it has, on Linux.

- **Python:** 12 times the requests per second of curl_cffi, 4.3 times those of primp and 1.3 times those of wreq-python, with 64 requests at once.
- **Node.js:** 1.5 times the requests per second of wreq-js, for about half the CPU.
- **Rust:** 103,000 requests per second for 17 µs of CPU each.
- **Bot walls:** 13 of 27 live pages, as many as Chrome itself. The other clients got 10 to 12.

We wrote these benchmarks ourselves. [`bench/`](../bench) has the code, so you can run them: [results.md](../bench/results.md) is every number with its range, and [method.md](../bench/method.md) is every detail of how.

## What a site can check

Each client opened [tls.peet.ws](https://tls.peet.ws/api/all), which reports what it sees. We compared that with a real Chrome of the same version.

| | Newest Chrome | JA4 | Akamai HTTP/2 | Header order | Connections for 64 requests at once |
|---|---:|---|---|---|---:|
| Chrome itself | 159 | | | | 1 |
| twinr, all three languages | 159 | same | same | same | **1** |
| wreq-python | 154 | same | same | same | 64 |
| wreq-js | 149 | same | same | same | 53 to 64 |
| primp | 158 | same | same | **differs** | 1 |
| curl_cffi | 154 | same | same | **differs** | 64 |

### What a site can still notice

- **No JavaScript runs.** A wall that scores the page with a script sees that nothing ran.
- **Only the page is loaded,** not its images, styles and scripts.
- **`sec-ch-ua` says Chromium, not Google Chrome.** The recordings come from Chrome for Testing, which calls itself that.
- **A request looks like a page opened in a tab,** unless you send it as [a page's `fetch`](guide/requests.md#send-a-pages-own-requests-in-rust), which only the Rust crate can, with Chrome.
- **No CORS preflight.** A page's `fetch` to another origin goes out without the `OPTIONS` request Chrome sends first for some requests.
- **No HTTP/3.** Chrome moves to it on sites that offer it, unless it uses a proxy.
- **Firefox and Safari resume no TLS session.** Chrome, Edge, Brave and Opera resume one where the session connected before.
- **One connection for each host.** Chrome shares one between hosts with the same address and certificate.
- **A WebSocket gets its own HTTP/1.1 connection,** where Chrome may use an HTTP/2 one it already has.
- **An `http://` address stays `http://`,** where Chrome tries `https://` first.

## Live sites

Each client opened 27 public pages once in each of 3 rounds, with a new session and no retries. A page counts when it got through in most rounds.

| | Pages | Cloudflare | Akamai | DataDome | HUMAN | Kasada | Imperva | AWS WAF | No wall |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| twinr, all three languages | **13 of 27** | 2 of 4 | 4 of 4 | 1 of 4 | 2 of 3 | 0 of 3 | 1 of 3 | 0 of 3 | 3 of 3 |
| Chrome, after its JavaScript | **13 of 27** | 1 of 4 | 4 of 4 | 1 of 4 | 2 of 3 | 0 of 3 | 1 of 3 | 1 of 3 | 3 of 3 |
| Chrome, first answer | 12 of 27 | 1 of 4 | 4 of 4 | 1 of 4 | 2 of 3 | 0 of 3 | 1 of 3 | 0 of 3 | 3 of 3 |
| wreq-js | 12 of 27 | 2 of 4 | 3 of 4 | 1 of 4 | 2 of 3 | 0 of 3 | 1 of 3 | 0 of 3 | 3 of 3 |
| curl_cffi | 11 of 27 | 1 of 4 | 4 of 4 | 1 of 4 | 1 of 3 | 0 of 3 | 1 of 3 | 0 of 3 | 3 of 3 |
| primp | 11 of 27 | 1 of 4 | 3 of 4 | 1 of 4 | 2 of 3 | 0 of 3 | 1 of 3 | 0 of 3 | 3 of 3 |
| wreq-python | 10 of 27 | 1 of 4 | 2 of 4 | 1 of 4 | 2 of 3 | 0 of 3 | 1 of 3 | 0 of 3 | 3 of 3 |
| leyline-http | 10 of 27 | 1 of 4 | 2 of 4 | 1 of 4 | 2 of 3 | 0 of 3 | 1 of 3 | 0 of 3 | 3 of 3 |

- **The address matters most.** All requests came from one datacenter address. 12 pages refused every client from it, Chrome too.
- **One page or two is a small lead.** Walls change, and 27 pages are few.
- twinr judged the answers of every client by its own [verdicts](guide/verdicts.md).

[Page by page](../bench/sites-results.md) shows what each site answered.

## Speed and cost

Medians of 5 runs, against a server on the same machine.

| | twinr, Rust | twinr, Python | twinr, Node.js | wreq-python | wreq-js | primp | curl_cffi |
|---|---:|---:|---:|---:|---:|---:|---:|
| Requests per second, one at a time | **25,639** | 16,279 | 15,640 | 14,510 | 7,083 | 15,456 | 4,071 |
| Requests per second, 64 at once | **102,999** | 86,165 | 58,312 | 64,953 | 39,470 | 20,195 | 7,052 |
| Requests per second, 32 sessions with 8 each | **117,955** | 81,654 | 53,864 | 62,939 | 35,812 | 17,604 | 5,321 |
| CPU per request, 64 at once, µs | **17.3** | 19.5 | 25.0 | 27.0 | 46.4 | 86.6 | 141.8 |
| Half the requests are faster than, 64 at once, ms | **0.60** | 0.72 | 1.03 | 0.96 | 1.53 | 3.17 | 9.06 |
| 99% are faster than, 64 at once, ms | **1.04** | 1.35 | 3.99 | 1.67 | 3.36 | 5.91 | 14.96 |
| Memory of the process, 64 at once, MiB | **23.5** | 43.1 | 119.4 | 44.6 | 116.1 | 40.4 | 33.7 |
| Start the program and read a page, ms | **8.2** | 64.0 | 64.8 | 62.8 | 74.6 | 89.4 | 107.2 |
| New session and read a page, ms | 5.2 | 5.8 | 6.1 | **3.9** | 5.4 | 35.5 | 4.4 |
| Memory of one idle session, KiB | 247.8 | 234.5 | 239.2 | 106.4 | **64.8** | 122.4 | 92.0 |

Rust has no Python or Node.js around it, so compare each package with the others in its own language.

On a real site the network takes most of the time. These numbers tell you how many requests one machine can handle, not how fast one page arrives.

### Where we lose

- **Memory of an idle session:** 235 to 248 KiB, against 65 to 122 KiB with the others. 10,000 open sessions took about 2.4 GB. Idle sessions have since become smaller: about [18 KiB in Rust](guide/many-requests.md#cap-the-memory-in-rust), in a separate run that is not comparable with this table.
- **A new session,** 5 to 6 ms to its first page: wreq-python, curl_cffi and wreq-js are up to 2 ms faster.
- **The slowest 1% in Node.js,** 64 at once: 4.0 ms, against 3.4 ms with wreq-js.
- **Starting a Python program:** 1 ms slower than wreq-python.
- **glassdoor.com** let wreq-js through and blocked twinr.

### How it was measured

- **Machine:** a cloud server with 4 cores of an AMD EPYC. Other work ran on it too, so the clients took turns to share the noise.
- **Server:** HTTP/2 over TLS 1.3, a page of 1,021 bytes. It ran on two of the cores and the client on the other two.
- **Runs:** 3 seconds each after a second of warmup, 5 for each number and 10 for starting a program.
- **Versions:** wreq-python 0.13.0, wreq-js 3.3.0, primp 2.0.2, curl_cffi 0.17.1, leyline-http 0.3.

## What this does not show

- **A home or mobile address,** where walls behave differently.
- **Firefox, Safari, or Chrome on Windows and macOS.** Every client was Chrome on Linux.
- **Large pages.** Every response of the speed test was 1 KB.
