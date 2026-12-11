# Qualification

What is known about twinr's behaviour, and how each fact was established. Each row says which kind of evidence backs it:

| Kind | Meaning | Limit |
| --- | --- | --- |
| Golden | twinr's bytes are compared with bytes captured from the real browser | Holds for the captured browser, version and OS only |
| Tested | A test in `cargo xtask ci` fails when the invariant breaks: deterministic, in process, no network | Holds for the inputs and durations that ran |
| Measured | A number from one machine, with its method | Holds for that machine, build and load only |
| Not claimed | Not run, or run and failed | |

Every Golden and Tested row runs in `cargo xtask ci` on every pull request.

## Golden

| Area | Test | Fails when |
| --- | --- | --- |
| Chrome 100 to 159 on Linux | `cargo nextest run -p twinr every_profile_sends_what_its_browser_sent_but_its_known_gaps` | The ClientHello, HTTP/2 preface, SETTINGS, `WINDOW_UPDATE`, PRIORITY or header order differ from `profiles/chrome/<major>.capture.json`, beyond the gaps listed per profile in `crates/core/src/tests/profiles.rs` |
| Extension order | `cargo nextest run -p twinr each_connection_permutes_the_extensions_anew` | Four connections all send the same TLS extension order, where Chrome shuffles it per connection |
| Header slots | `cargo nextest run -p twinr extra_headers_and_cookies_take_their_template_slots` | An added header or cookie leaves the slot Chrome puts it in |
| HTTP/2 wire | `cargo nextest run -p twinr-h2 wire` | A Chrome-like or Firefox-like connection's bytes differ from the expected frames |

## Tested

| Area | Test | Fails when |
| --- | --- | --- |
| Hostile HTTP/2 peers | `cargo nextest run -p twinr-h2 hostile`: DATA flood, empty and growing CONTINUATION, huge header block, rapid `RST_STREAM`, a zero window that never opens, a slow body | A request has no typed outcome by its deadline, the connection holds 2 MiB or more of unsent output, unparsed input and partial field block, a stream outlives its request, or a second connection beside the attack fails a request |
| CPU under a flood | `cargo nextest run -p twinr-h2 hostile::floods conn::idle`: PING, SETTINGS, `WINDOW_UPDATE`, empty DATA, `103` head and `GOAWAY` floods, and a body in 100,000 one-byte frames | A flood's request does not fail with `Error::Protocol` `ENHANCE_YOUR_CALM`, the last frame sent is not `GOAWAY(ENHANCE_YOUR_CALM)`, the client handles more than 1,008 frames before ending it, it takes a tenth of the deadline, one poll of the driver handles more than 1,024 frames, or a second connection beside the attack fails a request |
| Faults in the origin | `cargo nextest run -p twinr-h2 chaos`: 300 requests, each given a reset, `GOAWAY`, stall, truncated body, malformed frame or a clean answer from a fixed seed | A request's outcome is not the typed one its fault calls for by its deadline, or a clean answer carries another request's bytes |
| Cancellation | `cargo nextest run -p twinr cancellation`: 200 Session requests dropped by timeout, `select!` or task abort at seeded points, then 150 concurrent requests | A later request reads another response's bytes, a second connection is dialled, or a connection outlives its session |
| Stream lifecycle | `cargo nextest run -p twinr-h2 lifecycle` | A cancelled or refused request holds its stream slot, a stream error ends the connection, or a connection error leaves a stream waiting |
| Connections | `cargo nextest run -p twinr connections` | Refused or dead connections are not retried once, idle or evicted connections stay open, or a stalled dial or body passes its deadline |
| Interop | `cargo nextest run -p twinr-h2 interop`: against the `h2` crate's server | A zero header table, small windows or uploads past the windows fail |

Four limits come from these tests:

- A field block may span at most 1,024 CONTINUATION frames and 1 MiB; past either the connection ends with `ENHANCE_YOUR_CALM`.
- The driver stops reading once 1 MiB of its output is unsent, so a peer that floods frames needing replies and reads none stalls instead of growing memory.
- A peer may send 1,000 frames that move no request forward, net of the frames that do, per 10 seconds; one more ends the connection with `ENHANCE_YOUR_CALM`. Frames are counted, so the bound is the same on any machine.
- One poll of the driver handles at most 1,024 frames, then yields to the runtime.

## Measured

[`bench/results.md`](bench/results.md), method in [`bench/method.md`](bench/method.md): one 4-core AMD EPYC 9684X VM, against curl_cffi, wreq-python, primp and wreq-js, 5 runs per client.

| Scenario | Result |
| --- | --- |
| Sequential, one session | 22,356 req/s |
| 64 in flight, one session | 81,458 req/s at 21.4 µs CPU per request |
| 32 sessions × 8 in flight | 104,298 req/s |
| Cold start | 7.7 ms |
| Memory per idle session | 44.4 KiB |
| Live fingerprint on tls.peet.ws | JA4, Akamai HTTP/2 and header order match real Chrome 159; 64 parallel first requests share 1 connection |

## Not claimed

- Detection rates against production bot defences. No test or measurement here sent traffic to a protected site.
- Windows and macOS profiles. `profiles/chrome/os.json` holds Linux only, until a real browser is captured on each.
- Fuzzing, Kani proofs and loom models. None exist yet.
- Soak and scale runs: nothing here ran longer than a benchmark's few seconds, on more than one machine, or across many hosts.
- HTTP/1.1. twinr speaks HTTP/2 only and fails with a typed error when a server picks HTTP/1.1.
