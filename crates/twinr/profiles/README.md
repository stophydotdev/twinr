# Profiles

One folder per browser, one JSON file per major release. Each profile is checked one of two ways:

- **Byte-captured**: `<major>.capture.json` and its siblings hold the bytes the real browser sent to `twinr-capture`, and a golden test compares twinr's bytes with them.
- **Checked against a third-party capture**: `third-party.<os>.json` holds what [leyline-http](https://github.com/manaforged/leyline-http)'s tls.peet.ws captures show (JA4, Akamai HTTP/2 fingerprint, user agent, `sec-ch-ua-platform` and header order), and a test compares those fields, not bytes. Chrome on Windows and macOS is checked this way.

 `<major>.json` is the profile with each operating system's values as placeholders, `os.json` holds the values every version shares, `<major>.<os>.json` the values of an OS only some versions were captured on, and `<major>.capture.json` the real browser's bytes the golden tests compare twinr with, with `.http1` and `.plain` captures of its HTTP/1.1 navigations beside it.

## Chrome
`chrome/` holds Chrome 155 through 159, the newest five releases, one file per major release, each made by `cargo xtask profiles 155..=159` from the release's own build: the last Chrome for Testing build of each major, and Debian's Chromium 156.0.8078.129 for 156. Older releases were dropped in 0.2.0; `cargo xtask profiles` still captures any Chrome from 100 on. Every profile has the real browser's golden capture beside it, and a golden test sends each profile through twinr and compares the bytes.

Those builds brand themselves `Chromium` in `sec-ch-ua`, as Chrome for Testing does, and the profiles keep what they sent. Every profile is bundled into the crate.

Each version runs only on the operating systems it was captured on:

| `Os` | Versions | OS values from |
|---|---|---|
| `Linux` | 155 to 159 | `chrome/os.json`, the Linux builds above |
| `Windows` | 155 to 157 | `chrome/<major>.windows.json`, from Google Chrome on Windows |
| `MacOs` | 155 to 158 | `chrome/<major>.macos.json`, from Google Chrome on macOS |

`Browser::versions_for(os)` lists them. Asking for any other version on an OS fails with `Error::NoProfile` naming the range there; leaving out the version picks the newest captured on that OS. Nothing falls back to another OS's values.

The Windows and macOS values come from [leyline-http](https://github.com/manaforged/leyline-http)'s raw [tls.peet.ws](https://tls.peet.ws/api/all) captures of each release. For each one a test checks that JA4, the sorted JA3, the Akamai HTTP/2 fingerprint and the order of request headers match the Linux capture of the same major, so only the user agent's platform token and `sec-ch-ua-platform` differ. Those captures carry no high-entropy client hints. Where the captured user agent settles one, twinr sends it: `sec-ch-ua-arch: "x86"` and `sec-ch-ua-bitness: "64"` on Windows (`Win64; x64`), and `sec-ch-ua-bitness: "64"` on macOS. The rest stay out when a server asks for them with `Accept-CH`, rather than sending a guess: `sec-ch-ua-platform-version` on both, because it differs from machine to machine, and `sec-ch-ua-arch` on macOS, because Chrome reports `Intel Mac OS X` on Apple silicon too. Our own captures, below, fill them as each release is captured.

## Edge, Brave and Opera

`edge/159.json`, `brave/159.json` and `opera/142.json` are byte-captured on Linux by `cargo xtask capture edge 159 <dir> --headful` (and `brave 159`, `opera 142`) under Xvfb, then `cargo xtask land`. The releases are the newest Linux builds from each browser's own channel: Microsoft Edge 159.0.4402.72 from packages.microsoft.com, Brave 1.101.67 (Chromium 159) from Brave's GitHub releases, and Opera 142.0.6098.45 (Chromium 159) from get.geo.opera.com. Their headers derive from Chrome's base profile, `chrome/156.json`; `os.json` holds Chromium's Linux values, which each capture confirms.

The captures show where each one differs from Chrome 159:

| Browser | TLS | HTTP/2 | Headers |
|---|---|---|---|
| Edge 159 | no `trust_anchors` | as Chrome | `Edg/159.0.0.0` in the user agent, `"Microsoft Edge"` in `sec-ch-ua` |
| Brave 159 | no `trust_anchors` | as Chrome | Chrome's user agent, `"Brave"` in `sec-ch-ua`, `sec-gpc: 1`, `image/jxl` in `accept`, `159.0.0.0` as its full version |
| Opera 142 | as Chrome | as Chrome | `OPR/142.0.0.0` in the user agent, `"Opera";v="142"` in `sec-ch-ua` |

Brave sends Chrome's user agent, so `SessionBuilder::user_agent` picks Chrome unless a `sec-ch-ua` hint names Brave. Brave also randomizes the q-values of `accept-language` per profile and site, so its HTTP/1.1 golden test masks that one header. leyline-http's captures of the same releases agree on JA4 and the Akamai fingerprint. Its Brave captures show `sec-ch-ua` blanked on tls.peet.ws, so they can't vouch for Brave's Windows or macOS client hints, and Brave, like Edge and Opera, runs on Linux only until those are captured.

## Safari on iOS

`safari-ios/27.json` is checked against a third-party capture, not byte-captured: there is no Mac here to run the iOS simulator or record a phone. leyline-http's capture of Safari 27.0 on a real iPhone (iPhone16,2), `safari-ios-27.0-iphone16,2-device.json`, shows the JA4, ordered extensions and ciphers, Akamai HTTP/2 fingerprint and header order of byte-captured `safari/27.json` on macOS, so `python3 xtask/third_party_profile.py <leyline captures>` derives the iOS profile from the macOS one, taking only the iPhone's user agent and version, and writes the capture's fields to `third-party.ios.json`. A test sends a session of it to `twinr-capture` and checks those fields. The templates the iPhone capture doesn't show, HTTP/1.1 and form posts, are left out. `Browser::SafariIos` with `Os::Ios`; `SessionBuilder::user_agent` picks it from the iPhone's user agent.

## Chrome on Android

Not bundled yet. Chromium 159 (snapshot r1739876, 159.0.8154.0) on an Android 16 emulator sends desktop Chrome 159's TLS and HTTP/2 bytes: the same JA4 (`t13d1517h2_8daaf6152771_cb7bf5808d99`), sorted JA3 and Akamai fingerprint, and the same header order, with `Mobile Safari/537.36` and `(Linux; Android 10; K)` in the user agent, `sec-ch-ua-mobile: ?1` and `sec-ch-ua-platform: "Android"`. Those captures came from a navigation another app opens (`sec-fetch-site: cross-site`, no `sec-fetch-user`), not one typed into the address bar, which a profile's golden test needs. `xtask/android_capture.sh` types it, on a device where Chromium runs at full speed.

## Firefox

`firefox/` holds Firefox 160 through 162 on Linux, the newest three releases, one file per major, each made by `cargo xtask profiles firefox 160..=162` from the last point release of that major in Mozilla's archive at [ftp.mozilla.org](https://ftp.mozilla.org/pub/firefox/releases/). `firefox/162.json` is the base the others derive from: its HPACK policy, dependency rule and header slots come from Firefox's `Http2Compression.cpp` and `Http2Session.cpp`, checked against every field the captures sent. It took over from the hand-made 153 base in 0.2.0, once `twinr-capture profile` made 160, 161 and 162 from their captures identically from either base. `cargo xtask profiles firefox` still captures any Firefox from 115 on.

Real Firefox 162, driven to [tls.peet.ws](https://tls.peet.ws/api/all) through geckodriver, reports the JA4, peetprint, Akamai HTTP/2 fingerprint and header order twinr's profiles send there; the ignored live test compares each profile with its capture.

Firefox sends no client hints, so the profiles hold none and a session sends no `sec-ch-ua` header, whatever a server asks for in `Accept-CH` or `Critical-CH`. Its `ClientHello` keeps one extension order and sends no GREASE, and it starts its first request on stream 3 with no PRIORITY frames. Firefox runs headless for the capture, which sends the same bytes as a window does.

Firefox runs on Windows and macOS through the same `capture` workflow, with `browser: firefox`; until it has run there, Firefox has Linux values only.

## Capturing a release

The [`capture`](../../../.github/workflows/capture.yml) workflow captures Chrome for Testing or Firefox itself on `ubuntu-latest`, `windows-latest` and `macos-latest` (Apple silicon). Run it from the Actions tab, or:

```sh
gh workflow run capture.yml -f majors=159,160
gh workflow run capture.yml -f browser=firefox -f majors=161,162
```

On each runner `cargo xtask capture [firefox] <major> <directory>` downloads that major's build (for Chrome, the last Chrome for Testing build; for Firefox, the build `cargo xtask profiles firefox` picks), starts `twinr-capture --client-hints` and points the browser at it headless. The server answers with `Accept-CH` and `Critical-CH` naming every high-entropy hint, so Chrome repeats the navigation with its platform version, architecture and bitness. It then captures again headful (under Xvfb on Linux) to compare. A landing job collects the captures and runs `cargo xtask land [firefox] <major> <directory>`, which writes:

- `<browser>/<major>.json` and `<major>.capture.json` from the Linux captures, as `cargo xtask profiles` does;
- `<browser>/<major>.<os>.json` and `<major>.<os>.capture.json` for Windows and macOS, with `twinr-capture os-values`. It reads every placeholder in the Linux profile from that OS's captures, then makes a profile from them and refuses the OS unless the result equals the Linux profile, so the release differs there only in those values. A golden test then sends each OS persona through twinr and compares it with that OS's capture byte for byte, HPACK included.

It prints whether headful sent the same as headless on each OS, runs the golden tests and opens a pull request with the files. A pull request opened with the workflow's token starts no other workflow: close and reopen it to run CI. The repository must allow GitHub Actions to create pull requests (Settings, Actions, General).

[`release-watch`](../../../.github/workflows/release-watch.yml) runs daily. When Chrome for Testing's stable major has no profile and no open capture pull request, it runs `capture` for it, and opens an issue if that fails.

## The patched BoringSSL

Every profile sends its browser's `ClientHello` with no accepted gaps. Two things older releases did are gone from BoringSSL 5.6.1, so twinr builds it with [one small patch](../../twinr-tls/boringssl/legacy-chrome-client-hello.patch) that brings them back as per-connection switches the profile turns on: the `padding` extension that fills a short `ClientHello` to 512 bytes (Chrome 100 to 123), and `signature_algorithms` without a leading GREASE value (Chrome 100 to 151). Chrome 119 to 123 also send an ECH GREASE payload of random length, so they pad only on the connections where it leaves the `ClientHello` short, and their JA4 counts one extension more on those, for the browser as for twinr. No bundled profile turns either switch on since 0.2.0; the patch stays so `cargo xtask profiles` can still capture those releases.

Firefox's `ClientHello` needs more that BoringSSL lacks, which [three more patches](../../twinr-tls/boringssl/) add: a fixed extension order, NSS's FFDHE groups in `supported_groups` (offered, never negotiated: with no DHE suite offered, only a `HelloRetryRequest` could pick one), `delegated_credentials` with the credential a server sends checked as RFC 9345 asks, `record_size_limit`, and NSS's ECH GREASE, a payload of fixed length under either AEAD. Certificates compressed with zstd decompress too.

## Why twinr keeps its own HTTP/2 and BoringSSL

Both were tried against the golden captures in 0.2.0, with the request's header names and values taken from each capture, so that only the library differed.

- [`http2`](https://crates.io/crates/http2) 0.5.20 (wreq's fork of `h2`), configured from each profile's SETTINGS order, pseudo-header order, stream dependency, PRIORITY frames and first stream ID, sent different bytes for Chrome 159, Firefox 162 and Safari 27. It acknowledges the server's SETTINGS before sending the connection `WINDOW_UPDATE`, where all three browsers send the `WINDOW_UPDATE` first. It Huffman-encodes every string, where Chrome sends `sec-ch-ua-mobile: ?0` as a raw literal because Huffman is not shorter. It indexes `:path: /` from the static table, where Firefox sends it as a literal without indexing. Its HPACK and window-update policy are not configurable, so `twinr-h2` stays.
- [`boring2`](https://crates.io/crates/boring2) 4.15.15 builds a BoringSSL (44b3df6) without trust anchor IDs, so it cannot send the `trust_anchors` extension of Chrome 155 to 159 and Opera 142, and it cannot shape Firefox 160 to 162's ECH GREASE to NSS's fixed 240-byte payload. `TlsConnector::new` would refuse those profiles with a `Gap`, so the patched `boring-sys` stays, built with the `cc` crate.
