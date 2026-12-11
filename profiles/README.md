# Profiles

One folder per browser, one JSON file per major release. `<major>.json` is the profile with each operating system's values as placeholders, `os.json` holds the values every version shares, `<major>.<os>.json` the values of an OS only some versions were captured on, and `<major>.capture.json` the real browser's bytes the golden tests compare twinr with, with `.http1` and `.plain` captures of its HTTP/1.1 navigations beside it.

## Chrome
`chrome/` holds Chrome 100 through 159, one file per major release, each made by `cargo xtask profiles 100..=159` from the release's own build: Chromium snapshots at each branch point for 100 to 112, the last Chrome for Testing build of each major from 113, and Debian's Chromium 156.0.8078.129 for 156. Every profile has the real browser's golden capture beside it, and a golden test sends each profile through twinr and compares the bytes.

Those builds brand themselves `Chromium` in `sec-ch-ua`, as Chrome for Testing does, and the profiles keep what they sent. Every profile is bundled into the crate.

Each version runs only on the operating systems it was captured on:

| `Os` | Versions | OS values from |
|---|---|---|
| `Linux` | 100 to 159 | `chrome/os.json`, the Linux builds above |
| `Windows` | 145 to 157 | `chrome/<major>.windows.json`, from Google Chrome on Windows |
| `MacOs` | 145 to 158 | `chrome/<major>.macos.json`, from Google Chrome on macOS |

`Browser::versions_for(os)` lists them. Asking for any other version on an OS fails with `Error::NoProfile` naming the range there; leaving out the version picks the newest captured on that OS. Nothing falls back to another OS's values.

The Windows and macOS values come from [leyline-http](https://github.com/manaforged/leyline-http)'s raw [tls.peet.ws](https://tls.peet.ws/api/all) captures of each release. For each one a test checks that JA4, the sorted JA3, the Akamai HTTP/2 fingerprint and the order of request headers match the Linux capture of the same major, so only the user agent's platform token and `sec-ch-ua-platform` differ. Those captures carry no high-entropy client hints. Where the captured user agent settles one, twinr sends it: `sec-ch-ua-arch: "x86"` and `sec-ch-ua-bitness: "64"` on Windows (`Win64; x64`), and `sec-ch-ua-bitness: "64"` on macOS. The rest stay out when a server asks for them with `Accept-CH`, rather than sending a guess: `sec-ch-ua-platform-version` on both, because it differs from machine to machine, and `sec-ch-ua-arch` on macOS, because Chrome reports `Intel Mac OS X` on Apple silicon too. Our own captures, below, fill them as each release is captured.

## Firefox

`firefox/` holds Firefox 115 through 162 on Linux, one file per major, each made by `cargo xtask profiles firefox 115..=152` and `154..=162` (153 is the base, made by hand) from the newest build of that major in Mozilla's archive at [ftp.mozilla.org](https://ftp.mozilla.org/pub/firefox/releases/): the newest ESR build for a major that had one (115.47.0esr, 128.14.0esr, 140.17.0esr, 153.9.0esr), the build people on that major run, and the last point release for every other major. 115 is the oldest Firefox Mozilla still ships, as ESR 115, and every major since has a build in the archive, so the range is reproducible; a later ESR build of an ESR major would be picked instead on a fresh run. `firefox/153.json` is the base the others derive from: its HPACK policy, dependency rule and header slots come from Firefox's `Http2Compression.cpp` and `Http2Session.cpp`, checked against every field the captures sent.

Real Firefox 153 and 162, driven to [tls.peet.ws](https://tls.peet.ws/api/all) through geckodriver, report the JA4, peetprint, Akamai HTTP/2 fingerprint and header order twinr's profiles send there; the ignored live test compares all 48 profiles with their captures.

Firefox sends no client hints, so the profiles hold none and a session sends no `sec-ch-ua` header, whatever a server asks for in `Accept-CH` or `Critical-CH`. Its `ClientHello` keeps one extension order and sends no GREASE; 115 to 127 send PRIORITY frames for their idle streams and depend each request on stream 13, and 128 on start their first request on stream 3 with no PRIORITY frames. Firefox runs headless for the capture, which sends the same bytes as a window does.

Firefox runs on Windows and macOS through the same `capture` workflow, with `browser: firefox`; until it has run there, Firefox has Linux values only.

## Capturing a release

The [`capture`](../.github/workflows/capture.yml) workflow captures Chrome for Testing or Firefox itself on `ubuntu-latest`, `windows-latest` and `macos-latest` (Apple silicon). Run it from the Actions tab, or:

```sh
gh workflow run capture.yml -f majors=159,160
gh workflow run capture.yml -f browser=firefox -f majors=161,162
```

On each runner `cargo xtask capture [firefox] <major> <directory>` downloads that major's build (for Chrome, the last Chrome for Testing build; for Firefox, the build `cargo xtask profiles firefox` picks), starts `twinr-capture --client-hints` and points the browser at it headless. The server answers with `Accept-CH` and `Critical-CH` naming every high-entropy hint, so Chrome repeats the navigation with its platform version, architecture and bitness. It then captures again headful (under Xvfb on Linux) to compare. A landing job collects the captures and runs `cargo xtask land [firefox] <major> <directory>`, which writes:

- `<browser>/<major>.json` and `<major>.capture.json` from the Linux captures, as `cargo xtask profiles` does;
- `<browser>/<major>.<os>.json` and `<major>.<os>.capture.json` for Windows and macOS, with `twinr-capture os-values`. It reads every placeholder in the Linux profile from that OS's captures, then makes a profile from them and refuses the OS unless the result equals the Linux profile, so the release differs there only in those values. A golden test then sends each OS persona through twinr and compares it with that OS's capture byte for byte, HPACK included.

It prints whether headful sent the same as headless on each OS, runs the golden tests and opens a pull request with the files. A pull request opened with the workflow's token starts no other workflow: close and reopen it to run CI. The repository must allow GitHub Actions to create pull requests (Settings, Actions, General).

[`release-watch`](../.github/workflows/release-watch.yml) runs daily. When Chrome for Testing's stable major has no profile and no open capture pull request, it runs `capture` for it, and opens an issue if that fails.

## The patched BoringSSL

Every profile sends its browser's `ClientHello` with no accepted gaps. Two things older releases did are gone from BoringSSL 5.6.1, so twinr builds it with [one small patch](../crates/tls/boringssl/legacy-chrome-client-hello.patch) that brings them back as per-connection switches the profile turns on: the `padding` extension that fills a short `ClientHello` to 512 bytes (Chrome 100 to 123), and `signature_algorithms` without a leading GREASE value (Chrome 100 to 151). Chrome 119 to 123 also send an ECH GREASE payload of random length, so they pad only on the connections where it leaves the `ClientHello` short, and their JA4 counts one extension more on those, for the browser as for twinr.

Firefox's `ClientHello` needs more that BoringSSL lacks, which [three more patches](../crates/tls/boringssl/) add: a fixed extension order, NSS's FFDHE groups in `supported_groups` (offered, never negotiated: with no DHE suite offered, only a `HelloRetryRequest` could pick one), `delegated_credentials` with the credential a server sends checked as RFC 9345 asks, `record_size_limit`, and NSS's ECH GREASE, a payload of fixed length under either AEAD. Certificates compressed with zstd decompress too.
