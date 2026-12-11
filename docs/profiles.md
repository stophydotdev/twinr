# Profiles

`profiles/chrome/` holds Chrome 100 through 159, one file per major release, each made by `cargo xtask profiles 100..=159` from the release's own build: Chromium snapshots at each branch point for 100 to 112, the last Chrome for Testing build of each major from 113, and Debian's Chromium 156.0.8078.129 for 156. Every profile has the real browser's golden capture beside it, and a golden test sends each profile through twinr and compares the bytes.

Those builds brand themselves `Chromium` in `sec-ch-ua`, as Chrome for Testing does, and the profiles keep what they sent. Every profile is bundled into the crate.

Each version runs only on the operating systems it was captured on:

| `Os` | Versions | OS values from |
|---|---|---|
| `Linux` | 100 to 159 | `chrome/os.json`, the Linux builds above |
| `Windows` | 145 to 157 | `chrome/<major>.windows.json`, from Google Chrome on Windows |
| `MacOs` | 145 to 158 | `chrome/<major>.macos.json`, from Google Chrome on macOS |

`Browser::versions_for(os)` lists them. Asking for any other version on an OS fails with `Error::NoProfile` naming the range there; leaving out the version picks the newest captured on that OS. Nothing falls back to another OS's values.

The Windows and macOS values come from [leyline-http](https://github.com/manaforged/leyline-http)'s raw [tls.peet.ws](https://tls.peet.ws/api/all) captures of each release. For each one a test checks that JA4, the sorted JA3, the Akamai HTTP/2 fingerprint and the order of request headers match the Linux capture of the same major, so only the user agent's platform token and `sec-ch-ua-platform` differ. Those captures carry no high-entropy client hints. Where the captured user agent settles one, twinr sends it: `sec-ch-ua-arch: "x86"` and `sec-ch-ua-bitness: "64"` on Windows (`Win64; x64`), and `sec-ch-ua-bitness: "64"` on macOS. The rest stay out when a server asks for them with `Accept-CH`, rather than sending a guess: `sec-ch-ua-platform-version` on both, because it differs from machine to machine, and `sec-ch-ua-arch` on macOS, because Chrome reports `Intel Mac OS X` on Apple silicon too. Our own captures, described in [capturing.md](capturing.md), fill them as each release is captured.


Every profile sends its browser's `ClientHello` with no accepted gaps. Two things older releases did are gone from BoringSSL 5.6.1, so twinr builds it with [one small patch](../tls/boringssl/legacy-chrome-client-hello.patch) that brings them back as per-connection switches the profile turns on: the `padding` extension that fills a short `ClientHello` to 512 bytes (Chrome 100 to 123), and `signature_algorithms` without a leading GREASE value (Chrome 100 to 151). Chrome 119 to 123 also send an ECH GREASE payload of random length, so they pad only on the connections where it leaves the `ClientHello` short, and their JA4 counts one extension more on those, for the browser as for twinr.
