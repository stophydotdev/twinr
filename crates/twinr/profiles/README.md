# Profiles

One folder per browser, one JSON file per major release. Each profile is checked one of two ways:

- **Byte-captured**: `<major>.capture.json` and its siblings hold the bytes the real browser sent to `twinr-capture`, and a golden test compares twinr's bytes with them.
- **Checked against a third-party capture**: `third-party.<os>.json` holds what [leyline-http](https://github.com/manaforged/leyline-http)'s tls.peet.ws captures show (JA4, Akamai HTTP/2 fingerprint, user agent, `sec-ch-ua-platform` and header order), and a test compares those fields, not bytes.

 `<major>.json` is the profile with each operating system's values as placeholders, `os.json` holds the values every version shares, `<major>.<os>.json` the values of an OS that are recorded for each release, and `<major>.capture.json` the real browser's bytes the golden tests compare twinr with, with `.http1` and `.plain` captures of its HTTP/1.1 navigations beside it, and a `.resumed` one of the ClientHello that resumed TLS. `chrome/159.https-proxy.capture.json` holds the HTTP/2 connection Chrome for Testing 159.0.8154.112 opened to an `https://` proxy, without its ClientHello: a policy on that machine turns ECH off, and the hello was the one that browser also sent a site. A profile resumes, by `"resumption": true`, only where that capture exists.

## Chrome
`chrome/` holds Chrome 155 through 159, the newest five releases, one file per major release, each made by `cargo xtask profiles 155..=159` from the release's own build: the last Google Chrome of each major in Google's Linux repository. 159 is 159.0.8154.112. Older releases were dropped in 0.2.0; `cargo xtask profiles` still captures Chrome from 100 on, before 113 from a Chromium snapshot, which does not name itself `Google Chrome`. Every profile has the real browser's golden capture beside it, and a golden test sends each profile through twinr and compares the bytes. They are recorded from Google Chrome itself because Chrome for Testing leaves `Google Chrome` out of `sec-ch-ua`, and adding it by hand would be a guess: its place in the list changes with each major. Every profile is bundled into the crate.

Each Chrome profile's `subresources` holds how that Chrome's pages send a `fetch()` and classic scripts: header orders, defaults and HTTP/2 weights. `cargo xtask subresources 155..=159` serves a page that makes each request over HTTP/2, HTTP/1.1 and plain HTTP, with and without client hints asked for, and writes the bytes to `<major>.<mode>.subresources.json`, which a golden test replays through a `Tab`. Making a profile again with `cargo xtask profiles` drops `subresources`, so run `cargo xtask subresources` after it. No other browser has them yet, and a page request from one fails with `Error::NoSubresources`.

Each version runs only on the operating systems it was captured on:

| `Os` | Versions | OS values from |
|---|---|---|
| `Linux` | 155 to 159 | `chrome/os.json`, the Linux builds above |
| `Windows` | 155 to 159 | `chrome/<major>.windows.json`, from Google Chrome on Windows |
| `MacOs` | 155 to 159 | `chrome/<major>.macos.json`, from Google Chrome on macOS |

`Browser::versions_for(os)` lists them. Asking for any other version on an OS fails with `Error::NoProfile` naming the range there; leaving out the version picks the newest captured on that OS. Nothing falls back to another OS's values.

The Windows and macOS values are read from Google Chrome itself on GitHub's `windows-latest` and `macos-latest` (Apple silicon) machines, as [CAPTURING.md](CAPTURING.md) describes, high-entropy client hints included. Each release there sends the same bytes as on Linux but for those values and its patch version, which `full_version` in `<major>.<os>.json` names; landing one that differs otherwise fails, and a golden test compares every one byte for byte. `sec-ch-ua-platform-version` is that machine's: `19.0.0`, which Windows 11 24H2 and Windows Server 2025 both send, and `26.7.3` on macOS. `sec-ch-ua-arch` is `x86` on Windows and `arm` on macOS. To send another machine's values, change `headers.client_hints` in the persona.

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

## More

- [CAPTURING.md](CAPTURING.md): how a release is captured on Linux, Windows and macOS, and the daily release watch.
- [BORINGSSL.md](BORINGSSL.md): the BoringSSL patches the profiles need, and why twinr keeps its own HTTP/2 and BoringSSL.
