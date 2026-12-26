# Capturing a release

The [`capture`](../../../.github/workflows/capture.yml) workflow captures Google Chrome or Firefox itself on `ubuntu-latest`, `windows-latest` and `macos-latest` (Apple silicon). Run it from the Actions tab, or:

```sh
gh workflow run capture.yml -f majors=159,160
gh workflow run capture.yml -f browser=firefox -f majors=161,162
```

On each runner `cargo xtask capture [firefox] <major> <directory>` downloads that major's build (for Chrome, the last stable Google Chrome of that major, from Google's Linux repository or, on Windows and macOS, from the service Chrome's own updater asks; for Firefox, the build `cargo xtask profiles firefox` picks), starts `twinr-capture --client-hints` and points the browser at it headless. The server answers with `Accept-CH` and `Critical-CH` naming every high-entropy hint, so Chrome repeats the navigation with its platform version, architecture and bitness. It makes a third run with `--resume`, whose server issues session tickets, and Chrome's second navigation there resumes TLS. It then captures again headful (under Xvfb on Linux) to compare. A landing job collects the captures and runs `cargo xtask land [firefox] <major> <directory>`, which writes:

- `<browser>/<major>.json` and `<major>.capture.json` from the Linux captures, as `cargo xtask profiles` does, and `<major>.resumed.capture.json`, the ClientHello that resumed. Only a profile captured resuming has `"resumption": true`;
- `<browser>/<major>.<os>.json` and `<major>.<os>.capture.json` for Windows and macOS, with `twinr-capture os-values`. It reads every placeholder in the Linux profile from that OS's captures, then makes a profile from them and refuses the OS unless the result equals the Linux profile, so the release differs there only in those values and its patch version. A golden test then sends each OS persona through twinr and compares it with that OS's capture byte for byte, HPACK included.

It prints whether headful sent the same as headless on each OS, runs the golden tests and opens a pull request with the files. A pull request opened with the workflow's token starts no other workflow: close and reopen it to run CI. The repository must allow GitHub Actions to create pull requests (Settings, Actions, General).

[`release-watch`](../../../.github/workflows/release-watch.yml) runs daily. When Chrome's stable major on Linux has no profile and no open capture pull request, it runs `capture` for it, and opens an issue if that fails.

## WebSockets

`<major>.websocket.capture.json` and `<major>.websocket-plain.capture.json` hold the handshake over TLS and over plain `http`, and the frames sent after it. The workflow does not record them yet. Start `twinr-capture --http1 --browser "$(chrome --version)"`, open `https://localhost:<port>/websocket` and `http://h1.test:<port>/websocket` with the flags `xtask/src/profiles/record.rs` passes, and keep the two captures whose path is `/chat?room=1`: that handshake fills every slot. `twinr-capture profile` copies the `websocket` template from the base profile, so a new release needs the capture for the golden test to check it.

`<major>.websocket-h2.capture.json` holds the same page over HTTP/2, through a proxy, from a server that allows extended `CONNECT`. It leaves out the ClientHello and its fingerprints, which `<major>.capture.json` has. The sizes a 17,000-byte message is cut into were read from Chrome 159 and are in the test `a_large_message_is_cut_into_data_frames_where_chrome_cuts_it`.

## Changed requests

`crates/twinr/fixtures/changes/<kind>.<protocol>.txt` holds what Chromium sends when DevTools' `Fetch.continueRequest` changes a page's request: each kind, to the page's origin and to another, over HTTP/2 (`h2`), HTTP/1.1 by TLS (`http1`) and plain `http`. `a`, `b` and `c` stand for three sites. The page is on `a`, and what follows `=` is the URL it was shown. With Playwright, its Chromium and `openssl` installed, this records them again:

```sh
node xtask/changes.mjs crates/twinr/fixtures/changes
```

The test `each_change_sends_what_chromium_sends` has twinr make the same changes and compares. When the headers are changed, only their order differs: Chromium sends them as DevTools listed them, and twinr keeps the page's order, which is what a page would send.
