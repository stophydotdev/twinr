# Choosing the browser

Name a browser and the system it runs on:

```python
Session(browser="firefox", os="linux")
```

```js
new Session({ browser: "firefox", os: "linux" });
```

```rust,no_run
use twinr::{Browser, Os, Session};

fn firefox() -> Result<Session, twinr::Error> {
    Session::builder().browser(Browser::Firefox).os(Os::Linux).build()
}
```

The system is the one the site sees. It does not have to be the one your program runs on.

## What there is

| Browser | Linux | Windows | macOS | iOS |
|---|---|---|---|---|
| `chrome` | 155 to 159 | 155 to 157 | 155 to 158 | |
| `edge` | 159 | | | |
| `brave` | 159 | | | |
| `opera` | 142 | | | |
| `firefox` | 160 to 162 | | | |
| `safari` | | | 27 | |
| `safari-ios` | | | | 27 |

You get the newest version for the system unless you set `version`. Asking for one that is not here fails and says which there are. twinr never sends another version or system in its place.

In Rust, `Browser::versions_for(os)` lists them.

**Which one to pick?** Chrome, unless you have a reason: most visitors use it, and it has the most versions here. If one browser is blocked on a site, try another.

## Where the bytes come from

- **Linux, and Safari on macOS:** recorded from the real browser. A test compares every byte twinr sends with the recording.
- **Chrome on Windows and macOS, and Safari on iOS:** checked against someone else's recordings, which hold the TLS and HTTP/2 fingerprints and the header order, not every byte.

[Browser profiles](../../crates/twinr/profiles/README.md) has the details.

## Language

A browser says which language its user reads. Set `locale`, and `accept-language` follows:

```python
Session(browser="chrome", os="linux", locale="de-DE")
```

```js
new Session({ browser: "chrome", os: "linux", locale: "de-DE" });
```

```rust,no_run
use twinr::{Browser, Os, Session};

fn german() -> Result<Session, twinr::Error> {
    Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .locale("de-DE")
        .build()
}
```

Match it to your [proxy's](proxies.md) country. One request can ask in another language: pass `locale` to `get` or `request`, or call `.locale(..)` in Rust.

## Do not set the user agent

The session sends the right `user-agent`, `accept-language`, `priority` and `sec-ch-ua` headers. A different value would contradict the TLS handshake, so twinr refuses it with a `Conflict` error.

To be the browser that a user agent belongs to, give it to the session instead: [Take over from a real browser](cookies.md#take-over-from-a-real-browser).
