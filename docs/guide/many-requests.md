# Many requests at once

Start as many as you like on one session. They share one HTTP/2 connection to each site, as the tabs of a browser do.

```python
import asyncio
import twinr

async def main():
    async with twinr.Session(browser="chrome", os="linux") as session:
        urls = [f"https://quotes.toscrape.com/page/{n}/" for n in range(1, 5)]
        pages = await asyncio.gather(*(session.get(url) for url in urls))
        print([page.status for page in pages])

asyncio.run(main())
```

```js
const urls = [1, 2, 3, 4].map((n) => `https://quotes.toscrape.com/page/${n}/`);
const pages = await Promise.all(urls.map((url) => session.get(url)));
console.log(pages.map((page) => page.status));
```

```rust,no_run
use tokio::task::JoinSet;
use twinr::Session;

async fn read_all(session: &Session) {
    let mut reads = JoinSet::new();
    for number in 1..=4 {
        let session = session.clone();
        reads.spawn(async move {
            let url = format!("https://quotes.toscrape.com/page/{number}/");
            session.get(&url).send().await
        });
    }
    while let Some(Ok(read)) = reads.join_next().await {
        match read {
            Ok(page) => println!("{} {}", page.url, page.status),
            Err(error) => println!("{error}"),
        }
    }
}
```

A Rust `Session` is cheap to clone, and all its clones are the same browser.

## Hold every site to its limit

Nothing above limits how fast you go. A `Limiter` learns how many requests at once each site takes. It adds more while the site stays quick, halves them when the site throttles you or breaks, and waits as long as a `Retry-After` says. Share one between all your sessions:

```python
limiter = twinr.Limiter(max=64)
session = Session(browser="chrome", os="linux", limiter=limiter)
session.get("https://quotes.toscrape.com")
print(limiter.snapshot("quotes.toscrape.com").limit)
```

```js
import { Limiter } from "@stophy/twinr";

const limiter = new Limiter({ max: 64 });
const limited = new Session({ browser: "chrome", os: "linux", limiter });
await limited.get("https://quotes.toscrape.com");
console.log(limiter.snapshot("quotes.toscrape.com").limit);
```

```rust,no_run
use twinr::{Browser, Limiter, Os, Session};

fn limited(limiter: &Limiter) -> Result<Session, twinr::Error> {
    Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .limiter(limiter, "")
        .build()
}
```

- `max` is the most it ever allows for one site: 256 unless you set it. In Rust, use `Limiter::with_max(64)`.
- A site is a domain with its subdomains: `www.example.com` and `api.example.com` count together.
- A request waits for its turn within its own timeout. If none comes, it fails with `Overloaded`, or `OverloadedError` in Node.js.
- A bot wall does not slow it down, as going slower rarely helps there.
- It does not read the body of a 200. A wall that shows only there counts as a good answer and can raise the limit. Check the verdict, and stop sending when you see walls.

### Lanes

A site often counts requests for each address. Give each proxy its own lane, and one that is throttled does not hold back the others:

```python
session = Session(
    browser="chrome", os="linux",
    proxy="http://user:pass@de.proxy.example:8080",
    limiter=limiter, lane="de",
)
```

```js
const german = new Session({
  browser: "chrome", os: "linux",
  proxy: "http://user:pass@de.proxy.example:8080",
  limiter, lane: "de",
});
```

In Rust, the lane is the second argument of `.limiter(..)`.

## Remember what sites ask for

Some sites ask Chrome for more details about itself, and Chrome sends them from the first request of its next visit. A new session starts without that memory. Share a `HintMemory` to give it one:

```python
hints = twinr.HintMemory()
session = Session(browser="chrome", os="linux", hint_memory=hints)
```

```js
import { HintMemory } from "@stophy/twinr";

const hintMemory = new HintMemory();
const returning = new Session({ browser: "chrome", os: "linux", hintMemory });
```

In Rust, use `.hint_memory(&memory)`.

## Cap the memory, in Rust

A `BodyBudget` is one limit for the response bodies of all sessions together. A body counts as it arrives, and until you drop it:

```rust,no_run
use twinr::{BodyBudget, Browser, Os, Session};

fn budgeted(budget: &BodyBudget) -> Result<Session, twinr::Error> {
    Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .body_budget(budget)
        .build()
}
```

A body that does not fit fails with `Error::BodyBudgetExceeded`. It does not wait.

In Rust, an open session with one idle connection takes about 18 KiB, its TLS tickets included. That was measured with 100 sessions of the same browser and language (`bench/clients/twinr idle`).
