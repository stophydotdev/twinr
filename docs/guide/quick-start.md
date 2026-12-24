# Quick start

Install the package, make a session, and read a page.

## Install

| | Command | Needs |
|---|---|---|
| Python | `pip install twinr` | Python 3.10 or later, on Linux or macOS |
| Node.js | `npm install @stophy/twinr` | Node.js 20 or later, on Linux, macOS or Windows |
| Rust | `cargo add twinr` and `cargo add tokio --features macros,rt-multi-thread` | Rust 1.100 or later, a C++ compiler and libclang |

Python and Node.js download a compiled engine. Rust [compiles it](servers.md#building-from-source), which takes a few minutes the first time.

## Read a page

Python:

```python
from twinr.blocking import Session

session = Session(browser="chrome", os="linux")
page = session.get("https://quotes.toscrape.com")
print(page.status, page.verdict)
print(page.text)
```

Node.js:

```js
import { Session } from "@stophy/twinr";

const session = new Session({ browser: "chrome", os: "linux" });
const page = await session.get("https://quotes.toscrape.com");
console.log(page.status, page.verdict.kind);
console.log(page.text());
```

Rust:

```rust,no_run
use twinr::{Browser, Os, Session};

#[tokio::main]
async fn main() -> Result<(), twinr::Error> {
    let session = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .build()?;
    let page = session.get("https://quotes.toscrape.com").send().await?;
    println!("{} {:?}", page.status, page.verdict());
    println!("{}", page.text());
    Ok(())
}
```

## A session is one browser

A `Session` is one person's browser for its whole life: its fingerprint, cookies, connections, proxy and language.

- **Keep it** while you act as the same visitor. Its connections stay open, so the second request is faster.
- **Make a new one** to try again after a block, usually with another proxy. twinr never changes a session's identity by itself.

## Two sessions in Python

`twinr.Session` is for `asyncio`, and `twinr.blocking.Session` is for scripts and notebooks. They take the same arguments, and each works with `with` or `async with`:

```python
import asyncio
import twinr

async def main():
    async with twinr.Session(browser="chrome", os="linux") as session:
        page = await session.get("https://quotes.toscrape.com")
        print(page.status)

asyncio.run(main())
```

In the other pages of this guide, examples use the `session` from above. Python uses the blocking one.

Next: [Knowing when a site blocked you](verdicts.md).
