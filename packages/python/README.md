# twinr for Python

An HTTP client whose TLS handshake, HTTP/2 frames and headers match a real browser byte for byte, over twinr's Rust core.

```python
from twinr import Session, Walled, Throttled

async with Session(browser="chrome", os="linux", version=159, locale="de-DE") as session:
    page = await session.get("https://example.com")
    match page.verdict:
        case Walled(vendor=vendor): ...
        case Throttled(retry_after=seconds): ...
```

`twinr.blocking.Session` takes the same arguments and returns the response directly. See the [repository](https://github.com/stophydotdev/twinr) for what twinr matches and what it does not.

Build it with `cargo xtask boringssl` at the repository root, then `maturin develop` here. Linux and macOS only for now.
