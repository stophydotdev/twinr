# Knowing when a site blocked you

A blocked page often answers with a normal status. Look at the verdict first:

```python
from twinr import Hollow, Ok, Refused, Throttled, Walled

page = session.get("https://quotes.toscrape.com")
match page.verdict:
    case Ok():
        print(page.text)
    case Walled(vendor=vendor, signal=signal):
        print("blocked by", vendor, signal)
    case Throttled(retry_after=seconds):
        print("too fast, wait", seconds)
    case Refused() | Hollow():
        print("no page", page.status)
```

```js
const page = await session.get("https://quotes.toscrape.com");
switch (page.verdict.kind) {
  case "ok":
    console.log(page.text());
    break;
  case "walled":
    console.log("blocked by", page.verdict.vendor, page.verdict.signal);
    break;
  case "throttled":
    console.log("too fast, wait", page.verdict.retryAfter);
    break;
  default: // "refused" or "hollow"
    console.log("no page", page.status);
}
```

```rust,no_run
use twinr::{Session, Verdict};

async fn read(session: &Session) -> Result<(), twinr::Error> {
    let page = session.get("https://quotes.toscrape.com").send().await?;
    match page.verdict() {
        Verdict::Ok => println!("{}", page.text()),
        Verdict::Walled { vendor, signal } => println!("blocked by {vendor:?}: {signal}"),
        Verdict::Throttled { retry_after } => println!("too fast, wait {retry_after:?}"),
        Verdict::Refused | Verdict::Hollow => println!("no page: {}", page.status),
    }
    Ok(())
}
```

In Rust, `verdict()` reads up to the first 256 KiB of the body each time you call it, so keep the answer. `page.is_success()` is true for a 2xx whose verdict is `Ok`, and `page.retry_after()` is the wait a `Retry-After` header asks for.

A block is a response, not an error. `get` fails only when [no response came](errors.md).

## What to do

| Verdict | When | What to do |
|---|---|---|
| `Ok` | No sign of a block | Check the status: a 404 or 500 is `Ok` too |
| `Walled` | A bot wall answered | Make a new session with another proxy. If the wall runs a script, [pass it in a browser](cookies.md#take-over-from-a-real-browser) and go on from there |
| `Throttled` | A 429, or a 503 that says when to come back | Wait as long as it says, and send less at once. A [limiter](many-requests.md#hold-every-site-to-its-limit) does both |
| `Refused` | A 403, 418 or 999 from no wall we know | As for `Walled`. It may also be a page nobody may open |
| `Hollow` | A small page that shows nothing | It needs JavaScript. Look for [the JSON behind it](requests.md#read-the-data-behind-a-page), or use a browser |

twinr only tells you. It never retries a block, changes the proxy or starts a browser.

`Ok` cannot promise that the content you want is there. A page may show its menu and load the rest with JavaScript. Check for something only the full page has.

## The walls it names

Cloudflare, Akamai, DataDome, HUMAN, Kasada, Imperva, AWS WAF, Fastly, Vercel, Sucuri, Anubis, SiteGround, Hostinger, SafeLine, and the captcha or JavaScript pages of Amazon, Google and Alibaba. Any other wall it recognizes is `other`.

`signal` is the name of the rule that matched. It is stable enough to log and to count by.

The names are lowercase, such as `cloudflare`. AWS WAF is `aws_waf` in Python and `aws-waf` in Node.js.

## Judge a response from another client, in Rust

`verdict` works on any response, whoever fetched it:

```rust,no_run
use twinr::{Field, Verdict, verdict};

fn is_blocked(status: u16, headers: &[Field], body: &[u8]) -> bool {
    !matches!(verdict(status, headers, body), Verdict::Ok)
}
```

Give it the body after decompression.
