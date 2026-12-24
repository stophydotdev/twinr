# Cookies and logins

A session keeps the cookies it gets and sends them back, as a browser does. No other session sees them.

Saved cookies are a login. Keep them as private as a password.

## Save them and start from them

```python
import json
from pathlib import Path

Path("cookies.json").write_text(json.dumps(session.export_cookies()))

later = Session(browser="chrome", os="linux")
later.import_cookies(json.loads(Path("cookies.json").read_text()))
```

```js
import { readFile, writeFile } from "node:fs/promises";

await writeFile("cookies.json", JSON.stringify(session.exportCookies()));

const later = new Session({ browser: "chrome", os: "linux" });
later.importCookies(JSON.parse(await readFile("cookies.json", "utf8")));
```

In Rust, `Cookie` works with serde. With `serde_json`:

```rust,no_run
use twinr::{Cookie, Session};

fn restore(session: &Session, saved: &str) -> Result<(), Box<dyn std::error::Error>> {
    let cookies: Vec<Cookie> = serde_json::from_str(saved)?;
    session.import_cookies(cookies)?;
    Ok(())
}

fn save(session: &Session) -> Result<String, serde_json::Error> {
    serde_json::to_string(&session.export_cookies())
}
```

Start the later session with the same browser and system, and from the same country. A login that changes browser looks stolen.

A cookie marked `Partitioned` belongs to the page it was set under, as in Chrome. It is saved with its `partitionKey`, and goes back only under that page.

## Take over from a real browser

Some walls run a script before they let you in. Pass such a wall in a real browser, then go on with twinr, which is much cheaper for each page.

The cookie a wall gives you works only for the browser that earned it. So build the session from that browser's own user agent, and use the same proxy. twinr takes cookies in the format Playwright, stophwright and Chrome's DevTools give them:

```python
def take_over(page):
    session = Session(user_agent=page.evaluate("navigator.userAgent"))
    session.import_cookies(page.context.cookies())
    return session
```

```js
async function takeOver(page) {
  const session = new Session({ userAgent: await page.evaluate(() => navigator.userAgent) });
  session.importCookies(await page.context().cookies());
  return session;
}
```

```rust,no_run
use twinr::{Cookie, Session};

fn take_over(user_agent: &str, cookies: Vec<Cookie>) -> Result<Session, twinr::Error> {
    let session = Session::builder().user_agent(user_agent).build()?;
    session.import_cookies(cookies)?;
    Ok(session)
}
```

The browser must be one that twinr [has](browsers.md#what-there-is), in that version and on that system. Otherwise the session is refused, as it would look like another browser than the one that earned the cookies:

| The error | Why |
|---|---|
| `NoProfile` | twinr has the browser, but not this version on this system. The error names the versions it has |
| `UserAgent`, reason `derived` | A browser built on Chrome that twinr does not have. A headless Playwright calls itself `HeadlessChrome`, so it ends here. [stophwright](https://github.com/stophydotdev/stophwright) does not |
| `UserAgent`, reason `mobile` | A phone, other than an iPhone with Safari 27 |
| `UserAgent`, any other reason | `unknown-browser`, `unknown-os`, `differs` or `hints`. The message says what does not fit |

In Node.js the errors are `NoProfileError` and `UserAgentError`.

Brave sends Chrome's user agent, so twinr takes it for Chrome. To get Brave, pass its `sec-ch-ua` header too, in `user_agent_hints`, `userAgentHints` or `.user_agent_hint(..)`.

## Many logins over the same connections, in Rust

`session.fork()` is a session with no cookies of its own yet. It shares the connections, proxy and limits of the first, but neither sees the other's cookies.

## Read and write cookies as a page's script, in Rust

If you run a page's JavaScript yourself, give it `document.cookie` through the `Tab` that has the page open:

```rust,no_run
use twinr::Session;

async fn scripted(session: &Session) -> Result<(), twinr::Error> {
    let tab = session.tab();
    tab.open("https://example.com/").await?;
    println!("{}", tab.cookie()?);
    tab.set_cookie("theme=dark; Path=/; Max-Age=3600")?;
    tab.set_cookie("theme=; Path=/; Max-Age=0")?;
    Ok(())
}
```

- `cookie()` leaves out `HttpOnly` cookies, and any that belong to another domain or path.
- `set_cookie(..)` sets one cookie, which the next requests carry. An expired one deletes the cookie with the same name, domain and path.
- As in a browser, a cookie the page may not set is ignored without an error. A script cannot set, replace or delete an `HttpOnly` cookie.
- In a `tab.frame()?` of another site's page, both see only `SameSite=None` cookies.
