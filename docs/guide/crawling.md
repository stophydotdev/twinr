# Crawling a site, in Rust

`twinr::crawl` follows the links of a site for you. Turn the feature on:

```bash
cargo add twinr --features crawl
```

```rust,no_run
use twinr::Session;
use twinr::crawl::Scope;

async fn crawl(session: &Session) -> Result<(), twinr::Error> {
    let mut crawl = session
        .crawl("https://quotes.toscrape.com")
        .scope(Scope::Host)
        .max_pages(50)
        .build()?;
    while let Some(page) = crawl.next().await {
        match page {
            Ok(page) => println!("{} {:?}", page.response.url, page.response.verdict()),
            Err(error) => println!("{error}"),
        }
    }
    println!("{:?}", crawl.stats());
    Ok(())
}
```

An error is one page that failed. The crawl goes on.

Python and Node.js have no crawler.

## Settings

| Setting | What it does | Without it |
|---|---|---|
| `scope` | `Scope::Site` is the domain with its subdomains, `Scope::Host` one host, `Scope::Prefix` every address that starts with yours | `Scope::Site` |
| `max_pages` | The most pages to fetch, failed ones and redirects included | 10,000 |
| `max_depth` | How many links away from the start to go | 16 |
| `concurrency` | How many requests at once, over all hosts | 8 |
| `robots` | Whether to obey `robots.txt` | `Robots::Respect` |
| `agent` | Your name in `robots.txt`, such as `shopbot` | only the rules for everyone |
| `sitemaps` | Whether to read the site's sitemaps too | `false` |
| `seed` | One more address to start from | |

## What it does for you

- **It is polite.** At most 4 requests at once go to one host, and one at a time if `robots.txt` sets a `Crawl-delay`. It waits as long as a throttle says.
- **It skips copies.** A page with the same visible text as an earlier one is counted and left out.
- **It stops at walls.** A blocked page comes back like any other, and `verdict()` names the wall. Its links are not followed, and it is not tried again.

It does not run JavaScript, so it finds only the links in the HTML. Turn on `sitemaps` for a site that builds its links with a script.

## Stop, and go on later

```rust,no_run
use twinr::Session;
use twinr::crawl::Crawl;

async fn pause(session: &Session, crawl: Crawl) -> Result<Crawl, twinr::Error> {
    crawl.save("quotes.crawl").await?;
    drop(crawl);
    Crawl::resume(session, "quotes.crawl").await
}
```

The file holds the settings, the queue and what the crawl has seen. A crash while saving leaves the old file whole. It does not hold cookies: [save those](cookies.md#save-them-and-start-from-them) yourself.
