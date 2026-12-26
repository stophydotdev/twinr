# twinr guide

One page for each task. Each shows Python, Node.js and Rust where all three can do it.

| Page | What it covers |
|---|---|
| [Quick start](guide/quick-start.md) | Installing, and reading a first page |
| [Choosing the browser](guide/browsers.md) | Which browsers, versions and systems, and the language |
| [Knowing when a site blocked you](guide/verdicts.md) | The five verdicts, and what to do about each |
| [Requests and responses](guide/requests.md) | Headers, forms, JSON, text, redirects, and in Rust streams and large uploads |
| [Pages, WebSockets and the cache](guide/pages.md) | In Rust: the requests a page makes, WebSockets, Chrome's cache, and watching, blocking or changing requests |
| [Cookies and logins](guide/cookies.md) | Saving them, and taking over from a real browser |
| [Proxies](guide/proxies.md) | One per session, with its language |
| [Many requests at once](guide/many-requests.md) | Parallel requests, and a limit for each site |
| [Addresses you do not trust](guide/untrusted.md) | Private networks, redirects and large bodies |
| [Crawling a site](guide/crawling.md) | In Rust: scope, `robots.txt`, sitemaps, stopping and going on |
| [Errors](guide/errors.md) | What can fail, timeouts and retries |
| [Running on a server](guide/servers.md) | Platforms, Docker, certificates, forking |

## Reference

- [Switching](switching.md) from requests, httpx, curl_cffi or fetch: what to change, and what behaves differently
- [Benchmarks](benchmarks.md): every number, how we measured it and where we lose
- [Rust API](https://docs.rs/twinr). For Python and Node.js, your editor shows the types and docs of every option
- [Browser profiles](../crates/twinr/profiles/README.md): where each browser's bytes come from
- [Contributing](../.github/CONTRIBUTING.md) and [releasing](releasing.md)

## For AI tools

[`llms.txt`](../llms.txt) is a short map of these pages, with the rules that prevent mistakes. [`llms-full.txt`](../llms-full.txt) is all of them in one file: give it to a coding agent. `python3 xtask/llms.py` writes it again after a change.
