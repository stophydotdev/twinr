# twinr

Rust HTTP client whose TLS, HTTP/2 and headers match a real browser byte for byte. Browser personas are data captured from real browsers. The Node and Python packages call the Rust core.

## Gates

- `cargo xtask ci` runs every gate CI runs. Done means it exits 0.
- `cargo xtask repo` runs the fast ones: file size, plain comments, and unsafe code outside `crates/twinr-tls/src/ffi*`.
- `cargo xtask fuzz [seconds]` and `cargo xtask kani` run the fuzz targets and the proofs.
- Enable the hook once per clone: `git config core.hooksPath .githooks`.
- `boring-sys` on branch `vendor/boring-5.6.1` carries the BoringSSL patches. `cargo xtask boringssl` checks they apply.

Every lint is `deny`. When a lint is wrong for one item, write `#[expect(clippy::name, reason = "...")]` on it and state the constraint.

## Layout

- `crates/twinr/`: sessions, verdicts and `crawl`, with `profiles/` and `examples/`.
- `crates/twinr-tls/`: BoringSSL driven by a `TlsSpec`. `crates/twinr-h2/`: HTTP/2 driven by an `H2Spec`. `crates/twinr-capture/`: records real browsers' bytes.
- `fuzz/`: targets for every parser a hostile server feeds, with seeds in `fuzz/seeds/`.
- `xtask/`: the gates and dev commands. `xtask/src/main.rs` lists them.
- `packages/node/`: `@stophy/twinr` over napi-rs. `npm run build` writes `twinr.node` and `native.d.ts`; `npm test` runs its tests.
- `packages/python/`: the `twinr` package over PyO3, built with maturin; run `pytest` and `mypy` there.
- `docs/`: the guide, one page per task in Python, Node.js and Rust. Change it, the package READMEs and `llms.txt` with the API, then run `python3 xtask/llms.py`.
- `crates/twinr/profiles/`: `<browser>/<major>.json` per release, `os.json` for shared OS values, and `*.capture.json` golden bytes from the real browser.

## Design rules

- A persona is data. Never hardcode a browser version, header or cipher list in Rust.
- A session keeps one persona for life. A retry is a new session.
- twinr reports verdicts. It never escalates, rotates exits or starts a browser.
- Wire changes land with golden tests against captured bytes.
- A speed claim needs a benchmark in the PR: requests per second per core and memory per connection.

## Code

- Unsafe code lives only in `crates/twinr-tls/src/ffi*`, each item under `#[expect(unsafe_code, reason = "...")]`.
- `///` docs on public items are the only comments.
- Keep each file under 3,000 tokens. Split it by job when it grows.
- Tests sit next to the code in `#[cfg(test)] mod tests`.

## Pull requests

- Title: `type(scope): what changed`, lowercase. Scope is the folder, or `repo` for root files.
- Body: follow `.github/pull_request_template.md` and keep it short. End with `Built by <model> in <harness>`.
- One problem per PR, under 4,000 changed lines. Lockfiles, `LICENSE` and deleted files don't count.
- Squash-merge with the PR title.
