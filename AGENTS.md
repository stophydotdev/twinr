# twinr

Rust HTTP client for scraping whose TLS, HTTP/2 and headers match a real browser byte for byte. Personas are data captured from real browsers and shared with stophium. Node and Python packages call the Rust core.

## Gates

- `cargo xtask ci` runs every gate CI runs. Done means it exits 0.
- `cargo xtask repo` runs the fast ones: file size, plain comments and unsafe code outside `crates/twinr-tls/src/ffi*`.
- `cargo xtask fuzz [seconds]` and `cargo xtask kani` run the fuzz targets and the `#[cfg(kani)]` proofs; CI runs both.
- Enable the hook once per clone: `git config core.hooksPath .githooks`.
- `boring-sys` on branch `vendor/boring-5.6.1` patches BoringSSL; `cargo xtask boringssl` checks it applies `crates/twinr-tls/boringssl/`'s patches. To change one, push it there (see `twinr.series`) and bump `rev`.

Every lint is `deny`; nothing warns. When a lint is wrong for one item, write `#[expect(clippy::name, reason = "...")]` on that item. The reason states the constraint.

## Layout

Each top-level folder is lowercase, one word, and exists only once it holds code.

- `crates/<name>/` one crate each. `twinr`: sessions, verdicts, `crawl`, with `profiles/` and `examples/`. `twinr-tls`: BoringSSL driven by a `TlsSpec`. `twinr-h2`: HTTP/2 driven by an `H2Spec`. `twinr-capture`: records browsers' golden bytes.
- `fuzz/` cargo-fuzz targets for the parsers a hostile server feeds, with seed corpora in `fuzz/seeds/`.
- `xtask/` the gates and the dev commands (`advisories`, `boringssl`, `profiles`, `capture`, `land`, `fuzz`, `kani`); `xtask/src/main.rs` says what each does.
- `packages/node/` `@stophy/twinr`: the napi-rs binding and its TypeScript types; `npm run build` there writes `twinr.node` and regenerates `native.d.ts`, `npm test` runs its tests. Node includes Python's `src/builder.rs`; both read `DEP_TWINR_*` from `twinr`'s build script.
- `packages/python/` the `twinr` Python package: PyO3 over the core, built with maturin; `pytest` and `mypy` run there.
- `.github/` CI, security workflows, templates and policies.
- `crates/twinr/profiles/` the newest releases, made by `twinr-capture profile`: `<browser>/<major>.json` with OS values as placeholders, `os.json` the values every version shares, `<major>.<os>.json` an OS only that version has, `*.capture.json` the real browser's bytes golden tests compare against; `third-party.<os>.json` fields from leyline-http's. `chrome/156.json` and `firefox/162.json` are the bases the rest derive from.

Tool configs live in `Cargo.toml` and `.cargo/`.

## Design rules

- A persona is data. Never hardcode a browser version, header or cipher list in Rust.
- A session holds one persona for life. A retry is a new session, never a persona switch.
- twinr reports verdicts; it never escalates, rotates exits or starts a browser.
- Wire changes land with golden tests against bytes captured from the real browser.
- Speed claims need a benchmark in the PR: requests per second per core, and memory per connection.

## Code

- Unsafe code lives only in `crates/twinr-tls/src/ffi*`, each item under `#[expect(unsafe_code, reason = "...")]` stating the C contract it relies on.
- Names carry the meaning. `///` docs on public items are the only comments; a constraint we cannot change goes in the docs of the item it binds.
- Each file stays under 3,000 tokens. Split a growing file into siblings named for each job.
- Tests cover behaviour that matters, next to the code in `#[cfg(test)] mod tests`.

## Pull requests

- Title: `type(scope): what changed`, lowercase. Types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `chore`, `ci`. Scope is the folder (`core`, not `crates`), or `repo` for root files.
- Body sections: Problem, Change, Scope, Verification (what you ran and saw: a before/after table, a repro, or tests by name with counts). End with `Built by <model> (<model id>) in <harness>`.
- One problem per PR, under 1,500 changed lines. `Cargo.lock`, `LICENSE` and deleted files don't count.
- Squash-merge with the PR title.
