# twinr

Rust HTTP client for scraping whose TLS, HTTP/2 and headers match a real browser byte for byte. Personas are data captured from real browsers and shared with stophium. Node and Python packages call the Rust core.

## Gates

- `cargo xtask ci` runs every gate CI runs. Done means it exits 0.
- `cargo xtask repo` runs the fast ones: file size, plain comments and unsafe code outside `tls/src/ffi*`.
- `cargo xtask fuzz [seconds]` and `cargo xtask kani` run the fuzz targets and the `#[cfg(kani)]` proofs; CI runs both.
- Enable the hook once per clone: `git config core.hooksPath .githooks`.
- `boring-sys` on branch `vendor/boring-5.6.1` patches BoringSSL; `cargo xtask boringssl` checks it applies `tls/boringssl/`'s patches. To change one, push it there (see `twinr.series`) and bump `rev`.

Every lint is `deny`; nothing warns. When a lint is wrong for one item, write `#[expect(clippy::name, reason = "...")]` on that item. The reason states the constraint.

## Layout

Each top-level folder is lowercase, one word, and exists only once it holds code.

- `core/` the `twinr` crate: personas, sessions, clearance and block verdicts, built on the crates below.
- `tls/` `twinr-tls`: the BoringSSL connector driven by a `TlsSpec`.
- `h2/` `twinr-h2`: HTTP/2 frames, HPACK and the client connection, driven by an `H2Spec`.
- `capture/` `twinr-capture`: the server CI points real browsers at, recording golden bytes.
- `fuzz/` cargo-fuzz targets for the parsers a hostile server feeds, with seed corpora in `fuzz/seeds/`.
- `xtask/` the gates and the dev commands (`advisories`, `boringssl`, `profiles`, `capture`, `land`, `fuzz`, `kani`); `xtask/src/main.rs` says what each does.
- `packages/node/` `@stophy/twinr`: the napi-rs binding and its TypeScript types; `npm run build` there writes `twinr.node` and regenerates `native.d.ts`, `npm test` runs its tests.
- `packages/python/` the `twinr` Python package: PyO3 over the core, built with maturin; `pytest` and `mypy` run there.
- `.github/` CI, the security workflow (gitleaks, advisory watch), templates and the contributing, security and trademark policies.
- `profiles/` browser profiles made by `twinr-capture profile`: `chrome/<major>.json` with OS values as placeholders, `chrome/os.json` holding those valid for every version, `chrome/<major>.<os>.json` those of an OS only that version was captured on, `chrome/<major>.capture.json` and `<major>.<os>.capture.json`, the real browser's bytes golden tests compare against, and `chrome/159.accept-ch.json` and `159.critical-ch.json`, its hinted requests.

Tool configs live in `Cargo.toml` and `.cargo/`.

## Design rules

- A persona is data. Never hardcode a browser version, header or cipher list in Rust.
- A session holds one persona for life. A retry is a new session, never a persona switch.
- twinr reports verdicts; it never escalates, rotates exits or starts a browser.
- Wire changes land with golden tests against bytes captured from the real browser.
- Speed claims need a benchmark in the PR: requests per second per core, and memory per connection.

## Code

- Unsafe code lives only in `tls/src/ffi.rs` and `tls/src/ffi/`, each item under `#[expect(unsafe_code, reason = "...")]` stating the C contract it relies on.
- Names carry the meaning. `///` docs on public items are the only comments; a constraint we cannot change goes in the docs of the item it binds.
- Each file stays under 3,000 tokens. Split a growing file into siblings named for each job.
- Tests cover behaviour that matters, next to the code in `#[cfg(test)] mod tests`.

## Pull requests

- Title: `type(scope): what changed`, lowercase. Types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `chore`, `ci`. Scope is the folder, or `repo` for root files.
- Body sections: What, Why, How, Proof (command and output, or a screenshot). End with `Built by <model> (<model id>) in <harness>`.
- One problem per PR, under 1,500 changed lines. `Cargo.lock` and `LICENSE` don't count.
- Squash-merge with the PR title.
