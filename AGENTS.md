# twinr

Rust HTTP client for scraping whose TLS, HTTP/2 and headers match a real browser byte for byte. Personas are data captured from real browsers and shared with stophium. Node and Python packages call the Rust core.

## Gates

- `cargo xtask ci` runs every gate CI runs. Done means it exits 0.
- `cargo xtask repo` runs the fast ones: file size, plain comments and unsafe code outside `ffi/`.
- Enable the hook once per clone: `git config core.hooksPath .githooks`.

Every lint is `deny`; nothing warns. When a lint is wrong for one item, write `#[expect(clippy::name, reason = "...")]` on that item. The reason states the constraint.

## Layout

Each top-level folder is lowercase, one word, and exists only once it holds code.

- `core/` the `twinr` crate: personas, sessions and clearance, built on the crates below.
- `tls/` `twinr-tls`: the BoringSSL connector driven by a `TlsSpec`.
- `ffi/` `twinr-ffi`: safe wrappers for BoringSSL calls the `boring` crate lacks, and twinr's only unsafe code.
- `h2/` `twinr-h2`: HTTP/2 frames, HPACK and the client connection, driven by an `H2Spec`.
- `verdict/` `twinr-verdict`: classifies a response as ok, hollow, walled or throttled.
- `capture/` `twinr-capture`: the server CI points real browsers at, recording golden bytes.
- `xtask/` the repository gates.
- `.github/` CI, templates and the contributing, security and trademark policies.
- `personas/` persona JSON, and `captures/` of real browsers that golden tests compare against.

Planned, added with its first code: `packages/` (napi-rs and PyO3 wrappers).

Tool configs live in `Cargo.toml` and `.cargo/`.

## Design rules

- A persona is data. Never hardcode a browser version, header or cipher list in Rust.
- A session holds one persona for life. A retry is a new session, never a persona switch.
- twinr reports verdicts; it never escalates, rotates exits or starts a browser.
- Wire changes land with golden tests against bytes captured from the real browser.
- Speed claims need a benchmark in the PR: requests per second per core, and memory per connection.

## Code

- Unsafe code lives only in `ffi/`, each item under `#[expect(unsafe_code, reason = "...")]` stating the C contract it relies on.
- Names carry the meaning. `///` docs on public items are the only comments; a constraint we cannot change goes in the docs of the item it binds.
- Each file stays under 3,000 tokens. Split a growing file into siblings named for each job.
- Tests cover behaviour that matters, next to the code in `#[cfg(test)] mod tests`.

## Pull requests

- Title: `type(scope): what changed`, lowercase. Types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `chore`, `ci`. Scope is the folder, or `repo` for root files.
- Body sections: What, Why, How, Proof (command and output, or a screenshot). End with `Built by <model> (<model id>) in <harness>`.
- One problem per PR, under 1,500 changed lines. `Cargo.lock` and `LICENSE` don't count.
- Squash-merge with the PR title.
