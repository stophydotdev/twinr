//! Compares twinr-h2's client with the `h2` crate's client against one `h2` server over loopback
//! TCP, plaintext h2c.
//!
//! `cargo run --release -p twinr-h2 --example bench [runs] [scenario]` starts the server as a
//! child process, then runs every scenario, or just the one named, `runs` times per client
//! (default 5), alternating which client goes first. Each run is a fresh child process, so its
//! CPU time and RSS belong to that client alone. `bench hpack` times the HPACK decoder alone.

mod clients;
mod hpack;
mod load;
mod report;
mod server;
mod sys;

use serde as _;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("server") => server::run(),
        Some("client") => load::run(rest),
        Some("hpack") => hpack::run(),
        Some(runs) => report::run(runs.parse()?, rest.first().map(String::as_str)),
        None => report::run(5, None),
    }
}
