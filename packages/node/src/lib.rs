//! Node.js binding for twinr. `index.js` wraps it: the classes here are its native half.
//!
//! A request crosses into Rust once and runs on the Tokio runtime [`init`] gives napi-rs.
//! Every response comes back through one completion queue, in batches when requests overlap, and
//! JavaScript reads its fields on demand.

#[path = "../../python/src/builder.rs"]
mod builder;
mod completions;
mod error;
mod limiter;
mod memory;
mod options;
mod response;
mod session;

use napi_derive::napi;

include!(concat!(env!("OUT_DIR"), "/kinds.rs"));

/// Every allocation of the runtime's threads. With glibc's malloc, a response allocated on one
/// worker and freed on another thread takes an arena lock both sides wait on.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Gives napi-rs a tokio runtime with one worker per core but the one the JavaScript thread needs,
/// and at least one. Workers share CPU time with the JavaScript thread, so
/// workers that outnumber the free cores park and unpark against it: on 2 cores, 2 workers halved
/// sequential requests per second against 1.
#[napi_derive::module_init]
pub fn init() {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let runtime = napi::tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cores.saturating_sub(1).max(1))
        .thread_name("twinr-worker")
        .enable_all()
        .build();
    if let Ok(runtime) = runtime {
        napi::bindgen_prelude::create_custom_tokio_runtime(runtime);
    }
}
