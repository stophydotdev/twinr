//! Node.js binding for twinr. `index.js` wraps it: the classes here are its native half.
//!
//! A request crosses into Rust once and runs on the Tokio runtime [`init`] gives napi-rs.
//! Every response comes back through one completion queue, in batches when requests overlap, and
//! JavaScript reads its fields on demand.

#[path = "../../shared/builder.rs"]
mod builder;
mod completions;
mod error;
mod limiter;
mod memory;
mod response;
mod session;

use napi_derive::napi;

include!(concat!(env!("OUT_DIR"), "/kinds.rs"));

/// Every allocation of the runtime's threads. With glibc's malloc, a response allocated on one
/// worker and freed on another thread takes an arena lock both sides wait on.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Gives napi-rs a tokio runtime with one worker per core, as the Python package has. With one
/// fewer, a 2-core client ran all TLS and HTTP/2 work on a single saturated worker. The extra
/// worker shares a core with the JavaScript thread and costs about a tenth of sequential requests
/// per second on 2 cores.
#[napi_derive::module_init]
pub fn init() {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let runtime = napi::tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cores)
        .thread_name("twinr-worker")
        .enable_all()
        .build();
    if let Ok(runtime) = runtime {
        napi::bindgen_prelude::create_custom_tokio_runtime(runtime);
    }
}
