//! The native half of the `twinr` Python package. Every request crosses into Rust once and runs
//! on twinr's own tokio runtime with the GIL released; an async request's result comes back to
//! its event loop through a [`waker::Waker`], so runtime threads never take the GIL.

mod blocking;
#[path = "../../shared/builder.rs"]
mod builder;
mod errors;
mod limiter;
mod memory;
mod options;
mod response;
mod session;
mod waker;

use std::sync::OnceLock;

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use tokio::runtime::Runtime;

/// Every allocation of the runtime's threads. With glibc's malloc, a response allocated on one
/// worker and freed on another thread takes an arena lock both sides wait on.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// The runtime every session's connections and requests run on, started on first use.
fn runtime() -> PyResult<&'static Runtime> {
    if let Some(running) = RUNTIME.get() {
        return Ok(running);
    }
    let started = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("twinr-worker")
        .build()
        .map_err(|error| PyRuntimeError::new_err(format!("tokio runtime: {error}")))?;
    Ok(RUNTIME.get_or_init(|| started))
}

#[pymodule(gil_used = true, name = "_twinr")]
fn native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<session::Session>()?;
    module.add(
        "BlockingSession",
        module.py().get_type::<blocking::Session>(),
    )?;
    module.add_class::<response::Response>()?;
    module.add_class::<limiter::Limiter>()?;
    module.add_class::<memory::HintMemory>()?;
    module.add_class::<limiter::LimitSnapshot>()?;
    module.add_class::<waker::Waker>()?;
    module.add_class::<waker::Abort>()?;
    Ok(())
}
