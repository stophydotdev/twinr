//! The native half of the `twinr` Python package. Every request crosses into Rust once and runs
//! on twinr's own tokio runtime with the GIL released; an async request's result comes back to
//! its event loop through a [`waker::Waker`], so runtime threads never take the GIL. A forked
//! process gets its own runtime; see [`process`].

mod blocking;
mod builder;
mod errors;
mod limiter;
mod memory;
mod options;
mod process;
mod request;
mod response;
mod session;
mod waker;

use pyo3::prelude::*;

/// Every allocation of the runtime's threads. With glibc's malloc, a response allocated on one
/// worker and freed on another thread takes an arena lock both sides wait on.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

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
