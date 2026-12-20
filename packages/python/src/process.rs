//! What every session made in one process shares: the tokio runtime its requests run on and the
//! DNS cache. A child that `fork` made, as gunicorn's `--preload` and multiprocessing's `fork`
//! start method do, inherits both without the threads that drive them, so the first use in a new
//! process builds its own. The parent's copy is leaked, never dropped: dropping a runtime waits
//! on worker threads the child does not have.

use std::sync::{Mutex, PoisonError};

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use tokio::runtime::Runtime;
use twinr::Resolver;

static RUNTIME: PerProcess<&'static Runtime> = PerProcess::new();
static RESOLVER: PerProcess<Resolver> = PerProcess::new();

/// A value built once per process. Its lock is taken only with the GIL held, which the
/// `Python` token [`get_or_try_init`](Self::get_or_try_init) asks for proves, and never released
/// inside: Python forks only from the thread holding the GIL, so no other thread is ever inside
/// the lock when a child is made, and the child never finds it held.
struct PerProcess<T>(Mutex<Option<(u32, T)>>);

impl<T: Clone> PerProcess<T> {
    const fn new() -> Self {
        Self(Mutex::new(None))
    }

    #[expect(
        clippy::mem_forget,
        reason = "a value inherited across fork may refer to threads, tasks or locks of the parent, and dropping it in the child could wait on them forever"
    )]
    fn get_or_try_init(
        &self,
        _attached: Python<'_>,
        build: impl FnOnce() -> PyResult<T>,
    ) -> PyResult<T> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let pid = std::process::id();
        match held.take() {
            Some((built_in, value)) if built_in == pid => {
                *held = Some((built_in, value.clone()));
                Ok(value)
            }
            inherited => {
                std::mem::forget(inherited);
                let value = build()?;
                *held = Some((pid, value.clone()));
                Ok(value)
            }
        }
    }
}

/// The runtime this process's sessions run on, started on first use.
pub(crate) fn runtime(py: Python<'_>) -> PyResult<&'static Runtime> {
    RUNTIME.get_or_try_init(py, || {
        let started = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("twinr-worker")
            .build()
            .map_err(|error| PyRuntimeError::new_err(format!("tokio runtime: {error}")))?;
        Ok(&*Box::leak(Box::new(started)))
    })
}

/// The DNS cache this process's sessions share. A parent's could hold a lookup that runtime
/// started, which the child would wait on forever.
pub(crate) fn resolver(py: Python<'_>) -> PyResult<Resolver> {
    RESOLVER.get_or_try_init(py, || Ok(Resolver::new()))
}

/// Who may use a session: only the process that built it. A forked child's copy points at
/// connections and tasks on its parent's runtime, so using it fails at once instead of hanging,
/// and dropping it leaks the copy so the child never deregisters sockets the parent still polls.
pub(crate) struct Owner(u32);

impl Owner {
    pub(crate) fn current() -> Self {
        Self(std::process::id())
    }

    /// An owner that is not this process, as a session made before a fork has in the child.
    #[cfg(test)]
    pub(crate) const fn another_process() -> Self {
        Self(0)
    }

    pub(crate) fn is_current(&self) -> bool {
        self.0 == std::process::id()
    }

    pub(crate) fn check(&self) -> PyResult<()> {
        if self.is_current() {
            return Ok(());
        }
        Err(PyRuntimeError::new_err(format!(
            "this session was made in process {}, and process {} was forked from it; a forked \
             process cannot use its parent's sessions, so make a new session after the fork",
            self.0,
            std::process::id()
        )))
    }
}
