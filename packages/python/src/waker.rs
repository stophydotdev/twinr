use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pyo3::intern;
use pyo3::prelude::*;
use tokio::task::AbortHandle;
use twinr::RequestBuilder;

use crate::errors;
use crate::process::runtime;
use crate::response::Response;

type Finished = (Py<PyAny>, Result<twinr::Response, twinr::Error>);

/// Where runtime threads leave finished requests for one event loop. The first one into an
/// empty queue writes a byte the loop's reader sees, so a burst of results costs one wakeup and
/// no runtime thread ever waits for the GIL.
struct Queue {
    finished: Mutex<Vec<Finished>>,
    signal: UnixStream,
}

impl Queue {
    fn finish(&self, future: Py<PyAny>, result: Result<twinr::Response, twinr::Error>) {
        let mut finished = lock(&self.finished);
        let was_empty = finished.is_empty();
        finished.push((future, result));
        drop(finished);
        if was_empty {
            (&self.signal).write_all(&[1]).ok();
        }
    }
}

/// One event loop's bridge to the runtime: results come back through [`Waker::drain`], which
/// `twinr._aio` registers as the reader of [`Waker::fileno`].
#[pyclass(module = "twinr._twinr", frozen)]
pub(crate) struct Waker {
    queue: Arc<Queue>,
    wakeups: UnixStream,
}

impl Waker {
    /// Starts `request` on the runtime to resolve `future`, which cancelling then stops.
    pub(crate) fn start(&self, future: &Bound<'_, PyAny>, request: RequestBuilder) -> PyResult<()> {
        let (queue, pending) = (Arc::clone(&self.queue), future.clone().unbind());
        let task = runtime(future.py())?.spawn(async move {
            let result = request.send().await;
            queue.finish(pending, result);
        });
        future.setattr(intern!(future.py(), "abort"), Abort(task.abort_handle()))
    }
}

#[pymethods]
impl Waker {
    #[new]
    fn new() -> PyResult<Self> {
        let (signal, wakeups) = UnixStream::pair()?;
        signal.set_nonblocking(true)?;
        wakeups.set_nonblocking(true)?;
        let finished = Mutex::new(Vec::new());
        let queue = Arc::new(Queue { finished, signal });
        Ok(Self { queue, wakeups })
    }

    fn fileno(&self) -> i32 {
        self.wakeups.as_raw_fd()
    }

    /// Resolves every future whose request finished since the last call.
    fn drain(&self, py: Python<'_>) -> PyResult<()> {
        let mut sink = [0_u8; 256];
        while read_more((&self.wakeups).read(&mut sink)) {}
        let finished = std::mem::take(&mut *lock(&self.queue.finished));
        for (future, result) in finished {
            resolve(future.bind(py), result)?;
        }
        Ok(())
    }
}

/// Stops a request whose future was cancelled; `twinr._aio.Pending.cancel` calls it.
#[pyclass(module = "twinr._twinr", frozen)]
pub(crate) struct Abort(AbortHandle);

#[pymethods]
impl Abort {
    fn __call__(&self) {
        self.0.abort();
    }
}

fn read_more(read: std::io::Result<usize>) -> bool {
    match read {
        Ok(read) => read > 0,
        Err(error) => error.kind() == ErrorKind::Interrupted,
    }
}

fn resolve(
    future: &Bound<'_, PyAny>,
    result: Result<twinr::Response, twinr::Error>,
) -> PyResult<()> {
    let py = future.py();
    if future.call_method0(intern!(py, "done"))?.is_truthy()? {
        return Ok(());
    }
    match result {
        Ok(response) => {
            let response = Bound::new(py, Response::new(response))?;
            future.call_method1(intern!(py, "set_result"), (response,))?
        }
        Err(error) => {
            let exception = errors::to_py(&error).into_value(py);
            future.call_method1(intern!(py, "set_exception"), (exception,))?
        }
    };
    Ok(())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
