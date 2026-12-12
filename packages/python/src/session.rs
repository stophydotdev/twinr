#![expect(
    clippy::too_many_arguments,
    reason = "PyO3's fastcall wrappers take five arguments, and methods take one per Python keyword"
)]

use std::sync::{Mutex, PoisonError};

use pyo3::intern;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::PyDict;
use twinr::RequestBuilder;

use crate::options::Held;
use crate::waker::Waker;

static AIO: PyOnceLock<Aio> = PyOnceLock::new();

/// A browser identity for asyncio code: each request returns a future of its [`Response`].
///
/// [`Response`]: crate::response::Response
#[pyclass(module = "twinr", frozen)]
pub(crate) struct Session {
    held: Held,
    last_loop: Mutex<Option<(Py<PyAny>, Py<Waker>)>>,
}

#[pymethods]
impl Session {
    #[new]
    #[pyo3(signature = (*, browser, os, **options))]
    fn new(browser: &str, os: &str, options: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        Ok(Self {
            held: Held::build(browser, os, options)?,
            last_loop: Mutex::new(None),
        })
    }

    #[pyo3(signature = (url, **options))]
    fn get<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        options: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.spawn(py, self.held.request("GET", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn post<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        options: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.spawn(py, self.held.request("POST", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn put<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        options: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.spawn(py, self.held.request("PUT", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn patch<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        options: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.spawn(py, self.held.request("PATCH", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn delete<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        options: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.spawn(py, self.held.request("DELETE", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn head<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        options: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.spawn(py, self.held.request("HEAD", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn options<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        options: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.spawn(py, self.held.request("OPTIONS", url, options)?)
    }

    #[pyo3(signature = (method, url, **options))]
    fn request<'py>(
        &self,
        py: Python<'py>,
        method: &str,
        url: &str,
        options: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.spawn(py, self.held.request(method, url, options)?)
    }

    fn import_cookies(&self, cookies: &Bound<'_, PyAny>) -> PyResult<()> {
        self.held.import_cookies(cookies)
    }

    fn export_cookies<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.held.export_cookies(py)
    }

    fn close(&self) {
        self.held.close();
    }

    fn __aenter__<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
        resolved(slf.py(), slf.clone().into_any())
    }

    #[pyo3(signature = (*_exception))]
    fn __aexit__<'py>(
        &self,
        py: Python<'py>,
        _exception: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.held.close();
        resolved(py, py.None().into_bound(py))
    }
}

impl Session {
    fn spawn<'py>(&self, py: Python<'py>, request: RequestBuilder) -> PyResult<Bound<'py, PyAny>> {
        let aio = aio(py)?;
        let running = aio.get_running_loop.bind(py).call0()?;
        let waker = self.waker(py, aio, &running)?;
        let on_loop = PyDict::new(py);
        on_loop.set_item(intern!(py, "loop"), &running)?;
        let future = aio.pending.bind(py).call((), Some(&on_loop))?;
        waker.get().start(&future, request)?;
        Ok(future)
    }

    fn waker<'py>(
        &self,
        py: Python<'py>,
        aio: &Aio,
        running: &Bound<'py, PyAny>,
    ) -> PyResult<Py<Waker>> {
        let last = || {
            self.last_loop
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        if let Some((event_loop, waker)) = last().as_ref()
            && event_loop.is(running)
        {
            return Ok(waker.clone_ref(py));
        }
        let waker: Py<Waker> = aio.waker.bind(py).call1((running,))?.extract()?;
        *last() = Some((running.clone().unbind(), waker.clone_ref(py)));
        Ok(waker)
    }
}

/// What `twinr._aio` holds for each request, looked up once.
struct Aio {
    get_running_loop: Py<PyAny>,
    pending: Py<PyAny>,
    waker: Py<PyAny>,
    resolved: Py<PyAny>,
}

fn aio(py: Python<'_>) -> PyResult<&Aio> {
    AIO.get_or_try_init(py, || {
        let module = py.import("twinr._aio")?;
        let named = |name: &str| module.getattr(name).map(Bound::unbind);
        Ok(Aio {
            get_running_loop: named("get_running_loop")?,
            pending: named("Pending")?,
            waker: named("waker")?,
            resolved: named("resolved")?,
        })
    })
}

fn resolved<'py>(py: Python<'py>, value: Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    aio(py)?.resolved.bind(py).call1((value,))
}
