#![expect(
    clippy::too_many_arguments,
    reason = "PyO3's fastcall wrappers take five arguments, and methods take one per Python keyword"
)]

use pyo3::prelude::*;
use pyo3::types::PyDict;
use twinr::RequestBuilder;

use crate::errors;
use crate::options::Held;
use crate::response::Response;
use crate::runtime;

/// A browser identity for scripts and notebooks: each request blocks until its [`Response`] is
/// read, with the GIL released while it runs.
#[pyclass(module = "twinr.blocking", name = "Session", frozen)]
pub(crate) struct Session {
    held: Held,
}

#[pymethods]
impl Session {
    #[new]
    #[pyo3(signature = (*, browser, os, **options))]
    fn new(browser: &str, os: &str, options: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let held = Held::build(browser, os, options)?;
        Ok(Self { held })
    }

    #[pyo3(signature = (url, **options))]
    fn get(
        &self,
        py: Python<'_>,
        url: &str,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Response> {
        send(py, self.held.request("GET", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn post(
        &self,
        py: Python<'_>,
        url: &str,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Response> {
        send(py, self.held.request("POST", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn put(
        &self,
        py: Python<'_>,
        url: &str,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Response> {
        send(py, self.held.request("PUT", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn patch(
        &self,
        py: Python<'_>,
        url: &str,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Response> {
        send(py, self.held.request("PATCH", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn delete(
        &self,
        py: Python<'_>,
        url: &str,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Response> {
        send(py, self.held.request("DELETE", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn head(
        &self,
        py: Python<'_>,
        url: &str,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Response> {
        send(py, self.held.request("HEAD", url, options)?)
    }

    #[pyo3(signature = (url, **options))]
    fn options(
        &self,
        py: Python<'_>,
        url: &str,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Response> {
        send(py, self.held.request("OPTIONS", url, options)?)
    }

    #[pyo3(signature = (method, url, **options))]
    fn request(
        &self,
        py: Python<'_>,
        method: &str,
        url: &str,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Response> {
        send(py, self.held.request(method, url, options)?)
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

    fn __enter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    #[pyo3(signature = (*_exception))]
    fn __exit__(&self, _exception: &Bound<'_, PyAny>) {
        self.held.close();
    }
}

fn send(py: Python<'_>, request: RequestBuilder) -> PyResult<Response> {
    let runtime = runtime()?;
    let result = py.detach(|| runtime.block_on(request.send()));
    result
        .map(Response::new)
        .map_err(|error| errors::to_py(&error))
}
