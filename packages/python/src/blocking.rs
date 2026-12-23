#![expect(
    clippy::too_many_arguments,
    reason = "PyO3's fastcall wrappers take five arguments, and methods take one per Python keyword"
)]

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyMapping};
use twinr::RequestBuilder;

use crate::errors;
use crate::options::Held;
use crate::process::runtime;
use crate::request::asked;
use crate::response::Response;

/// A browser identity for scripts and notebooks: each request blocks until its [`Response`] is
/// read, with the GIL released while it runs.
#[pyclass(module = "twinr.blocking", name = "Session", frozen)]
pub(crate) struct Session {
    held: Held,
}

#[pymethods]
impl Session {
    #[new]
    #[pyo3(signature = (*, browser = None, os = None, **options))]
    fn new(
        py: Python<'_>,
        browser: Option<&str>,
        os: Option<&str>,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Self> {
        let held = Held::build(py, browser, os, options)?;
        Ok(Self { held })
    }

    #[pyo3(signature = (url, *, headers = None, locale = None, lane = None))]
    fn get(
        &self,
        py: Python<'_>,
        url: &str,
        headers: Option<&Bound<'_, PyMapping>>,
        locale: Option<String>,
        lane: Option<String>,
    ) -> PyResult<Response> {
        send(
            py,
            crate::builder::settled(self.held.request("GET", url, headers, None)?, locale, lane),
        )
    }

    #[pyo3(signature = (method, url, *, headers = None, body = None, locale = None, lane = None, **options))]
    fn request(
        &self,
        py: Python<'_>,
        method: &str,
        url: &str,
        headers: Option<&Bound<'_, PyMapping>>,
        body: Option<&Bound<'_, PyAny>>,
        locale: Option<String>,
        lane: Option<String>,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Response> {
        send(
            py,
            crate::builder::settled(
                asked(self.held.request(method, url, headers, body)?, options)?,
                locale,
                lane,
            ),
        )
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
    let runtime = runtime(py)?;
    let result = py.detach(|| runtime.block_on(request.send()));
    result
        .map(Response::new)
        .map_err(|error| errors::to_py(&error))
}
