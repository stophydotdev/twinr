#![expect(
    clippy::too_many_arguments,
    reason = "PyO3's fastcall wrappers take five arguments, and methods take one per Python keyword"
)]

use std::sync::OnceLock;

use pyo3::intern;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyString};
use twinr::{Vendor, Verdict};

/// The response a navigation ended on. Each attribute becomes a Python object only when read.
#[pyclass(module = "twinr", frozen)]
pub(crate) struct Response {
    inner: twinr::Response,
    content: PyOnceLock<Py<PyBytes>>,
    verdict: OnceLock<Verdict>,
}

impl Response {
    pub(crate) fn new(mut inner: twinr::Response) -> Self {
        inner.attempts = Vec::new();
        Self {
            inner,
            content: PyOnceLock::new(),
            verdict: OnceLock::new(),
        }
    }
}

#[pymethods]
impl Response {
    #[getter]
    fn url(&self) -> &str {
        self.inner.url.as_str()
    }

    #[getter]
    fn status(&self) -> u16 {
        self.inner.status
    }

    #[getter]
    fn headers<'py>(&self, py: Python<'py>) -> Vec<(Bound<'py, PyString>, Bound<'py, PyString>)> {
        let text = |bytes: &[u8]| PyString::new(py, &String::from_utf8_lossy(bytes));
        let fields = self.inner.headers.iter();
        fields
            .map(|field| (text(&field.name), text(&field.value)))
            .collect()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.inner.header(&name.to_ascii_lowercase())
    }

    #[getter]
    fn content<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        let content = self
            .content
            .get_or_init(py, || PyBytes::new(py, &self.inner.body).unbind());
        content.bind(py).clone()
    }

    #[getter]
    fn text(&self) -> std::borrow::Cow<'_, str> {
        self.inner.text()
    }

    #[getter]
    fn verdict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let module = py.import(intern!(py, "twinr._verdict"))?;
        match *self.verdict.get_or_init(|| self.inner.verdict()) {
            Verdict::Ok => module.getattr(intern!(py, "OK")),
            Verdict::Hollow => module.getattr(intern!(py, "HOLLOW")),
            Verdict::Refused => module.getattr(intern!(py, "REFUSED")),
            Verdict::Walled { vendor, signal } => {
                let walled = module.getattr(intern!(py, "Walled"))?;
                walled.call1((vendor_key(vendor), signal))
            }
            Verdict::Throttled { retry_after } => {
                let throttled = module.getattr(intern!(py, "Throttled"))?;
                throttled.call1((retry_after.map(|wait| wait.as_secs_f64()),))
            }
        }
    }

    fn __repr__(&self) -> String {
        format!("<Response [{}] {}>", self.inner.status, self.inner.url)
    }
}

fn vendor_key(vendor: Vendor) -> &'static str {
    match vendor {
        Vendor::Cloudflare => "cloudflare",
        Vendor::Akamai => "akamai",
        Vendor::DataDome => "datadome",
        Vendor::Human => "human",
        Vendor::Kasada => "kasada",
        Vendor::Imperva => "imperva",
        Vendor::AwsWaf => "aws_waf",
        Vendor::Fastly => "fastly",
        Vendor::Vercel => "vercel",
        Vendor::Sucuri => "sucuri",
        Vendor::Anubis => "anubis",
        Vendor::SiteGround => "siteground",
        Vendor::Hostinger => "hostinger",
        Vendor::SafeLine => "safeline",
        Vendor::Amazon => "amazon",
        Vendor::Google => "google",
        Vendor::Alibaba => "alibaba",
        Vendor::Other | _ => "other",
    }
}
