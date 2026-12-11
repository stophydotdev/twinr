use std::sync::Mutex;
use std::time::Duration;

use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyMapping, PyString};
use twinr::{Browser, Os, PrivateAddresses, RequestBuilder, Roots, SessionBuilder};

use crate::errors;

/// A session as both Python classes hold it: `None` once closed.
pub(crate) struct Held(Mutex<Option<twinr::Session>>);

impl Held {
    pub(crate) fn build(
        browser: &str,
        os: &str,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Self> {
        let browser = named(browser, Browser::ALL, Browser::key, "browser")?;
        let os = named(os, Os::ALL, Os::key, "os")?;
        let mut builder = twinr::Session::builder().browser(browser).os(os);
        let given = options
            .into_iter()
            .flatten()
            .filter(|(_, value)| !value.is_none());
        for (key, value) in given {
            builder = set(builder, &key.extract::<String>()?, &value)?;
        }
        let session = builder.build().map_err(|error| errors::to_py(&error))?;
        Ok(Self(Mutex::new(Some(session))))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per keyword of the Python method"
    )]
    pub(crate) fn request(
        &self,
        method: &str,
        url: &str,
        headers: Option<&Bound<'_, PyMapping>>,
        body: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<RequestBuilder> {
        let mut request = self.session()?.request(method, url);
        let items = headers.map(PyMappingMethods::items).transpose()?;
        for item in items.iter().flat_map(PyListMethods::iter) {
            let (name, value): (Bound<'_, PyString>, Bound<'_, PyAny>) = item.extract()?;
            request = request.header(name.to_str()?, bytes(&value)?);
        }
        if let Some(body) = body {
            request = request.body(bytes(body)?);
        }
        Ok(request)
    }

    pub(crate) fn close(&self) {
        drop(self.lock().take());
    }

    fn session(&self) -> PyResult<twinr::Session> {
        let held = self.lock().clone();
        held.ok_or_else(|| PyRuntimeError::new_err("the session is closed"))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<twinr::Session>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn set(builder: SessionBuilder, key: &str, value: &Bound<'_, PyAny>) -> PyResult<SessionBuilder> {
    Ok(match key {
        "version" => builder.version(value.extract()?),
        "locale" => builder.locale(value.extract::<String>()?),
        "accept_language" => builder.accept_language(value.extract::<String>()?),
        "proxy" => builder.proxy(value.extract::<String>()?),
        "roots" => builder.roots(Roots::Pem(value.cast::<PyBytes>()?.as_bytes().to_vec())),
        "timeout" => builder.timeout(seconds(value)?),
        "connect_timeout" => builder.connect_timeout(seconds(value)?),
        "idle_timeout" => builder.idle_timeout(seconds(value)?),
        "max_redirects" => builder.max_redirects(value.extract()?),
        "max_body_size" => builder.max_body_size(value.extract()?),
        "max_connections" => builder.max_connections(value.extract()?),
        "allow_private_addresses" => builder.private_addresses(if value.extract()? {
            PrivateAddresses::Allow
        } else {
            PrivateAddresses::Block
        }),
        _ => {
            let reason = format!("Session() got an unexpected keyword argument '{key}'");
            return Err(PyTypeError::new_err(reason));
        }
    })
}

fn named<T: Copy>(given: &str, all: &[T], key: fn(T) -> &'static str, what: &str) -> PyResult<T> {
    let found = all.iter().copied().find(|&each| key(each) == given);
    found.ok_or_else(|| {
        let known: Vec<&str> = all.iter().map(|&each| key(each)).collect();
        PyValueError::new_err(format!(
            "no {what} '{given}'; twinr has {}",
            known.join(", ")
        ))
    })
}

fn seconds(value: &Bound<'_, PyAny>) -> PyResult<Duration> {
    let seconds: f64 = value.extract()?;
    Duration::try_from_secs_f64(seconds)
        .map_err(|_| PyValueError::new_err(format!("not a duration in seconds: {seconds}")))
}

fn bytes(value: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(text) = value.cast::<PyString>() {
        return Ok(text.to_str()?.as_bytes().to_vec());
    }
    Ok(value.cast::<PyBytes>()?.as_bytes().to_vec())
}
