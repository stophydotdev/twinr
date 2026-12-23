use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyMapping, PyString};
use twinr::{Browser, Os, PrivateAddresses, RequestBuilder, Roots, SessionBuilder};

use crate::errors;
use crate::limiter::Limiter;
use crate::memory::HintMemory;
use crate::process::Owner;

/// A session as both Python classes hold it: `None` once closed, and usable only by its
/// [`Owner`], the process that built it.
pub(crate) struct Held {
    session: Mutex<Option<twinr::Session>>,
    owner: Owner,
}

impl Held {
    /// Builds the session, first building on this thread, with the GIL held, the tables a
    /// session would otherwise build on a thread of its own, so a process forked right after,
    /// as gunicorn's `--preload` forks, never inherits one half built.
    pub(crate) fn build(
        py: Python<'_>,
        browser: Option<&str>,
        os: Option<&str>,
        options: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Self> {
        twinr::warm();
        let mut builder = twinr::Session::builder().resolver(&crate::process::resolver(py)?);
        if let Some(browser) = browser {
            builder = builder.browser(named(browser, Browser::ALL, Browser::key, "browser")?);
        }
        if let Some(os) = os {
            builder = builder.os(named(os, Os::ALL, Os::key, "os")?);
        }
        let given = options
            .into_iter()
            .flatten()
            .filter(|(_, value)| !value.is_none());
        let mut limiter = None;
        let mut lane = None;
        for (key, value) in given {
            match key.extract::<String>()?.as_str() {
                "limiter" => limiter = Some(value.cast_into::<Limiter>()?),
                "lane" => lane = Some(value.extract::<String>()?),
                "hint_memory" => builder = remembering(builder, &value)?,
                key => builder = set(builder, key, &value)?,
            }
        }
        let limiter = limiter.as_ref().map(|limiter| &limiter.get().inner);
        let builder = crate::builder::limited(builder, limiter, lane)
            .ok_or_else(|| PyValueError::new_err("lane needs a limiter"))?;
        let session = builder.build().map_err(|error| errors::to_py(&error))?;
        Ok(Self {
            session: Mutex::new(Some(session)),
            owner: Owner::current(),
        })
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

    /// Adds `cookies`, a list of dicts in the `DevTools` `Network.Cookie` format, to the jar.
    pub(crate) fn import_cookies(&self, cookies: &Bound<'_, PyAny>) -> PyResult<()> {
        let session = self.session()?;
        let py = cookies.py();
        let listed = py.import("builtins")?.getattr("list")?.call1((cookies,))?;
        let text: String = py
            .import("json")?
            .call_method1("dumps", (listed,))?
            .extract()?;
        let parsed = serde_json::from_str::<Vec<twinr::Cookie>>(&text)
            .map_err(|error| twinr::Error::Cookie(error.to_string()));
        let imported = parsed.and_then(|list| session.import_cookies(list));
        imported.map_err(|error| errors::to_py(&error))
    }

    /// Every unexpired cookie in the jar, as dicts in the `DevTools` format.
    pub(crate) fn export_cookies<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let cookies = self.session()?.export_cookies();
        let text = serde_json::to_string(&cookies)
            .map_err(|error| PyRuntimeError::new_err(error.to_string()))?;
        py.import("json")?.call_method1("loads", (text,))
    }

    /// Closes the session in the process that built it. In a forked child it does nothing and
    /// never takes the lock, which a thread of the parent may have held at the fork; the copy
    /// stays unusable, as [`Owner::check`] refuses it.
    pub(crate) fn close(&self) {
        if self.owner.is_current() {
            drop(self.lock().take());
        }
    }

    fn session(&self) -> PyResult<twinr::Session> {
        self.owner.check()?;
        let held = self.lock().clone();
        held.ok_or_else(|| PyRuntimeError::new_err("the session is closed"))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<twinr::Session>> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Held {
    #[expect(
        clippy::mem_forget,
        reason = "a forked child's copy of a session points at sockets and tasks its parent still owns; dropping it would deregister them from the parent's runtime"
    )]
    fn drop(&mut self) {
        if self.owner.is_current() {
            return self.close();
        }
        let inherited = self
            .session
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        std::mem::forget(inherited.take());
    }
}

fn set(builder: SessionBuilder, key: &str, value: &Bound<'_, PyAny>) -> PyResult<SessionBuilder> {
    Ok(match key {
        "version" => builder.version(value.extract()?),
        "locale" => builder.locale(value.extract::<String>()?),
        "accept_language" => builder.accept_language(value.extract::<String>()?),
        "proxy" => builder.proxy(value.extract::<String>()?),
        "resolve" => pinned(builder, value.cast::<PyMapping>()?)?,
        "user_agent" => builder.user_agent(value.extract::<String>()?),
        "user_agent_data" => builder.user_agent_data(json(value)?),
        "user_agent_hints" => hinted(builder, value.cast::<PyMapping>()?)?,
        "roots" => builder.roots(Roots::Pem(value.cast::<PyBytes>()?.as_bytes().to_vec())),
        "timeout" => builder.timeout(seconds(value)?),
        "connect_timeout" => builder.connect_timeout(seconds(value)?),
        "idle_timeout" => builder.idle_timeout(seconds(value)?),
        "body_idle_timeout" => builder.body_idle_timeout(seconds(value)?),
        "max_redirects" => builder.max_redirects(value.extract()?),
        "redirect" => redirected(builder, Some(&value.extract::<String>()?), &[])?,
        "sensitive_headers" => redirected(builder, None, &value.extract::<Vec<String>>()?)?,
        "max_body_size" => builder.max_body_size(value.extract()?),
        "max_connections" => builder.max_connections(value.extract()?),
        "retries" => builder.retries(value.extract()?),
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

/// `builder` with the redirect policy named `policy` and the extra `sensitive` headers.
fn redirected(
    builder: SessionBuilder,
    policy: Option<&str>,
    sensitive: &[String],
) -> PyResult<SessionBuilder> {
    crate::builder::redirected(builder, policy, sensitive)
        .ok_or_else(|| no_redirect(policy.unwrap_or_default()))
}

pub(crate) fn no_redirect(policy: &str) -> PyErr {
    PyValueError::new_err(format!(
        "no redirect '{policy}'; twinr has follow, same-origin, manual"
    ))
}

/// `builder` connecting to each host of `pins` at its addresses in place of asking DNS.
fn pinned(mut builder: SessionBuilder, pins: &Bound<'_, PyMapping>) -> PyResult<SessionBuilder> {
    for item in pins.items()?.iter() {
        let (host, addresses): (String, Vec<String>) = item.extract()?;
        let parsed = crate::builder::addresses(&addresses).ok_or_else(|| {
            PyValueError::new_err(format!(
                "resolve: {host} needs IP addresses, not {addresses:?}"
            ))
        })?;
        builder = builder.resolve(&host, parsed);
    }
    Ok(builder)
}

/// `value` as JSON text: a `str` as it is, anything else through `json.dumps`.
fn json(value: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(text) = value.cast::<PyString>() {
        return Ok(text.to_str()?.to_owned());
    }
    let dumps = value.py().import("json")?.getattr("dumps")?;
    dumps.call1((value,))?.extract()
}

/// `builder` checking each `sec-ch-ua*` header in `headers` against its user agent's persona.
fn hinted(mut builder: SessionBuilder, headers: &Bound<'_, PyMapping>) -> PyResult<SessionBuilder> {
    for item in headers.items()?.iter() {
        let (name, value): (String, String) = item.extract()?;
        builder = builder.user_agent_hint(name, value);
    }
    Ok(builder)
}

/// `builder` sharing the `HintMemory` that `memory` holds.
fn remembering(builder: SessionBuilder, memory: &Bound<'_, PyAny>) -> PyResult<SessionBuilder> {
    Ok(builder.hint_memory(&memory.cast::<HintMemory>()?.get().inner))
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

pub(crate) fn seconds(value: &Bound<'_, PyAny>) -> PyResult<Duration> {
    let seconds: f64 = value.extract()?;
    crate::builder::duration(seconds)
        .ok_or_else(|| PyValueError::new_err(format!("not a duration in seconds: {seconds}")))
}

fn bytes(value: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(text) = value.cast::<PyString>() {
        return Ok(text.to_str()?.as_bytes().to_vec());
    }
    Ok(value.cast::<PyBytes>()?.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use super::{Held, Mutex};
    use crate::process::Owner;

    #[test]
    #[expect(
        clippy::mem_forget,
        reason = "a lock guard never released is what a child inherits from a parent thread that held it at the fork"
    )]
    fn a_forked_child_closes_and_drops_its_parents_session_without_taking_its_lock() {
        let held = Arc::new(Held {
            session: Mutex::new(None),
            owner: Owner::another_process(),
        });
        std::mem::forget(held.session.lock());
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            held.close();
            drop(held);
            done.send(()).unwrap();
        });
        let waited = finished.recv_timeout(Duration::from_secs(5));
        assert!(
            waited.is_ok(),
            "close or drop waited on a lock held at the fork"
        );
    }
}
