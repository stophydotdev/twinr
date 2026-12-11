use pyo3::prelude::*;
use pyo3::{IntoPyObjectExt, intern};
use twinr::Error;

/// The `twinr.errors` exception for `error`: the class named for its variant, with the
/// variant's fields as attributes.
pub(crate) fn to_py(error: &Error) -> PyErr {
    Python::attach(|py| instance(py, error).unwrap_or_else(|failed| failed))
}

fn instance(py: Python<'_>, error: &Error) -> PyResult<PyErr> {
    let (name, fields) = parts(py, error)?;
    let module = py.import(intern!(py, "twinr.errors"))?;
    let exception = module.getattr(name)?.call1((error.to_string(),))?;
    for (field, value) in fields {
        exception.setattr(field, value)?;
    }
    Ok(PyErr::from_value(exception))
}

type Fields<'py> = Vec<(&'static str, Bound<'py, PyAny>)>;

fn parts<'py>(py: Python<'py>, error: &Error) -> PyResult<(&'static str, Fields<'py>)> {
    Ok(match error {
        Error::PersonaJson(_) => ("PersonaJson", vec![]),
        Error::InvalidPersona(_) => ("InvalidPersona", vec![]),
        Error::NoBrowser => ("NoBrowser", vec![]),
        Error::NoOs => ("NoOs", vec![]),
        Error::NoProfile {
            browser,
            version,
            oldest,
            newest,
            ..
        } => (
            "NoProfile",
            vec![
                ("browser", browser.key().into_bound_py_any(py)?),
                ("version", version.into_bound_py_any(py)?),
                ("oldest", oldest.into_bound_py_any(py)?),
                ("newest", newest.into_bound_py_any(py)?),
            ],
        ),
        Error::InvalidLocale(_) => ("InvalidLocale", vec![]),
        Error::Conflict(_) => ("Conflict", vec![]),
        Error::Tls(_) => ("Tls", vec![]),
        Error::InvalidUrl(_) => ("InvalidUrl", vec![]),
        Error::UnsupportedScheme(_) => ("UnsupportedScheme", vec![]),
        Error::InvalidProxy(_) => ("InvalidProxy", vec![]),
        Error::ProxyRefused(status) => (
            "ProxyRefused",
            vec![("status", status.into_bound_py_any(py)?)],
        ),
        Error::ProxyFailed(_) => ("ProxyFailed", vec![]),
        Error::Io(_) => ("Io", vec![]),
        Error::ConnectTimeout { origin } => (
            "ConnectTimeout",
            vec![("origin", origin.into_bound_py_any(py)?)],
        ),
        Error::Timeout => ("Timeout", vec![]),
        Error::BodyTooLarge { limit } => (
            "BodyTooLarge",
            vec![("limit", limit.into_bound_py_any(py)?)],
        ),
        Error::Http1 { origin, .. } => ("Http1", vec![("origin", origin.into_bound_py_any(py)?)]),
        Error::H2(_) => ("H2", vec![]),
        Error::TooManyRedirects(limit) => (
            "TooManyRedirects",
            vec![("limit", limit.into_bound_py_any(py)?)],
        ),
        Error::Decode { coding, reason } => (
            "Decode",
            vec![
                ("coding", coding.into_bound_py_any(py)?),
                ("reason", reason.into_bound_py_any(py)?),
            ],
        ),
        Error::InvalidHeader(_) => ("InvalidHeader", vec![]),
        Error::Cookie(_) => ("Cookie", vec![]),
        Error::PrivateAddress { .. }
        | Error::Overloaded { .. }
        | Error::H1(_)
        | Error::Checkpoint(_) => ("Error", vec![]),
    })
}
