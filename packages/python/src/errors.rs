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

#[expect(
    clippy::too_many_lines,
    reason = "one arm per twinr::Error variant, so a new variant fails to compile here"
)]
fn parts<'py>(py: Python<'py>, error: &Error) -> PyResult<(&'static str, Fields<'py>)> {
    Ok(match error {
        Error::PersonaJson(_) => ("PersonaJson", vec![]),
        Error::InvalidPersona(_) => ("InvalidPersona", vec![]),
        Error::NoBrowser => ("NoBrowser", vec![]),
        Error::NoOs => ("NoOs", vec![]),
        Error::NoProfile {
            browser,
            os,
            version,
            oldest,
            newest,
        } => (
            "NoProfile",
            vec![
                ("browser", browser.key().into_bound_py_any(py)?),
                ("os", os.key().into_bound_py_any(py)?),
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
        Error::Http1 { origin, persona } => (
            "Http1",
            vec![
                ("origin", origin.into_bound_py_any(py)?),
                ("persona", persona.into_bound_py_any(py)?),
            ],
        ),
        Error::H1(_) => ("H1", vec![]),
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
        Error::InvalidBody(_) => ("InvalidBody", vec![]),
        Error::Cookie(_) => ("Cookie", vec![]),
        Error::Checkpoint(_) => ("Checkpoint", vec![]),
        Error::PrivateAddress { host, via } => (
            "PrivateAddress",
            vec![
                ("host", host.into_bound_py_any(py)?),
                ("via", via.into_bound_py_any(py)?),
            ],
        ),
        Error::Overloaded { site, lane } => (
            "Overloaded",
            vec![
                ("site", site.into_bound_py_any(py)?),
                ("lane", lane.into_bound_py_any(py)?),
            ],
        ),
    })
}
