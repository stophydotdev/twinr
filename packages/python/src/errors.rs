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

/// The attributes `name = value, ...` as [`Fields`], returning early when one fails to convert.
macro_rules! fields {
    ($py:ident; $($name:ident = $value:expr),* $(,)?) => {
        vec![$((stringify!($name), $value.into_bound_py_any($py)?)),*]
    };
}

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
            fields!(py; browser = browser.key(), os = os.key(), version = version, oldest = oldest, newest = newest),
        ),
        Error::UserAgent(why) => ("UserAgent", unmatched(py, why)?),
        Error::InvalidLocale(_) => ("InvalidLocale", vec![]),
        Error::Conflict(_) => ("Conflict", vec![]),
        Error::Tls(_) => ("Tls", vec![]),
        Error::InvalidUrl(_) => ("InvalidUrl", vec![]),
        Error::UnsupportedScheme(_) => ("UnsupportedScheme", vec![]),
        Error::InvalidProxy(_) => ("InvalidProxy", vec![]),
        Error::ProxyTls(_) => ("ProxyTls", vec![]),
        Error::ProxyRefused(status) => ("ProxyRefused", fields!(py; status = status)),
        Error::ProxyFailed(_) => ("ProxyFailed", vec![]),
        Error::PrivateAddress { host, via } => {
            ("PrivateAddress", fields!(py; host = host, via = via))
        }
        Error::NoSuchHost { host } => ("NoSuchHost", fields!(py; host = host)),
        Error::ResolverUnavailable { host, .. } => {
            ("ResolverUnavailable", fields!(py; host = host))
        }
        Error::Io(_) => ("Io", vec![]),
        Error::ConnectTimeout { origin } => ("ConnectTimeout", fields!(py; origin = origin)),
        Error::Timeout => ("Timeout", vec![]),
        Error::HeaderTimeout => ("HeaderTimeout", vec![]),
        Error::BodyIdleTimeout(_) => ("BodyIdleTimeout", vec![]),
        Error::Cancelled { status } => ("Cancelled", fields!(py; status = status)),
        Error::BodyBudgetExceeded {
            limit,
            requested,
            available,
        } => (
            "BodyBudgetExceeded",
            fields!(py; limit = limit, requested = requested, available = available),
        ),
        Error::Overloaded { site, lane } => ("Overloaded", fields!(py; site = site, lane = lane)),
        Error::BodyTooLarge { limit } => ("BodyTooLarge", fields!(py; limit = limit)),
        Error::Http1 { origin, persona } => {
            ("Http1", fields!(py; origin = origin, persona = persona))
        }
        Error::H1(_) => ("H1", vec![]),
        Error::H2(_) => ("H2", vec![]),
        Error::TooManyRedirects(limit) => ("TooManyRedirects", fields!(py; limit = limit)),
        Error::Decode { coding, reason } => {
            ("Decode", fields!(py; coding = coding, reason = reason))
        }
        Error::InvalidHeader(_) => ("InvalidHeader", vec![]),
        Error::Cookie(_) => ("Cookie", vec![]),
        Error::Checkpoint(_) => ("Checkpoint", vec![]),
        Error::NotCached => ("NotCached", vec![]),
        Error::Blocked => ("Blocked", vec![]),
        Error::Upload(_) => ("Upload", vec![]),
        Error::UploadSpent => ("UploadSpent", vec![]),
        Error::NoPage => ("NoPage", vec![]),
        Error::NoSubresources { persona } => ("NoSubresources", fields!(py; persona = persona)),
        Error::Cors {
            origin,
            status,
            reason,
        } => (
            "Cors",
            fields!(py; origin = origin, status = status, reason = reason.to_string()),
        ),
        Error::Json(_) => ("Json", vec![]),
        Error::WebSocket(_) => ("WebSocket", vec![]),
        _ => ("Error", vec![]),
    })
}

/// The attributes of a `UserAgent` error: `reason`, and `None` for what that reason does not name.
#[expect(
    clippy::match_same_arms,
    reason = "the wildcard arm is for reasons twinr adds later, and clippy::wildcard_enum_match_arm keeps the known ones out of it"
)]
fn unmatched<'py>(py: Python<'py>, why: &twinr::Unmatched) -> PyResult<Fields<'py>> {
    use twinr::Unmatched as U;
    let (product, base, persona, expected) = match why {
        U::Derived { product, base } => (Some(product.as_str()), Some(base.key()), None, None),
        U::UnknownOs { base } => (None, Some(base.key()), None, None),
        U::Differs { persona, expected } => {
            (None, None, Some(persona.as_str()), Some(expected.as_str()))
        }
        U::UnknownBrowser | U::Mobile | U::Hints(_) => (None, None, None, None),
        _ => (None, None, None, None),
    };
    Ok(
        fields!(py; reason = why.key(), product = product, base = base, persona = persona, expected = expected),
    )
}
