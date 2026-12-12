use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyMapping, PyString, PyTuple};
use serde_json::value::RawValue;
use twinr::RequestBuilder;

use crate::options::seconds;

/// Applies a request's keyword arguments, as every request method of both sessions takes them.
pub(crate) fn apply(
    mut request: RequestBuilder,
    options: Option<&Bound<'_, PyDict>>,
) -> PyResult<RequestBuilder> {
    let given = options.into_iter().flatten();
    for (key, value) in given.filter(|(_, value)| !value.is_none()) {
        request = match key.extract::<String>()?.as_str() {
            "headers" => headers(request, &value)?,
            "params" => request.query(pairs(&value)?),
            "data" => match raw(&value) {
                Some(body) => request.body(body?),
                None => request.form(pairs(&value)?),
            },
            "body" => request.body(raw(&value).unwrap_or_else(|| Err(not_bytes()))?),
            "json" => request.json(&*json(&value)?),
            "auth" => {
                let (user, password): (String, Option<String>) = value.extract()?;
                request.basic_auth(&user, password.as_deref())
            }
            "bearer" => request.bearer_auth(value.cast::<PyString>()?.to_str()?),
            "timeout" => request.timeout(seconds(&value)?),
            "allow_redirects" => request.follow_redirects(value.extract()?),
            "max_redirects" => request.max_redirects(value.extract()?),
            key => {
                let reason = format!("request got an unexpected keyword argument '{key}'");
                return Err(PyTypeError::new_err(reason));
            }
        };
    }
    Ok(request)
}

fn headers(mut request: RequestBuilder, given: &Bound<'_, PyAny>) -> PyResult<RequestBuilder> {
    for item in given.cast::<PyMapping>()?.items()?.iter() {
        let (name, value): (Bound<'_, PyString>, Bound<'_, PyAny>) = item.extract()?;
        let value = raw(&value).unwrap_or_else(|| Err(not_bytes()))?;
        request = request.header(name.to_str()?, value);
    }
    Ok(request)
}

/// Pairs from a mapping or a sequence of pairs; a value that is not a string is written with
/// `str()`, as `requests` does.
fn pairs(given: &Bound<'_, PyAny>) -> PyResult<Vec<(String, String)>> {
    let items = match given.cast::<PyMapping>() {
        Ok(mapping) => mapping.items()?.into_any(),
        Err(_) => given.clone(),
    };
    let text =
        |each: Bound<'_, PyAny>| -> PyResult<String> { Ok(each.str()?.to_str()?.to_owned()) };
    let mut pairs = Vec::new();
    for item in items.try_iter()? {
        let item = item?;
        let pair = item.cast::<PyTuple>().map_err(|_| {
            PyTypeError::new_err("expected a mapping or a sequence of (name, value) pairs")
        })?;
        let (name, value): (Bound<'_, PyAny>, Bound<'_, PyAny>) = pair.extract()?;
        pairs.push((text(name)?, text(value)?));
    }
    Ok(pairs)
}

pub(crate) fn raw(value: &Bound<'_, PyAny>) -> Option<PyResult<Vec<u8>>> {
    if let Ok(text) = value.cast::<PyString>() {
        return Some(text.to_str().map(|text| text.as_bytes().to_vec()));
    }
    let bytes = value.cast::<PyBytes>().ok()?;
    Some(Ok(bytes.as_bytes().to_vec()))
}

fn not_bytes() -> PyErr {
    PyTypeError::new_err("expected str or bytes")
}

fn json(value: &Bound<'_, PyAny>) -> PyResult<Box<RawValue>> {
    let py = value.py();
    let options = PyDict::new(py);
    options.set_item(intern!(py, "separators"), (",", ":"))?;
    options.set_item(intern!(py, "ensure_ascii"), false)?;
    let module = py.import(intern!(py, "json"))?;
    let text: String = module
        .call_method(intern!(py, "dumps"), (value,), Some(&options))?
        .extract()?;
    RawValue::from_string(text).map_err(|error| PyValueError::new_err(error.to_string()))
}
