use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use twinr::RequestBuilder;

use crate::options::{no_redirect, seconds};

/// `request` with the settings of its own that `options` gives it in place of the session's.
pub(crate) fn asked(
    mut request: RequestBuilder,
    options: Option<&Bound<'_, PyDict>>,
) -> PyResult<RequestBuilder> {
    let given = options.into_iter().flatten();
    for (key, value) in given.filter(|(_, value)| !value.is_none()) {
        request = match key.extract::<String>()?.as_str() {
            "timeout" => request.timeout(seconds(&value)?),
            "proxy" => request.proxy(value.extract::<String>()?),
            "redirect" => {
                let name: String = value.extract()?;
                let policy = crate::builder::redirect(&name).ok_or_else(|| no_redirect(&name))?;
                request.redirect_policy(policy)
            }
            key => {
                let reason = format!("request() got an unexpected keyword argument '{key}'");
                return Err(PyTypeError::new_err(reason));
            }
        };
    }
    Ok(request)
}
