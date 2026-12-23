use napi::{Result, Status};

use crate::limiter::{count, seconds};
use crate::session::SessionOptions;

pub(crate) fn resolve_addresses(host: &str, addresses: &[String]) -> Result<Vec<std::net::IpAddr>> {
    crate::builder::addresses(addresses).ok_or_else(|| {
        let reason = format!("resolve: {host} needs IP addresses, not {addresses:?}");
        napi::Error::new(Status::InvalidArg, reason)
    })
}

pub(crate) fn identity(
    mut builder: twinr::SessionBuilder,
    options: &SessionOptions,
) -> twinr::SessionBuilder {
    if let Some(browser) = options.browser {
        builder = builder.browser(browser.into());
    }
    if let Some(os) = options.os {
        builder = builder.os(os.into());
    }
    if let Some(agent) = &options.user_agent {
        builder = builder.user_agent(agent);
    }
    if let Some(data) = &options.user_agent_data {
        builder = builder.user_agent_data(data);
    }
    for (name, value) in options.user_agent_hints.iter().flatten() {
        builder = builder.user_agent_hint(name, value);
    }
    builder
}

pub(crate) fn limits(
    mut builder: twinr::SessionBuilder,
    options: &SessionOptions,
) -> Result<twinr::SessionBuilder> {
    if let Some(timeout) = options.timeout {
        builder = builder.timeout(seconds("timeout", timeout)?);
    }
    if let Some(timeout) = options.connect_timeout {
        builder = builder.connect_timeout(seconds("connectTimeout", timeout)?);
    }
    if let Some(timeout) = options.idle_timeout {
        builder = builder.idle_timeout(seconds("idleTimeout", timeout)?);
    }
    if let Some(timeout) = options.body_idle_timeout {
        builder = builder.body_idle_timeout(seconds("bodyIdleTimeout", timeout)?);
    }
    if let Some(bytes) = options.max_body_size {
        builder = builder.max_body_size(count("maxBodySize", bytes)?);
    }
    if let Some(max) = options.max_redirects {
        builder = builder.max_redirects(count("maxRedirects", max)?);
    }
    let sensitive = options.sensitive_headers.as_deref().unwrap_or_default();
    builder = crate::builder::redirected(builder, options.redirect.as_deref(), sensitive)
        .ok_or_else(|| napi::Error::new(Status::InvalidArg, "redirect: no such policy"))?;
    if let Some(retries) = options.retries {
        let retries = u32::try_from(count("retries", retries)?).unwrap_or(u32::MAX);
        builder = builder.retries(retries);
    }
    if let Some(connections) = options.max_connections {
        builder = builder.max_connections(count("maxConnections", connections)?);
    }
    Ok(builder)
}

/// `request` with a timeout and a redirect policy of its own where given.
pub(crate) fn asked(
    mut request: twinr::RequestBuilder,
    timeout: Option<f64>,
    redirect: Option<&str>,
) -> Result<twinr::RequestBuilder> {
    if let Some(timeout) = timeout {
        request = request.timeout(seconds("timeout", timeout)?);
    }
    if let Some(name) = redirect {
        let policy = crate::builder::redirect(name)
            .ok_or_else(|| napi::Error::new(Status::InvalidArg, "redirect: no such policy"))?;
        request = request.redirect_policy(policy);
    }
    Ok(request)
}
