//! Turns the captures of one browser build into a browser profile: everything a capture shows
//! comes from the captures, and what none can show from a base profile.

mod headers;
mod http1;
mod http2;
mod os;
mod post;
mod subresources;
mod tls;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use twinr_h2::H2Spec;
use twinr_tls::TlsSpec;

use crate::capture::fold;
use crate::http2::HeaderBlock;
use crate::{Capture, Error};

pub use os::OsProfile;
pub use subresources::{SubresourceCapture, Subresources};

const DERIVED_HINTS: &str = "client hints: the build never repeated its navigation with them, so they follow the base profile with this build's versions";

/// What each operating system puts in a browser's headers, by placeholder: `user_agent_platform`
/// for the user agent's platform token, and header names for whole client hint values.
pub type OsValues = BTreeMap<String, BTreeMap<String, String>>;

/// A browser profile made from captures, and which capture it must match byte for byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    /// The profile JSON, its operating system's values as placeholders.
    pub json: String,
    /// The index of the golden capture: the first navigation sent without being asked for
    /// client hints.
    pub golden: usize,
    /// The index of the capture of the navigation over HTTP/1.1 by TLS, if any.
    pub http1_golden: Option<usize>,
    /// The index of the capture of the navigation over plain `http`, if any.
    pub plain_golden: Option<usize>,
    /// The index of the capture of a connection that resumed TLS 1.3, if any; only then does the
    /// profile resume.
    pub resumed_golden: Option<usize>,
    /// What the profile takes from elsewhere than the captures, one line each.
    pub notes: Vec<String>,
}

#[derive(Serialize)]
struct ProfileFile<'a> {
    browser: &'a str,
    version: &'a str,
    build: &'a str,
    locale: &'a str,
    timezone: &'a str,
    tls: TlsSpec,
    h2: H2Spec,
    headers: Headers,
}

#[derive(Deserialize)]
struct Base {
    browser: String,
    version: String,
    locale: String,
    timezone: String,
    tls: TlsSpec,
    h2: H2Spec,
    headers: Headers,
}

#[derive(Clone, Serialize, Deserialize)]
struct Headers {
    navigation: Vec<(String, Option<String>)>,
    client_hints: Vec<(String, String)>,
    post: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    navigation_post: Vec<(String, Option<String>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    http1: Vec<(String, Option<String>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    http1_insecure: Vec<(String, Option<String>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    http1_post: Vec<(String, Option<String>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    http1_insecure_post: Vec<(String, Option<String>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    websocket: Vec<(String, Option<String>)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    websocket_h2: Option<serde_json::Value>,
}

impl Profile {
    /// Makes a profile from `captures`, all of one browser build running on `os`, taken by a
    /// capture server that asked for client hints so the browser repeated its navigation with
    /// them.
    ///
    /// The captures decide the ClientHello, with its extension order and padding judged across
    /// every connection; the HTTP/2 SETTINGS, window update, priority and pseudo-header order;
    /// the navigation's headers, with `HeadlessChrome` in the user agent made `Chrome`; and the
    /// client hints, in the order and with the values the repeat sent; and the HTTP/1.1 templates
    /// over TLS and over plain `http` from the navigations made that way. `base`, profile JSON,
    /// lends what no capture shows: ALPS settings, the HPACK policy (checked against every field
    /// sent), the priority dependency rule, flow-control choices, locale and time zone, the slots
    /// of headers sent only sometimes, the form submission headers, the WebSocket handshake, and, from a build that never
    /// repeats its navigation, the client hints with this build's versions. Every value
    /// `os_values` lists for `os` becomes its placeholder.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] if `base` or `os_values` is not JSON of its kind, [`Error::Profile`] when
    /// `os_values` lacks `os`, the captures hold no plain navigation, show a headless brand, or
    /// send something the spec types or the base HPACK policy cannot describe.
    pub fn new(base: &str, os_values: &str, os: &str, captures: &[Capture]) -> Result<Self, Error> {
        let base: Base = serde_json::from_str(base)?;
        let os_values: OsValues = serde_json::from_str(os_values)?;
        let values = os_values
            .get(os)
            .ok_or_else(|| profile(&format!("no values for {os}")))?;
        let (golden, request, hinted) = navigations(captures)?;
        let golden_capture = captures
            .get(golden)
            .ok_or_else(|| profile("no golden capture"))?;
        let build = golden_capture.browser.as_deref().unwrap_or_default();
        let mut notes = Vec::new();
        let hints = if let Some(hinted) = hinted {
            headers::hints(hinted)
        } else if base.headers.client_hints.is_empty() {
            Vec::new()
        } else {
            notes.push(DERIVED_HINTS.to_owned());
            headers::derived_hints(request, &base.headers, build)
        };
        let mut headers = headers::templates(request, hints, &base.headers)?;
        let (http1_golden, plain_golden) = http1::templates(captures, &mut headers, &mut notes)?;
        post::templates(captures, &mut headers)?;
        headers::placeholders(&mut headers, values, &mut notes);
        let agent = request
            .fields
            .iter()
            .find(|field| field.name == "user-agent");
        let product = product_token(&base)?;
        let version = agent
            .and_then(|agent| agent.value.split(&product).nth(1))
            .and_then(|rest| rest.split_whitespace().next())
            .ok_or_else(|| profile(&format!("no {product} version in the user agent")))?;
        let http2 = golden_capture
            .http2
            .as_ref()
            .ok_or_else(|| profile("no HTTP/2"))?;
        let hellos = captures.iter().filter_map(|capture| capture.tls.as_ref());
        let first_visits: Vec<_> = hellos.filter(|hello| !tls::resumes(hello)).collect();
        let resumed_golden = captures.iter().position(|capture| {
            capture.error.is_none() && capture.tls.as_ref().is_some_and(tls::resumes)
        });
        let hello = golden_capture
            .tls
            .as_ref()
            .ok_or_else(|| profile("no TLS"))?;
        let file = ProfileFile {
            browser: &base.browser,
            version,
            build,
            locale: &base.locale,
            timezone: &base.timezone,
            tls: TlsSpec {
                resumption: resumed_golden.is_some(),
                ..tls::spec(hello, &first_visits, &base.tls)?
            },
            h2: http2::spec(http2, &base.h2)?,
            headers,
        };
        let json = fold(&serde_json::to_string_pretty(&file)?);
        Ok(Self {
            json,
            golden,
            http1_golden,
            plain_golden,
            resumed_golden,
            notes,
        })
    }
}

/// The product token before the version in the base's user agent, such as `Chrome/` or
/// `Firefox/`, which the captured user agent carries its version after.
fn product_token(base: &Base) -> Result<String, Error> {
    match base.browser.as_str() {
        "edge" => return Ok("Edg/".to_owned()),
        "opera" => return Ok("OPR/".to_owned()),
        _ => {}
    }
    let agent = base
        .headers
        .navigation
        .iter()
        .find(|(name, _)| name == "user-agent");
    let agent = agent
        .and_then(|(_, value)| value.as_deref())
        .unwrap_or_default();
    let before = agent.split(&format!("/{}", base.version)).next();
    let product = before.filter(|before| before.len() < agent.len());
    let product = product.and_then(|head| head.rsplit([' ', '(', ';']).next());
    let product = product.filter(|product| !product.is_empty());
    product
        .map(|product| format!("{product}/"))
        .ok_or_else(|| profile("the base user agent shows no product before its version"))
}

type Navigations<'a> = (usize, &'a HeaderBlock, Option<&'a HeaderBlock>);

/// The golden navigation, sent unasked, with its capture's index, and the navigation the browser
/// repeated with high-entropy client hints, if it did.
fn navigations(captures: &[Capture]) -> Result<Navigations<'_>, Error> {
    let navigations = captures.iter().enumerate().filter_map(|(index, capture)| {
        let request = capture.http2.as_ref()?.request()?;
        is_navigation(capture, request).then_some((index, request))
    });
    let asked = |block: &HeaderBlock| {
        let mut fields = block.fields.iter();
        fields.any(|field| headers::is_high_entropy_hint(&field.name))
    };
    let (golden, request) = navigations
        .clone()
        .find(|(_, block)| !asked(block))
        .ok_or_else(|| profile("no navigation without client hints"))?;
    let hinted = navigations
        .clone()
        .find(|(_, block)| asked(block))
        .map(|(_, block)| block);
    Ok((golden, request, hinted))
}

fn is_navigation(capture: &Capture, request: &HeaderBlock) -> bool {
    let header = |name: &str| {
        let field = request.fields.iter().find(|field| field.name == name);
        field.map(|field| field.value.as_str())
    };
    capture.error.is_none()
        && !capture.tls.as_ref().is_some_and(tls::resumes)
        && header(":method") == Some("GET")
        && header(":path") == Some("/")
        && header("sec-fetch-dest") == Some("document")
}

fn profile(reason: &str) -> Error {
    Error::Profile(reason.to_owned())
}

#[cfg(test)]
mod tests;
