use serde::{Deserialize, Serialize};

use crate::Error;
use crate::fingerprint::Fingerprints;
use crate::http1::Http1Request;
use crate::http2::Http2Capture;
use crate::tls::{ClientHello, HelloRecords, TlsCapture};

const WIDTH: usize = 240;

/// Everything one connection showed of its client, in the golden format of `profiles/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    /// The browser build that connected, as its `--version` prints it, when the capture
    /// server was told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<String>,
    /// JA3, JA4 and Akamai fingerprints; `None` over plain `http`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprints: Option<Fingerprints>,
    /// The raw ClientHello records and the view parsed from them; `None` over plain `http`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsCapture>,
    /// The client's HTTP/2, or `None` when the handshake failed or it did not negotiate h2.
    pub http2: Option<Http2Capture>,
    /// Every request the client sent over HTTP/1.1, after negotiating `http/1.1` or over plain
    /// `http`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http1: Option<Vec<Http1Request>>,
    /// Why the connection ended before its first request was answered; the fields above hold
    /// what arrived first.
    pub error: Option<String>,
}

impl Capture {
    /// Assembles a capture from what the server read and the error that cut it short. Without a
    /// whole, decoded request it has no Akamai fingerprint, and [`Capture::error`] says why.
    ///
    /// # Errors
    ///
    /// [`Error::Fingerprint`] if hashing a fingerprint fails.
    pub fn new(
        records: &HelloRecords,
        hello: &ClientHello,
        http2: Option<Vec<u8>>,
        error: Option<Error>,
    ) -> Result<Self, Error> {
        let (http2, verdict) = http2.map(Http2Capture::decode).unzip();
        let request = http2
            .as_ref()
            .filter(|_| matches!(verdict, Some(Ok(()))))
            .map(|http2| http2.frames.as_slice());
        Ok(Self {
            browser: None,
            fingerprints: Some(Fingerprints::new(hello, request)?),
            tls: Some(TlsCapture::new(records, hello)),
            http2,
            http1: None,
            error: error
                .or(verdict.and_then(Result::err))
                .map(|error| error.to_string()),
        })
    }

    /// The capture as pretty JSON, with short arrays and objects folded onto one line.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] if serialization fails.
    pub fn to_json(&self) -> Result<String, Error> {
        Ok(fold(&serde_json::to_string_pretty(self)?))
    }

    /// Reads a capture written by [`Capture::to_json`].
    ///
    /// # Errors
    ///
    /// [`Error::Json`] if `text` is not a capture.
    pub fn from_json(text: &str) -> Result<Self, Error> {
        Ok(serde_json::from_str(text)?)
    }

    /// A capture of plain `http`, which has no TLS, holding the HTTP/1.1 `requests` read before
    /// `error` cut the connection short.
    #[must_use]
    pub fn plain(requests: Vec<Http1Request>, error: Option<&Error>) -> Self {
        Self {
            browser: None,
            fingerprints: None,
            tls: None,
            http2: None,
            http1: Some(requests),
            error: error.map(ToString::to_string),
        }
    }

    /// The first request's value of header `name`, if the client sent one. Over HTTP/1.1, the
    /// name matches without case and `:path` is the request target.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        if let Some(first) = self.http1.as_ref().and_then(|requests| requests.first()) {
            return match name {
                ":path" => Some(first.target()),
                _ => first.header(name),
            };
        }
        let request = self.http2.as_ref()?.request()?;
        let field = request.fields.iter().find(|field| field.name == name)?;
        Some(field.value.as_str())
    }
}

pub(crate) fn fold(pretty: &str) -> String {
    let mut groups: Vec<(String, Vec<String>, bool)> = vec![(String::new(), Vec::new(), false)];
    for line in pretty.lines() {
        let closes = groups.len() > 1 && line.trim_start().starts_with(['}', ']']);
        if let Some((opening, members, foldable)) = groups.pop_if(|_| closes)
            && let Some((_, parent, parent_foldable)) = groups.last_mut()
        {
            let inline: Vec<&str> = members.iter().map(|member| member.trim_start()).collect();
            let joined = format!("{opening}{}{}", inline.join(" "), line.trim_start());
            let folded = (foldable && joined.len() <= WIDTH).then_some(joined);
            *parent_foldable &= folded.is_some();
            let unfolded = [opening]
                .into_iter()
                .chain(members)
                .chain([line.to_owned()]);
            match folded {
                Some(one_line) => parent.push(one_line),
                None => parent.extend(unfolded),
            }
        } else if line.ends_with(['{', '[']) {
            groups.push((line.to_owned(), Vec::new(), true));
        } else if let Some((_, members, _)) = groups.last_mut() {
            members.push(line.to_owned());
        }
    }
    let lines: Vec<String> = groups.into_iter().flat_map(|(_, lines, _)| lines).collect();
    lines.join("\n") + "\n"
}

#[cfg(test)]
pub(crate) mod tests {
    use twinr::tls::hello::read_client_hello;

    use super::Capture;
    use crate::tls::{ClientHello, HelloRecords};

    const CHROMIUM_156: [&str; 2] = [
        include_str!("../../twinr/profiles/chrome/156.capture.json"),
        include_str!("../../twinr/profiles/chrome/156.capture-2.json"),
    ];

    pub(crate) fn chromium_156() -> Vec<(Capture, HelloRecords, ClientHello)> {
        let read = |text| {
            let capture = Capture::from_json(text).unwrap();
            let records = capture.tls.as_ref().unwrap().records.0.as_slice();
            let records = read_client_hello(&mut &*records).unwrap();
            let hello = ClientHello::parse(&records.message).unwrap();
            (capture, records, hello)
        };
        CHROMIUM_156.map(read).into()
    }

    #[test]
    fn saved_captures_rebuild_from_their_raw_bytes_with_their_fingerprints() {
        let mut rebuilt = Vec::new();
        for (text, (saved, records, hello)) in CHROMIUM_156.iter().zip(chromium_156()) {
            assert_eq!(hello.to_bytes().unwrap(), records.message);
            let raw = saved.http2.as_ref().map(|http2| http2.raw.0.clone());
            let mut capture = Capture::new(&records, &hello, raw, None).unwrap();
            capture.browser.clone_from(&saved.browser);
            assert_eq!(capture, saved);
            assert_eq!(capture.to_json().unwrap(), *text);
            let fingerprints = capture.fingerprints.as_ref().unwrap();
            assert_eq!(fingerprints.ja4, "t13d1517h2_8daaf6152771_cb7bf5808d99");
            let sorted = &fingerprints.ja3_sorted_hash;
            assert_eq!(sorted, "bd4930bd9b000ee684830e44bab76fdf");
            let akamai = fingerprints.akamai.as_deref();
            assert_eq!(
                akamai,
                Some("1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p")
            );
            rebuilt.push(capture);
        }
        let ja3_hash = |capture: &Capture| capture.fingerprints.clone().unwrap().ja3_hash;
        assert_eq!(ja3_hash(&rebuilt[0]), "83a417674ded1741d6e1d447bf67602f");
        assert_ne!(ja3_hash(&rebuilt[0]), ja3_hash(&rebuilt[1]));
        assert_eq!(rebuilt[0].http2, rebuilt[1].http2);
    }

    #[test]
    fn an_undecodable_request_has_no_akamai_fingerprint() {
        let (saved, records, hello) = chromium_156().remove(0);
        let http2 = saved.http2.unwrap();
        let mut corrupt = http2.raw.0;
        let block = corrupt.len() - http2.frames.last().unwrap().length + 5;
        corrupt[block] = 0xbf;
        let capture = Capture::new(&records, &hello, Some(corrupt), None).unwrap();
        assert_eq!(capture.fingerprints.unwrap().akamai, None);
        assert!(capture.error.unwrap().contains("hpack"));
        assert_eq!(capture.http2.unwrap().request().unwrap().fields, []);
    }
}
