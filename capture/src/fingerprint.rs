//! JA3, JA4 and Akamai fingerprints of a capture.

use boring::hash::{MessageDigest, hash};
use boring::sha::sha256;
use serde::{Deserialize, Serialize};
use twinr_tls::hello::{is_grease, kind};

use crate::http2::{Body, Frame};
use crate::tls::{ClientHello, Codepoint, ExtensionBody, ExtensionView, Hex};

const ACK: u8 = 0x1;

/// The fingerprints of one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprints {
    /// JA3: `version,ciphers,extensions,groups,point formats` in decimal, GREASE removed.
    pub ja3: String,
    /// MD5 of [`Fingerprints::ja3`], which changes when the client permutes its extensions.
    pub ja3_hash: String,
    /// [`Fingerprints::ja3`] with the extensions sorted, stable across a client's permutations.
    pub ja3_sorted: String,
    /// MD5 of [`Fingerprints::ja3_sorted`].
    pub ja3_sorted_hash: String,
    /// The JA4 TLS client fingerprint, as sent over TCP.
    pub ja4: String,
    /// The Akamai HTTP/2 fingerprint, when the client sent a whole request.
    pub akamai: Option<String>,
}

impl Fingerprints {
    /// Fingerprints `hello` and, when the client sent a whole request that decoded, its frames.
    #[must_use]
    pub fn new(hello: &ClientHello, request: Option<&[Frame]>) -> Self {
        let (ja3, ja3_sorted) = (ja3(hello, false), ja3(hello, true));
        Self {
            ja3_hash: md5(&ja3),
            ja3_sorted_hash: md5(&ja3_sorted),
            ja3,
            ja3_sorted,
            ja4: ja4(hello),
            akamai: request.and_then(akamai),
        }
    }
}

/// JA3 is defined as MD5, never relied on for security. BoringSSL fails only to allocate.
fn md5(text: &str) -> String {
    let digest = hash(MessageDigest::md5(), text.as_bytes());
    digest.map_or_else(|_| String::new(), |digest| Hex(digest.to_vec()).to_string())
}

fn without_grease(values: impl IntoIterator<Item = u16>) -> Vec<u16> {
    values
        .into_iter()
        .filter(|value| !is_grease(*value))
        .collect()
}

fn ciphers_and_extensions(hello: &ClientHello) -> (Vec<u16>, Vec<u16>) {
    let extensions = hello.extensions().iter().map(|extension| extension.kind);
    (
        without_grease(hello.cipher_suites.iter().copied()),
        without_grease(extensions),
    )
}

/// The non-GREASE values of the client's `kind` list extension, when all of it parsed.
fn list(hello: &ClientHello, kind: u16) -> Vec<u16> {
    let extension = hello
        .extensions()
        .iter()
        .find(|extension| extension.kind == kind);
    match extension.map(|extension| ExtensionView::new(extension).body) {
        Some(
            ExtensionBody::Groups(list)
            | ExtensionBody::Algorithms(list)
            | ExtensionBody::Versions(list),
        ) => {
            let values = list.into_iter().filter_map(|codepoint| match codepoint {
                Codepoint::Value(value) => Some(value),
                Codepoint::Grease => None,
            });
            values.collect()
        }
        Some(ExtensionBody::Formats(formats)) => formats.into_iter().map(u16::from).collect(),
        Some(_) | None => Vec::new(),
    }
}

/// `sorted` orders the extensions by type, undoing the per-connection permutation Chrome applies.
fn ja3(hello: &ClientHello, sorted: bool) -> String {
    let (ciphers, mut extensions) = ciphers_and_extensions(hello);
    if sorted {
        extensions.sort_unstable();
    }
    let groups = list(hello, kind::SUPPORTED_GROUPS);
    let formats = list(hello, kind::EC_POINT_FORMATS);
    let fields = [ciphers, extensions, groups, formats].map(|values| {
        let values: Vec<String> = values.iter().map(u16::to_string).collect();
        values.join("-")
    });
    format!("{},{}", hello.legacy_version, fields.join(","))
}

/// JA4 (FoxIO): `t{version}{sni}{ciphers}{extensions}{alpn}_{cipher hash}_{extension hash}`, with
/// GREASE ignored everywhere, including inside `signature_algorithms`, as the specification says.
fn ja4(hello: &ClientHello) -> String {
    let (ciphers, extensions) = ciphers_and_extensions(hello);
    let sni = if hello.extension(kind::SERVER_NAME).is_some() {
        'd'
    } else {
        'i'
    };
    let head = format!(
        "t{}{sni}{:02}{:02}{}",
        version(hello),
        ciphers.len().min(99),
        extensions.len().min(99),
        alpn(hello)
    );
    let hashed = extensions
        .into_iter()
        .filter(|kind| ![kind::SERVER_NAME, kind::ALPN].contains(kind));
    let algorithms = list(hello, kind::SIGNATURE_ALGORITHMS);
    let (cipher_hash, extension_hash) = (
        truncated_hash(ciphers, &[]),
        truncated_hash(hashed.collect(), &algorithms),
    );
    format!("{head}_{cipher_hash}_{extension_hash}")
}

/// The highest version in a fully valid `supported_versions`, else `legacy_version`.
fn version(hello: &ClientHello) -> &'static str {
    let versions = list(hello, kind::SUPPORTED_VERSIONS);
    match versions.into_iter().max().unwrap_or(hello.legacy_version) {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

/// The first and last characters of the first ALPN protocol, or of its hex when either is not
/// alphanumeric. The extension holds the list's 16-bit length, then each protocol's 8-bit length.
fn alpn(hello: &ClientHello) -> String {
    let first = hello.extension(kind::ALPN).and_then(|data| {
        let (&[_, _, length], protocols) = data.split_first_chunk::<3>()?;
        protocols.get(..usize::from(length))
    });
    match first.map(|protocol| (protocol.first(), protocol.last())) {
        Some((Some(&head), Some(&tail)))
            if head.is_ascii_alphanumeric() && tail.is_ascii_alphanumeric() =>
        {
            format!("{}{}", char::from(head), char::from(tail))
        }
        Some((Some(&head), Some(&tail))) => format!("{:x}{:x}", head >> 4, tail & 0x0f),
        _ => "00".to_owned(),
    }
}

/// The first 12 hex digits of the SHA-256 of `values` sorted, as comma-separated hex, then `_` and
/// `algorithms` in wire order when there are any; twelve zeros without values.
fn truncated_hash(mut values: Vec<u16>, algorithms: &[u16]) -> String {
    if values.is_empty() {
        return "000000000000".to_owned();
    }
    values.sort_unstable();
    let hex = |list: &[u16]| {
        let digits: Vec<String> = list.iter().map(|value| format!("{value:04x}")).collect();
        digits.join(",")
    };
    let mut text = hex(&values);
    if !algorithms.is_empty() {
        text = format!("{text}_{}", hex(algorithms));
    }
    Hex(sha256(text.as_bytes()).into_iter().take(6).collect()).to_string()
}

/// The Akamai HTTP/2 fingerprint of the frames through the first request: the first non-ACK
/// SETTINGS on stream 0 as `id:value` joined by `;`, the connection window increment or `00`,
/// PRIORITY frames as `stream:exclusive:depends_on:weight` joined by `,` or `0`, and the
/// pseudo-headers' first letters in order, such as `m,a,s,p`.
fn akamai(frames: &[Frame]) -> Option<String> {
    let request = frames.iter().find_map(|frame| frame.body.header_block())?;
    let (mut settings, mut window, mut priorities) = (None, None, Vec::new());
    for frame in frames {
        match (&frame.body, frame.stream_id) {
            (Body::Settings(values), 0) if settings.is_none() && frame.flags & ACK == 0 => {
                let pairs: Vec<String> = values
                    .iter()
                    .map(|setting| format!("{}:{}", setting.id, setting.value))
                    .collect();
                settings = Some(pairs.join(";"));
            }
            (Body::Increment(increment), 0) if window.is_none() => {
                window = Some(increment.to_string());
            }
            (Body::Priority(priority), stream) => priorities.push(format!(
                "{stream}:{}:{}:{}",
                u8::from(priority.exclusive),
                priority.depends_on,
                priority.weight
            )),
            _ => {}
        }
    }
    if priorities.is_empty() {
        priorities.push("0".to_owned());
    }
    let letters: Vec<&str> = request
        .fields
        .iter()
        .filter_map(|field| field.name.strip_prefix(':')?.get(..1))
        .collect();
    let (settings, window) = (
        settings.unwrap_or_default(),
        window.unwrap_or_else(|| "00".to_owned()),
    );
    Some(format!(
        "{settings}|{window}|{}|{}",
        priorities.join(","),
        letters.join(",")
    ))
}

#[cfg(test)]
mod tests {
    use twinr_tls::hello::Extension;

    use super::{akamai, ja4, truncated_hash};
    use crate::capture::tests::chromium_156;
    use crate::http2::{Body, Frame, HeaderBlock, Priority, Setting};
    use crate::tls::ClientHello;

    #[test]
    fn akamai_takes_the_first_non_ack_settings_on_stream_zero_and_every_priority() {
        let frame = |flags, stream_id, body| Frame {
            kind: 0,
            name: String::new(),
            flags,
            stream_id,
            length: 0,
            body,
        };
        let settings = |flags, stream_id, values: &[(u16, u32)]| {
            let values = values.iter().map(|&(id, value)| Setting { id, value });
            frame(flags, stream_id, Body::Settings(values.collect()))
        };
        let priority = Priority {
            exclusive: false,
            depends_on: 0,
            weight: 201,
        };
        let headers = frame(4, 1, Body::Headers(HeaderBlock::default()));
        let frames = [
            settings(1, 0, &[]),
            settings(0, 3, &[(1, 1)]),
            settings(0, 0, &[(2, 0)]),
            settings(0, 0, &[(3, 3)]),
            frame(0, 3, Body::Priority(priority)),
            headers.clone(),
        ];
        assert_eq!(akamai(&frames).as_deref(), Some("2:0|00|3:0:0:201|"));
        let empty_first = [settings(0, 0, &[]), settings(0, 0, &[(2, 0)]), headers];
        assert_eq!(akamai(&empty_first).as_deref(), Some("|00|0|"));
    }

    #[test]
    fn the_ja4_version_comes_from_a_fully_valid_supported_versions_only() {
        let (_, _, chromium) = chromium_156().remove(0);
        let with_versions = |data| {
            let extensions = Some(vec![Extension { kind: 43, data }]);
            ja4(&ClientHello {
                extensions,
                ..chromium.clone()
            })
        };
        assert!(with_versions(vec![2, 3, 4]).starts_with("t13i"));
        for broken in [vec![2, 3, 4, 0xff], vec![3, 3, 4, 3], vec![4, 3, 4]] {
            assert!(with_versions(broken).starts_with("t12i"));
        }
    }

    #[test]
    fn ja4_extension_hashes_match_the_specification_examples() {
        let extensions = vec![
            0x001b, 0x0033, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01,
            0x000b, 0x000a, 0x0015,
        ];
        let algorithms = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        assert_eq!(
            truncated_hash(extensions.clone(), &algorithms),
            "e5627efa2ab1"
        );
        assert_eq!(truncated_hash(extensions, &[]), "6d807ffa2a79");
        assert_eq!(truncated_hash(Vec::new(), &[]), "000000000000");
    }
}
