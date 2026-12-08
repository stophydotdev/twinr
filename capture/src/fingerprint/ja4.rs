//! JA4 (FoxIO): `t{version}{sni}{cipher count}{extension count}{alpn}_{cipher hash}_{extension hash}`.
//!
//! GREASE is ignored everywhere, including inside `signature_algorithms`, as the JA4 specification requires.

use ring::digest::{SHA256, digest};

use crate::fingerprint::{listed, without_grease};
use crate::hex;
use crate::tls::ClientHello;
use crate::tls::codepoint::{ALPN, SERVER_NAME, SIGNATURE_ALGORITHMS, SUPPORTED_VERSIONS};
use crate::wire::{Reader, u16_list};

const NO_HASH: &str = "000000000000";

/// The JA4 fingerprint of `hello`, as sent over TCP.
#[must_use]
pub fn ja4(hello: &ClientHello) -> String {
    let ciphers = without_grease(hello.cipher_suites.iter().copied());
    let extensions = without_grease(hello.extensions.iter().map(|extension| extension.kind));
    let sni = if hello.extension(SERVER_NAME).is_some() {
        'd'
    } else {
        'i'
    };
    format!(
        "t{}{sni}{:02}{:02}{}_{}_{}",
        version(hello),
        ciphers.len().min(99),
        extensions.len().min(99),
        alpn(hello),
        cipher_hash(ciphers),
        extension_hash(extensions, &listed(hello, SIGNATURE_ALGORITHMS)),
    )
}

fn version(hello: &ClientHello) -> &'static str {
    let offered = hello
        .extension(SUPPORTED_VERSIONS)
        .and_then(|data| u16_list(Reader::new(data).vec8().ok()?).ok());
    let highest = offered
        .and_then(|versions| without_grease(versions).into_iter().max())
        .unwrap_or(hello.legacy_version);
    match highest {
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

fn alpn(hello: &ClientHello) -> String {
    let first = hello.extension(ALPN).and_then(|data| {
        let protocols = Reader::new(data).vec16().ok()?;
        Reader::new(protocols).vec8().ok()
    });
    let Some(protocol) = first else {
        return "00".to_owned();
    };
    match (protocol.first(), protocol.last()) {
        (Some(&head), Some(&tail))
            if head.is_ascii_alphanumeric() && tail.is_ascii_alphanumeric() =>
        {
            [char::from(head), char::from(tail)].iter().collect()
        }
        (Some(_), Some(_)) => {
            let digits = hex::encode(protocol);
            digits
                .chars()
                .take(1)
                .chain(digits.chars().last())
                .collect()
        }
        _ => "00".to_owned(),
    }
}

fn cipher_hash(mut ciphers: Vec<u16>) -> String {
    if ciphers.is_empty() {
        return NO_HASH.to_owned();
    }
    ciphers.sort_unstable();
    truncated_sha256(&hex_list(&ciphers))
}

fn extension_hash(extensions: Vec<u16>, algorithms: &[u16]) -> String {
    let mut hashed: Vec<u16> = extensions
        .into_iter()
        .filter(|kind| *kind != SERVER_NAME && *kind != ALPN)
        .collect();
    if hashed.is_empty() {
        return NO_HASH.to_owned();
    }
    hashed.sort_unstable();
    let mut text = hex_list(&hashed);
    if !algorithms.is_empty() {
        text.push('_');
        text.push_str(&hex_list(algorithms));
    }
    truncated_sha256(&text)
}

fn hex_list(values: &[u16]) -> String {
    values
        .iter()
        .map(|value| format!("{value:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn truncated_sha256(text: &str) -> String {
    let hash = digest(&SHA256, text.as_bytes());
    hex::encode(hash.as_ref().get(..6).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::{cipher_hash, extension_hash, ja4};
    use crate::golden;

    /// Checked against a separate Python implementation of the JA4 specification run on the same raw
    /// records. The cipher hash also matches the specification's published Chrome value.
    #[test]
    fn chromium_156_ja4_matches_an_independent_computation() {
        for (_, _, hello) in golden::chromium_156() {
            assert_eq!(ja4(&hello), "t13d1517h2_8daaf6152771_cb7bf5808d99");
        }
    }

    #[test]
    fn hashes_match_the_specification_examples() {
        let ciphers = vec![
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035,
        ];
        assert_eq!(cipher_hash(ciphers), "8daaf6152771");
        let extensions = vec![
            0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012,
            0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
        ];
        let algorithms = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        assert_eq!(
            extension_hash(extensions.clone(), &algorithms),
            "e5627efa2ab1"
        );
        assert_eq!(extension_hash(extensions, &[]), "6d807ffa2a79");
        assert_eq!(cipher_hash(Vec::new()), "000000000000");
    }
}
