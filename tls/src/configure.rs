//! Turns a [`TlsSpec`] into a BoringSSL client context, collecting every [`Gap`] on the way.

use boring::ssl::{SslCipher, SslConnectorBuilder, SslOptions, SslSignatureAlgorithm};

use crate::codepoint::{CipherSuite, ExtensionType, NamedGroup};
use crate::compress::{Brotli, Zlib};
use crate::error::{Error, Invalid};
use crate::gap::{self, Gap};
use crate::protocol::{CertCompression, PskMode, TlsVersion};
use crate::spec::{Extension, ExtensionOrder, Padding, TlsSpec};

/// BoringSSL's client order for TLS 1.3 suites on CPUs with AES instructions.
const BORING_TLS13_ORDER: [u16; 3] = [0x1301, 0x1302, 0x1303];

/// What a connection still sets per handshake, because BoringSSL only exposes it on the `SSL`.
pub(crate) struct PerConnection {
    pub(crate) server_name_indication: bool,
    pub(crate) ech_grease: bool,
}

pub(crate) fn configure(
    builder: &mut SslConnectorBuilder,
    spec: &TlsSpec,
) -> Result<PerConnection, Error> {
    validate(spec)?;
    let mut gaps = gap::presence_gaps(spec);
    builder.set_grease_enabled(spec.grease);
    builder.set_min_proto_version(Some(spec.min_version.boring()))?;
    builder.set_max_proto_version(Some(spec.max_version.boring()))?;
    cipher_suites(builder, spec, &mut gaps)?;
    if let Some((groups, shares)) = groups_and_shares(spec)
        && gap::default_key_shares(groups) != shares
    {
        gaps.push(Gap::KeyShares);
    }
    for extension in &spec.extensions {
        extension_settings(builder, extension, &mut gaps)?;
    }
    if spec.extension(ExtensionType(35)).is_none() {
        builder.set_options(SslOptions::NO_TICKET);
    }
    match spec.extension_order {
        ExtensionOrder::Permuted => builder.set_permute_extensions(true),
        ExtensionOrder::Listed if !gap::order_follows_boring(spec) => {
            gaps.push(Gap::ExtensionOrder);
        }
        ExtensionOrder::Listed => {}
    }
    let may_pad = !spec.grease && spec.extension_order == ExtensionOrder::Permuted;
    if spec.padding == Padding::To512 || may_pad {
        gaps.push(Gap::Padding);
    }
    if !gaps.is_empty() {
        return Err(Error::Unsupported(gaps));
    }
    Ok(PerConnection {
        server_name_indication: spec.extension(ExtensionType(0)).is_some(),
        ech_grease: spec.extension(ExtensionType(0xfe0d)).is_some(),
    })
}

fn validate(spec: &TlsSpec) -> Result<(), Invalid> {
    if spec.min_version > spec.max_version {
        return Err(Invalid::VersionRange);
    }
    let mut seen = Vec::with_capacity(spec.extensions.len());
    for extension in &spec.extensions {
        if seen.contains(&extension.kind()) {
            return Err(Invalid::DuplicateExtension(extension.kind()));
        }
        seen.push(extension.kind());
    }
    let Some((groups, shares)) = groups_and_shares(spec) else {
        return Ok(());
    };
    let mut offered = groups.iter();
    if shares
        .iter()
        .all(|share| offered.any(|group| group == share))
    {
        Ok(())
    } else {
        Err(Invalid::KeyShareNotOffered)
    }
}

fn groups_and_shares(spec: &TlsSpec) -> Option<(&[NamedGroup], &[NamedGroup])> {
    match (
        spec.extension(ExtensionType(10)),
        spec.extension(ExtensionType(51)),
    ) {
        (
            Some(Extension::SupportedGroups { groups }),
            Some(Extension::KeyShare { groups: shares }),
        ) => Some((groups, shares)),
        _ => None,
    }
}

fn is_tls13(suite: CipherSuite) -> bool {
    suite.0 >> 8 == 0x13
}

fn cipher_suites(
    builder: &mut SslConnectorBuilder,
    spec: &TlsSpec,
    gaps: &mut Vec<Gap>,
) -> Result<(), Error> {
    let tls13: Vec<u16> = spec
        .cipher_suites
        .iter()
        .take_while(|suite| is_tls13(**suite))
        .map(|suite| suite.0)
        .collect();
    let expected_tls13: &[u16] = if spec.max_version >= TlsVersion::Tls13 {
        &BORING_TLS13_ORDER
    } else {
        &[]
    };
    let tls12 = spec.cipher_suites.get(tls13.len()..).unwrap_or_default();
    if tls13 != expected_tls13 || tls12.iter().any(|suite| is_tls13(*suite)) {
        gaps.push(Gap::Tls13CipherSuites);
    }
    let mut names = Vec::with_capacity(tls12.len());
    for suite in tls12.iter().filter(|suite| !is_tls13(**suite)) {
        match SslCipher::from_value(suite.0) {
            Some(cipher) => names.push(cipher.name()),
            None => gaps.push(Gap::CipherSuite(*suite)),
        }
    }
    if !names.is_empty() {
        builder.set_strict_cipher_list(&names.join(":"))?;
    }
    Ok(())
}

fn extension_settings(
    builder: &mut SslConnectorBuilder,
    extension: &Extension,
    gaps: &mut Vec<Gap>,
) -> Result<(), Error> {
    match extension {
        Extension::SupportedGroups { groups } => {
            let unknown = groups
                .iter()
                .filter(|group| gap::group_name(**group).is_none());
            gaps.extend(unknown.copied().map(Gap::Group));
            let names: Vec<&str> = groups
                .iter()
                .filter_map(|group| gap::group_name(*group))
                .collect();
            builder.set_curves_list(&names.join(":"))?;
        }
        Extension::Alpn { protocols } => {
            let wire: Vec<u8> = protocols
                .iter()
                .flat_map(|protocol| {
                    let id = protocol.id();
                    u8::try_from(id.len()).into_iter().chain(id.iter().copied())
                })
                .collect();
            builder.set_alpn_protos(&wire)?;
        }
        Extension::StatusRequest => builder.enable_ocsp_stapling(),
        Extension::SignedCertificateTimestamp => builder.enable_signed_cert_timestamps(),
        Extension::SignatureAlgorithms { schemes } => {
            let schemes: Vec<SslSignatureAlgorithm> = schemes
                .iter()
                .map(|scheme| SslSignatureAlgorithm::from(scheme.0))
                .collect();
            if builder.set_verify_algorithm_prefs(&schemes).is_err() {
                gaps.push(Gap::SignatureSchemes);
            }
        }
        Extension::PskKeyExchangeModes { modes } if modes != &[PskMode::PskDheKe] => {
            gaps.push(Gap::PskModes);
        }
        Extension::CompressCertificate { algorithms } => {
            for algorithm in algorithms {
                decompressor(builder, *algorithm, gaps)?;
            }
        }
        Extension::ServerName
        | Extension::ExtendedMasterSecret
        | Extension::RenegotiationInfo
        | Extension::EcPointFormats
        | Extension::SessionTicket
        | Extension::PskKeyExchangeModes { .. }
        | Extension::SupportedVersions
        | Extension::KeyShare { .. }
        | Extension::ApplicationSettings { .. }
        | Extension::EncryptedClientHello
        | Extension::TrustAnchors { .. }
        | Extension::RecordSizeLimit { .. }
        | Extension::DelegatedCredentials { .. } => {}
    }
    Ok(())
}

fn decompressor(
    builder: &mut SslConnectorBuilder,
    algorithm: CertCompression,
    gaps: &mut Vec<Gap>,
) -> Result<(), Error> {
    match algorithm {
        CertCompression::Brotli => builder.add_certificate_compression_algorithm(Brotli)?,
        CertCompression::Zlib => builder.add_certificate_compression_algorithm(Zlib)?,
        CertCompression::Zstd => gaps.push(Gap::CertCompression(algorithm)),
    }
    Ok(())
}
