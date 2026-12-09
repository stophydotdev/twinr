//! Turns a [`TlsSpec`] into a BoringSSL client context.
//!
//! A list BoringSSL refuses stays at its default; the self-check then reports what went out.
//! Items BoringSSL cannot even name are reported here, which reads better than a list diff.

use boring::ssl::{SslCipher, SslConnectorBuilder, SslOptions, SslSignatureAlgorithm};

use crate::codepoint::{CipherSuite, ExtensionType, NamedGroup, SignatureScheme};
use crate::compress::{Brotli, Zlib};
use crate::error::{Error, Invalid};
use crate::gap::Gap;
use crate::per_connection::PerConnection;
use crate::protocol::{Alpn, CertCompression};
use crate::spec::{Extension, ExtensionOrder, Padding, TlsSpec};

/// Group names `SSL_CTX_set1_curves_list` accepts, from `kNamedGroups` in `ssl/ssl_key_share.cc`.
const GROUP_NAMES: [(u16, &str); 8] = [
    (0x0017, "P-256"),
    (0x0018, "P-384"),
    (0x0019, "P-521"),
    (0x001d, "X25519"),
    (0x11ec, "X25519MLKEM768"),
    (0x0202, "MLKEM1024"),
    (0x6399, "X25519Kyber768Draft00"),
    (0xfe32, "P256Kyber768Draft00"),
];

/// Applies `spec` to `builder`, returning the per-connection settings and the gaps found on the
/// way: suites, groups, schemes and algorithms BoringSSL does not implement, and 512-byte padding.
pub(crate) fn configure(
    builder: &mut SslConnectorBuilder,
    spec: &TlsSpec,
) -> Result<(PerConnection, Vec<Gap>), Error> {
    validate(spec)?;
    let mut gaps = Vec::new();
    builder.set_grease_enabled(spec.grease);
    builder.set_min_proto_version(Some(spec.min_version.boring()))?;
    builder.set_max_proto_version(Some(spec.max_version.boring()))?;
    cipher_suites(builder, &spec.cipher_suites, &mut gaps);
    for extension in &spec.extensions {
        extension_settings(builder, extension, &mut gaps)?;
    }
    if spec.extension(ExtensionType(35)).is_none() {
        builder.set_options(SslOptions::NO_TICKET);
    }
    builder.set_permute_extensions(spec.extension_order == ExtensionOrder::Permuted);
    if spec.padding == Padding::To512 {
        gaps.push(Gap::Padding);
    }
    Ok((PerConnection::new(spec)?, gaps))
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
        if let Extension::CompressCertificate { algorithms } = extension
            && let Some(&algorithm) = repeated(algorithms)
        {
            return Err(Invalid::DuplicateCertCompression(algorithm));
        }
        if let Extension::SignatureAlgorithms { schemes } = extension
            && let Some(&scheme) = repeated(schemes)
        {
            return Err(Invalid::DuplicateSignatureScheme(scheme));
        }
        if let Extension::ApplicationSettings { protocols, .. } = extension
            && let Some(&protocol) = protocols
                .iter()
                .find(|protocol| !alpn(spec).contains(protocol))
        {
            return Err(Invalid::ApplicationSettingsNotOffered(protocol));
        }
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

fn alpn(spec: &TlsSpec) -> &[Alpn] {
    if let Some(Extension::Alpn { protocols }) = spec.extension(ExtensionType(16)) {
        protocols
    } else {
        &[]
    }
}

fn repeated<T: PartialEq>(items: &[T]) -> Option<&T> {
    items.iter().enumerate().find_map(|(index, item)| {
        items
            .iter()
            .take(index)
            .any(|earlier| earlier == item)
            .then_some(item)
    })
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

/// Sets the suites below TLS 1.3, which BoringSSL fixes itself.
fn cipher_suites(builder: &mut SslConnectorBuilder, suites: &[CipherSuite], gaps: &mut Vec<Gap>) {
    let mut names = Vec::with_capacity(suites.len());
    for suite in suites.iter().filter(|suite| suite.0 >> 8 != 0x13) {
        match SslCipher::from_value(suite.0) {
            Some(cipher) => names.push(cipher.name()),
            None => gaps.push(Gap::CipherSuite(*suite)),
        }
    }
    if !names.is_empty() {
        builder.set_strict_cipher_list(&names.join(":")).ok();
    }
}

fn group_name(group: NamedGroup) -> Option<&'static str> {
    GROUP_NAMES
        .iter()
        .find(|(id, _)| *id == group.0)
        .map(|(_, name)| *name)
}

fn extension_settings(
    builder: &mut SslConnectorBuilder,
    extension: &Extension,
    gaps: &mut Vec<Gap>,
) -> Result<(), Error> {
    match extension {
        Extension::SupportedGroups { groups } => {
            let mut names = Vec::with_capacity(groups.len());
            for group in groups {
                match group_name(*group) {
                    Some(name) => names.push(name),
                    None => gaps.push(Gap::Group(*group)),
                }
            }
            if !names.is_empty() {
                builder.set_curves_list(&names.join(":")).ok();
            }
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
        Extension::SignatureAlgorithms { schemes } => signature_schemes(builder, schemes, gaps),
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

/// Sets the schemes BoringSSL implements, naming each one it refuses on its own. The schemes are
/// distinct, which `validate` guarantees: BoringSSL refuses a list that repeats one, and the list
/// would stay at the last scheme tried instead of its default.
fn signature_schemes(
    builder: &mut SslConnectorBuilder,
    schemes: &[SignatureScheme],
    gaps: &mut Vec<Gap>,
) {
    let mut known = Vec::with_capacity(schemes.len());
    for scheme in schemes {
        let algorithm = SslSignatureAlgorithm::from(scheme.0);
        if builder.set_verify_algorithm_prefs(&[algorithm]).is_ok() {
            known.push(algorithm);
        } else {
            gaps.push(Gap::SignatureScheme(*scheme));
        }
    }
    builder.set_verify_algorithm_prefs(&known).ok();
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
