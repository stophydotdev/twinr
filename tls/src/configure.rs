//! Turns a [`TlsSpec`] into a BoringSSL client context.
//!
//! A list BoringSSL refuses stays at its default, for the self-check to report. What BoringSSL
//! cannot even name is reported here, which reads better than a list diff.

use boring::ssl::{SslCipher, SslConnectorBuilder, SslOptions, SslSignatureAlgorithm};

use crate::codepoint::{CipherSuite, ExtensionType, NamedGroup, SignatureScheme, TrustAnchorId};
use crate::compress::{Brotli, Zlib};
use crate::error::{Error, Invalid};
use crate::gap::Gap;
use crate::protocol::CertCompression;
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

/// Applies `spec` to `builder`, returning the gaps BoringSSL can name without a handshake:
/// suites, groups, schemes and algorithms it does not implement, and 512-byte padding.
pub(crate) fn configure(
    builder: &mut SslConnectorBuilder,
    spec: &TlsSpec,
) -> Result<Vec<Gap>, Error> {
    validate(spec)?;
    builder.set_grease_enabled(spec.grease);
    builder.set_min_proto_version(Some(spec.min_version.boring()))?;
    builder.set_max_proto_version(Some(spec.max_version.boring()))?;
    builder.set_permute_extensions(spec.extension_order == ExtensionOrder::Permuted);
    if spec.extension(ExtensionType(35)).is_none() {
        builder.set_options(SslOptions::NO_TICKET);
    }
    let mut gaps = cipher_suites(builder, &spec.cipher_suites);
    for extension in &spec.extensions {
        gaps.extend(extension_settings(builder, extension)?);
    }
    if spec.padding == Padding::To512 {
        gaps.push(Gap::Padding);
    }
    Ok(gaps)
}

/// Sets the suites below TLS 1.3, since BoringSSL fixes those of TLS 1.3 itself.
fn cipher_suites(builder: &mut SslConnectorBuilder, suites: &[CipherSuite]) -> Vec<Gap> {
    let mut gaps = Vec::new();
    let mut below_tls13 = Vec::new();
    for suite in suites {
        match SslCipher::from_value(suite.0) {
            Some(_) if suite.0 >> 8 == 0x13 => {}
            Some(cipher) => below_tls13.push(cipher.name()),
            None => gaps.push(Gap::CipherSuite(*suite)),
        }
    }
    if !below_tls13.is_empty() {
        builder.set_strict_cipher_list(&below_tls13.join(":")).ok();
    }
    gaps
}

fn extension_settings(
    builder: &mut SslConnectorBuilder,
    extension: &Extension,
) -> Result<Vec<Gap>, Error> {
    if let Extension::SupportedGroups { groups } = extension {
        let name = |group: &NamedGroup| GROUP_NAMES.iter().find(|(id, _)| *id == group.0);
        let names: Vec<&str> = groups
            .iter()
            .filter_map(name)
            .map(|(_, name)| *name)
            .collect();
        if !names.is_empty() {
            builder.set_curves_list(&names.join(":")).ok();
        }
        let unknown = groups.iter().filter(|group| name(group).is_none());
        return Ok(unknown.map(|group| Gap::Group(*group)).collect());
    } else if let Extension::SignatureAlgorithms { schemes } = extension {
        let algorithm = |scheme: &SignatureScheme| SslSignatureAlgorithm::from(scheme.0);
        let (known, unknown): (Vec<_>, Vec<_>) = schemes.iter().partition(|scheme| {
            builder
                .set_verify_algorithm_prefs(&[algorithm(scheme)])
                .is_ok()
        });
        let known: Vec<SslSignatureAlgorithm> = known.into_iter().map(algorithm).collect();
        builder.set_verify_algorithm_prefs(&known).ok();
        return Ok(unknown
            .into_iter()
            .map(|scheme| Gap::SignatureScheme(*scheme))
            .collect());
    } else if let Extension::CompressCertificate { algorithms } = extension {
        let mut gaps = Vec::new();
        for algorithm in algorithms {
            gaps.extend(decompressor(builder, *algorithm)?);
        }
        return Ok(gaps);
    } else if let Extension::Alpn { protocols } = extension {
        let wire: Vec<u8> = protocols
            .iter()
            .flat_map(|protocol| {
                let id = protocol.id();
                u8::try_from(id.len()).into_iter().chain(id.iter().copied())
            })
            .collect();
        builder.set_alpn_protos(&wire)?;
    } else if *extension == Extension::StatusRequest {
        builder.enable_ocsp_stapling();
    } else if *extension == Extension::SignedCertificateTimestamp {
        builder.enable_signed_cert_timestamps();
    }
    Ok(Vec::new())
}

/// Registers the decompressor for `algorithm`, or names it when `boring` has no constant for it.
fn decompressor(
    builder: &mut SslConnectorBuilder,
    algorithm: CertCompression,
) -> Result<Option<Gap>, Error> {
    match algorithm {
        CertCompression::Brotli => builder.add_certificate_compression_algorithm(Brotli)?,
        CertCompression::Zlib => builder.add_certificate_compression_algorithm(Zlib)?,
        CertCompression::Zstd => return Ok(Some(Gap::CertCompression(algorithm))),
    }
    Ok(None)
}

fn validate(spec: &TlsSpec) -> Result<(), Invalid> {
    if spec.min_version > spec.max_version {
        return Err(Invalid::VersionRange);
    }
    let kinds: Vec<ExtensionType> = spec.extensions.iter().map(Extension::kind).collect();
    if let Some(&kind) = repeated(&kinds) {
        return Err(Invalid::DuplicateExtension(kind));
    }
    let alpn = if let Some(Extension::Alpn { protocols }) = spec.extension(ExtensionType(16)) {
        protocols.as_slice()
    } else {
        &[]
    };
    for extension in &spec.extensions {
        if let Extension::CompressCertificate { algorithms } = extension
            && let Some(&algorithm) = repeated(algorithms)
        {
            return Err(Invalid::DuplicateCertCompression(algorithm));
        } else if let Extension::SignatureAlgorithms { schemes } = extension
            && let Some(&scheme) = repeated(schemes)
        {
            return Err(Invalid::DuplicateSignatureScheme(scheme));
        } else if let Extension::ApplicationSettings { protocols, .. } = extension
            && let Some(&protocol) = protocols.iter().find(|protocol| !alpn.contains(protocol))
        {
            return Err(Invalid::ApplicationSettingsNotOffered(protocol));
        } else if let Extension::TrustAnchors { ids } = extension {
            TrustAnchorId::wire_list(ids)?;
        }
    }
    if let (
        Some(Extension::SupportedGroups { groups }),
        Some(Extension::KeyShare { groups: shares }),
    ) = (
        spec.extension(ExtensionType(10)),
        spec.extension(ExtensionType(51)),
    ) {
        let mut offered = groups.iter();
        if !shares
            .iter()
            .all(|share| offered.any(|group| group == share))
        {
            return Err(Invalid::KeyShareNotOffered);
        }
    }
    Ok(())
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
