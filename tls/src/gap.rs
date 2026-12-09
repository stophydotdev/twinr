use std::fmt;

use crate::codepoint::{CipherSuite, ExtensionType, NamedGroup, SignatureScheme};
use crate::hello::{Codepoint, ExtensionView, extension_name};
use crate::protocol::CertCompression;

/// One way the ClientHello stock BoringSSL sends differs from the [`TlsSpec`](crate::TlsSpec),
/// found by generating a real one on this machine; a patched BoringSSL closes the gap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gap {
    /// The spec lists this extension; stock BoringSSL does not send it with these settings.
    MissingExtension(ExtensionType),
    /// Stock BoringSSL sends this extension with these settings; the spec leaves it out.
    ExtraExtension(ExtensionType),
    /// Stock BoringSSL sends the listed extensions in another order.
    ExtensionOrder,
    /// BoringSSL does not implement this cipher suite.
    CipherSuite(CipherSuite),
    /// Stock BoringSSL sends these cipher suites instead. It fixes the TLS 1.3 suites and their
    /// order, drops suites it will not offer, such as PSK suites without a PSK, and falls back
    /// to its default list when the spec leaves none for TLS 1.2.
    CipherSuites(Vec<Codepoint>),
    /// BoringSSL does not implement this group.
    Group(NamedGroup),
    /// BoringSSL does not implement this signature scheme.
    SignatureScheme(SignatureScheme),
    /// The safe `boring` API has no constant for this algorithm.
    CertCompression(CertCompression),
    /// Stock BoringSSL sends this extension with other data, such as its own key share choice,
    /// or its defaults for an empty list.
    ExtensionData(ExtensionView),
    /// Stock BoringSSL starts no handshake with these settings, for this reason: a TLS 1.0 only
    /// spec whose suites all need TLS 1.2, for instance.
    NoClientHello(String),
    /// Stock BoringSSL puts a GREASE scheme first in `signature_algorithms` whenever GREASE is on;
    /// the spec leaves it out, as Chromium did before 152.
    SignatureAlgorithmsGrease,
    /// Stock BoringSSL never pads to 512 bytes. With GREASE off and extensions permuted it adds a
    /// one-byte `padding` extension whenever an empty extension lands last.
    Padding,
}

impl fmt::Display for Gap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingExtension(kind) => {
                write!(formatter, "cannot send {} ({kind})", extension_name(kind.0))
            }
            Self::ExtraExtension(kind) => {
                let name = extension_name(kind.0);
                write!(formatter, "cannot leave out {name} ({kind})")
            }
            Self::ExtensionOrder => formatter.write_str("cannot send extensions in this order"),
            Self::CipherSuite(suite) => write!(formatter, "unknown cipher suite {suite}"),
            Self::CipherSuites(sent) => {
                formatter.write_str("sends cipher suites")?;
                sent.iter()
                    .try_for_each(|suite| write!(formatter, " {suite}"))
            }
            Self::Group(group) => write!(formatter, "unknown group {group}"),
            Self::SignatureScheme(scheme) => write!(formatter, "unknown signature scheme {scheme}"),
            Self::CertCompression(algorithm) => {
                write!(
                    formatter,
                    "cannot offer {algorithm:?} certificate compression"
                )
            }
            Self::ExtensionData(sent) => {
                write!(formatter, "sends {} as {:?}", sent.name, sent.body)
            }
            Self::NoClientHello(reason) => {
                write!(formatter, "cannot generate a ClientHello: {reason}")
            }
            Self::SignatureAlgorithmsGrease => {
                formatter.write_str("cannot leave GREASE out of signature_algorithms")
            }
            Self::Padding => formatter.write_str("cannot follow this padding policy"),
        }
    }
}
