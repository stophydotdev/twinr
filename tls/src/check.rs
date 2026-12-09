//! The self-check: a ClientHello the connector generated, compared field by field with its spec.

mod data;

use crate::codepoint::{ExtensionType, NamedGroup, SignatureScheme};
use crate::gap::Gap;
use crate::hello::{ClientHello, Codepoint, Extension, ExtensionView, is_grease, kind};
use crate::protocol::{CertCompression, TlsVersion};
use crate::spec::{self, ExtensionOrder, Padding, TlsSpec};

/// The host the self-check dials in memory. Any DNS name does: SNI must carry it and nothing else.
pub(crate) const PROBE_HOST: &str = "probe.invalid";

/// Appends a gap for every way `hello` differs from `spec`, apart from what varies per
/// connection: GREASE values, the order of permuted extensions, randoms, key share bytes and the
/// ECH GREASE payload. Items `gaps` already reports as unimplemented are not expected on the wire.
pub(crate) fn compare(spec: &TlsSpec, hello: &ClientHello, gaps: &mut Vec<Gap>) {
    let wanted = Wanted {
        spec,
        refused: gaps.clone(),
    };
    let sent: Vec<&Extension> = hello
        .extensions()
        .iter()
        .filter(|extension| !is_grease(extension.kind) && extension.kind != kind::PADDING)
        .collect();
    let mut found = Vec::new();
    let suites: Vec<Codepoint> = hello
        .cipher_suites
        .iter()
        .copied()
        .map(Codepoint::from)
        .collect();
    if suites != wanted.suites() {
        found.push(Gap::CipherSuites(suites));
    }
    presence_and_order(&wanted, &sent, &mut found);
    for listed in &spec.extensions {
        let Some(extension) = sent.iter().find(|sent| sent.kind == listed.kind().0) else {
            continue;
        };
        let view = ExtensionView::new(extension);
        if !data::carries(listed, &view.body, &wanted) {
            found.push(Gap::ExtensionData(view));
        }
    }
    let may_pad = spec.extension_order == ExtensionOrder::Permuted
        && !spec.grease
        && sent.iter().any(|extension| extension.data.is_empty());
    if spec.padding == Padding::Never && (hello.extension(kind::PADDING).is_some() || may_pad) {
        found.push(Gap::Padding);
    }
    for gap in found {
        if !gaps.contains(&gap) {
            gaps.push(gap);
        }
    }
}

fn presence_and_order(wanted: &Wanted<'_>, sent: &[&Extension], found: &mut Vec<Gap>) {
    let spec = wanted.spec;
    let is_sent = |kind: ExtensionType| sent.iter().any(|extension| extension.kind == kind.0);
    let missing = spec
        .extensions
        .iter()
        .filter(|listed| !is_sent(listed.kind()) && wanted.expects(listed))
        .map(|listed| Gap::MissingExtension(listed.kind()));
    found.extend(missing);
    let extra = sent
        .iter()
        .map(|extension| ExtensionType(extension.kind))
        .filter(|kind| spec.extension(*kind).is_none())
        .map(Gap::ExtraExtension);
    found.extend(extra);
    if spec.extension_order == ExtensionOrder::Listed {
        let sent_order = sent
            .iter()
            .map(|extension| ExtensionType(extension.kind))
            .filter(|kind| spec.extension(*kind).is_some());
        let listed_order = spec
            .extensions
            .iter()
            .map(spec::Extension::kind)
            .filter(|kind| is_sent(*kind));
        if !sent_order.eq(listed_order) {
            found.push(Gap::ExtensionOrder);
        }
    }
}

/// What the spec asks the wire to carry, less what BoringSSL already refused by name.
pub(crate) struct Wanted<'a> {
    spec: &'a TlsSpec,
    refused: Vec<Gap>,
}

impl Wanted<'_> {
    /// `values` behind the GREASE value BoringSSL puts first when the spec asks for GREASE.
    fn greased(&self, values: impl IntoIterator<Item = u16>) -> Vec<Codepoint> {
        let grease = self.spec.grease.then_some(Codepoint::Grease);
        grease
            .into_iter()
            .chain(values.into_iter().map(Codepoint::Value))
            .collect()
    }

    fn suites(&self) -> Vec<Codepoint> {
        let offered = self.spec.cipher_suites.iter();
        self.greased(
            offered
                .filter(|suite| !self.refused.contains(&Gap::CipherSuite(**suite)))
                .map(|suite| suite.0),
        )
    }

    fn groups(&self, groups: &[NamedGroup]) -> Vec<Codepoint> {
        self.greased(
            groups
                .iter()
                .filter(|group| !self.refused.contains(&Gap::Group(**group)))
                .map(|group| group.0),
        )
    }

    fn schemes(&self, schemes: &[SignatureScheme]) -> Vec<Codepoint> {
        self.greased(
            schemes
                .iter()
                .filter(|scheme| !self.refused.contains(&Gap::SignatureScheme(**scheme)))
                .map(|scheme| scheme.0),
        )
    }

    /// Whether `listed` should be on the wire at all: not when every algorithm it would offer
    /// was refused by name, since BoringSSL then has nothing to send.
    fn expects(&self, listed: &spec::Extension) -> bool {
        if let spec::Extension::CompressCertificate { algorithms } = listed
            && !algorithms.is_empty()
        {
            return !self.algorithms(algorithms).is_empty();
        }
        true
    }

    fn versions(&self) -> Vec<Codepoint> {
        let offered = [
            TlsVersion::Tls13,
            TlsVersion::Tls12,
            TlsVersion::Tls11,
            TlsVersion::Tls10,
        ]
        .into_iter()
        .filter(|version| (self.spec.min_version..=self.spec.max_version).contains(version));
        self.greased(offered.map(TlsVersion::wire))
    }

    fn algorithms(&self, algorithms: &[CertCompression]) -> Vec<Codepoint> {
        algorithms
            .iter()
            .filter(|algorithm| !self.refused.contains(&Gap::CertCompression(**algorithm)))
            .map(|algorithm| Codepoint::Value(algorithm.wire()))
            .collect()
    }
}

#[cfg(test)]
mod tests;
