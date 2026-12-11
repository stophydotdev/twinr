use twinr_tls::{Extension, Gap, Padding, Roots, TlsConnector, TlsSpec};

use crate::error::Error;

pub(super) fn connector(
    spec: &TlsSpec,
    roots: &Roots,
    accepted: &[Gap],
) -> Result<TlsConnector, Error> {
    let gaps = match TlsConnector::new(spec, roots) {
        Err(twinr_tls::Error::Unsupported(gaps)) => gaps,
        built => return built.map_err(Error::Tls),
    };
    let refused: Vec<Gap> = gaps
        .iter()
        .filter(|gap| !accepted.contains(gap))
        .cloned()
        .collect();
    if !refused.is_empty() {
        return Err(Error::Tls(twinr_tls::Error::Unsupported(refused)));
    }
    let mut sendable = spec.clone();
    for gap in &gaps {
        if let Gap::MissingExtension(kind) = gap {
            let kept = |extension: &Extension| extension.kind() != *kind;
            sendable.extensions.retain(kept);
        } else if *gap == Gap::Padding && spec.padding == Padding::To512 {
            sendable.padding = Padding::Never;
        } else if *gap == Gap::SignatureAlgorithmsGrease {
            sendable.extensions.iter_mut().for_each(grease_schemes);
        } else {
            let reason = format!(
                "a session accepts only a missing extension, padding or GREASE scheme, not: {gap}"
            );
            return Err(Error::Conflict(reason));
        }
    }
    TlsConnector::new(&sendable, roots).map_err(Error::Tls)
}

fn grease_schemes(extension: &mut Extension) {
    if let Extension::SignatureAlgorithms { grease, .. } = extension {
        *grease = true;
    }
}
