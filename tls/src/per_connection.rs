//! What each connection sets on its own `SSL`, because BoringSSL takes it only there.

use boring::error::ErrorStack;
use boring::ssl::{ConnectConfiguration, Ssl, SslRef};
use boring::x509::verify::X509CheckFlags;

use crate::codepoint::{ExtensionType, TrustAnchorId};
use crate::error::Invalid;
use crate::protocol::{Alpn, AlpsCodepoint};
use crate::spec::{Extension, TlsSpec};

/// The settings ALPS sends for each protocol once a server negotiates it: none, as Chromium
/// sends for HTTP/2. They travel encrypted, so no ClientHello capture shows them.
const ALPS_SETTINGS: &[u8] = &[];

/// The per-connection half of a [`TlsSpec`], ready to apply to each handshake's `SSL`.
pub(crate) struct PerConnection {
    server_name_indication: bool,
    ech_grease: bool,
    alps: Option<(AlpsCodepoint, Vec<Alpn>)>,
    trust_anchors: Option<Vec<u8>>,
}

impl PerConnection {
    pub(crate) fn new(spec: &TlsSpec) -> Result<Self, Invalid> {
        let trust_anchors = spec
            .extensions
            .iter()
            .find_map(trust_anchor_ids)
            .map(|ids| TrustAnchorId::wire_list(ids).ok_or(Invalid::TrustAnchorTooLong))
            .transpose()?;
        Ok(Self {
            server_name_indication: spec.extension(ExtensionType(0)).is_some(),
            ech_grease: spec.extension(ExtensionType(0xfe0d)).is_some(),
            alps: spec.extensions.iter().find_map(alps),
            trust_anchors,
        })
    }

    /// The `SSL` for one handshake with `server_name`, from the context's `config`.
    pub(crate) fn ssl(
        &self,
        mut config: ConnectConfiguration,
        server_name: &str,
    ) -> Result<Ssl, ErrorStack> {
        config.set_use_server_name_indication(self.server_name_indication);
        config.set_enable_ech_grease(self.ech_grease);
        let mut ssl = config.into_ssl(server_name)?;
        ssl.param_mut().set_hostflags(
            X509CheckFlags::NO_PARTIAL_WILDCARDS | X509CheckFlags::NEVER_CHECK_SUBJECT,
        );
        self.offer_alps(&mut ssl)?;
        if let Some(ids) = &self.trust_anchors {
            twinr_ffi::set_requested_trust_anchors(&mut ssl, ids)?;
        }
        Ok(ssl)
    }

    fn offer_alps(&self, ssl: &mut SslRef) -> Result<(), ErrorStack> {
        let Some((codepoint, protocols)) = &self.alps else {
            return Ok(());
        };
        twinr_ffi::set_alps_use_new_codepoint(ssl, *codepoint == AlpsCodepoint::New);
        protocols.iter().try_for_each(|protocol| {
            twinr_ffi::add_application_settings(ssl, protocol.id(), ALPS_SETTINGS)
        })
    }
}

fn alps(extension: &Extension) -> Option<(AlpsCodepoint, Vec<Alpn>)> {
    if let Extension::ApplicationSettings {
        codepoint,
        protocols,
    } = extension
    {
        Some((*codepoint, protocols.clone()))
    } else {
        None
    }
}

fn trust_anchor_ids(extension: &Extension) -> Option<&[TrustAnchorId]> {
    if let Extension::TrustAnchors { ids } = extension {
        Some(ids)
    } else {
        None
    }
}
