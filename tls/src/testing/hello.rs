//! Just enough ClientHello parsing to check a capture against a spec. Golden captures live in capture/.

pub(crate) fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u8_prefixed(&mut self) -> Option<&'a [u8]> {
        let length = self.u8()?;
        self.take(usize::from(length))
    }

    fn u16_prefixed(&mut self) -> Option<&'a [u8]> {
        let length = self.u16()?;
        self.take(usize::from(length))
    }
}

fn u16s(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect()
}

/// A ClientHello in one TLS record, split into the parts a fingerprint reads.
pub(crate) struct ClientHello {
    pub(crate) record_version: u16,
    pub(crate) legacy_version: u16,
    pub(crate) session_id_length: usize,
    pub(crate) cipher_suites: Vec<u16>,
    pub(crate) extensions: Vec<(u16, Vec<u8>)>,
}

impl ClientHello {
    pub(crate) fn parse(record: &[u8]) -> Option<Self> {
        let mut record = Reader(record);
        (record.u8()? == 22).then_some(())?;
        let record_version = record.u16()?;
        let mut handshake = Reader(record.u16_prefixed()?);
        (handshake.u8()? == 1).then_some(())?;
        let length = handshake.take(3)?;
        let mut body =
            Reader(handshake.take(usize::from(u16::from_be_bytes([length[1], length[2]])))?);
        let legacy_version = body.u16()?;
        body.take(32)?;
        let session_id_length = body.u8_prefixed()?.len();
        let cipher_suites = u16s(body.u16_prefixed()?);
        body.u8_prefixed()?;
        let mut extensions = Reader(body.u16_prefixed()?);
        let mut parsed = Vec::new();
        while !extensions.0.is_empty() {
            let kind = extensions.u16()?;
            parsed.push((kind, extensions.u16_prefixed()?.to_vec()));
        }
        Some(Self {
            record_version,
            legacy_version,
            session_id_length,
            cipher_suites,
            extensions: parsed,
        })
    }

    pub(crate) fn kinds(&self) -> Vec<u16> {
        self.extensions.iter().map(|(kind, _)| *kind).collect()
    }

    pub(crate) fn body(&self, kind: u16) -> &[u8] {
        self.extensions
            .iter()
            .find(|(found, _)| *found == kind)
            .map_or_else(|| panic!("no extension {kind:#06x}"), |(_, body)| body)
    }

    /// A list behind a one- or two-byte length: groups, signature schemes, versions, algorithms.
    pub(crate) fn list(&self, kind: u16) -> Vec<u16> {
        let body = self.body(kind);
        match kind {
            43 | 27 => u16s(&body[1..]),
            _ => u16s(&body[2..]),
        }
    }

    pub(crate) fn protocols(&self, kind: u16) -> Vec<Vec<u8>> {
        let mut reader = Reader(self.body(kind));
        let mut list = Reader(reader.u16_prefixed().unwrap());
        std::iter::from_fn(|| list.u8_prefixed().map(<[u8]>::to_vec)).collect()
    }

    pub(crate) fn key_share_groups(&self) -> Vec<u16> {
        let mut reader = Reader(self.body(51));
        let mut shares = Reader(reader.u16_prefixed().unwrap());
        std::iter::from_fn(|| {
            let group = shares.u16()?;
            shares.u16_prefixed()?;
            Some(group)
        })
        .collect()
    }

    pub(crate) fn server_name(&self) -> Vec<u8> {
        self.body(0)[5..].to_vec()
    }
}
