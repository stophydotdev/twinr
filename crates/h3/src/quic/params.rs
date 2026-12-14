//! Transport parameters (RFC 9000 section 18) read back: ours, for the limits we advertised,
//! and the server's, checked against the connection IDs the client saw.

use std::time::Duration;

use crate::varint;

/// The parameters in `body` as identifiers and raw values, in wire order, or `None` if `body`
/// is malformed.
#[must_use]
pub fn decode(body: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut input = body;
    let mut parameters = Vec::new();
    while !input.is_empty() {
        let id = varint::take(&mut input)?;
        let len = usize::try_from(varint::take(&mut input)?).ok()?;
        let (value, rest) = input.split_at_checked(len)?;
        parameters.push((id, value.to_vec()));
        input = rest;
    }
    Some(parameters)
}

/// The limits we advertised in our transport parameters, and how far they have moved since.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    pub(crate) idle: Option<Duration>,
    /// The connection's receive window and its current limit.
    pub(crate) data_window: u64,
    pub(crate) max_data: u64,
    /// The receive window of a stream we open.
    pub(crate) bidi_window: u64,
    /// The receive window of a stream the peer opens.
    pub(crate) uni_window: u64,
    /// How many unidirectional streams the peer may open so far.
    pub(crate) max_uni: u64,
    /// How many bidirectional streams the peer may open.
    pub(crate) max_bidi: u64,
}

impl Limits {
    /// Our limits from the body of our `quic_transport_parameters` extension.
    pub(crate) fn of(body: &[u8]) -> Self {
        let parameters = decode(body).unwrap_or_default();
        let value = |id: u64| {
            let (_, bytes) = parameters.iter().find(|(found, _)| *found == id)?;
            varint::take(&mut bytes.as_slice())
        };
        let idle = value(0x01)
            .filter(|millis| *millis > 0)
            .map(Duration::from_millis);
        let max_data = value(0x04).unwrap_or(0);
        Self {
            idle,
            data_window: max_data,
            max_data,
            bidi_window: value(0x05).unwrap_or(0),
            uni_window: value(0x07).unwrap_or(0),
            max_uni: value(0x09).unwrap_or(0),
            max_bidi: value(0x08).unwrap_or(0),
        }
    }

    /// The new limit to advertise once `read` bytes of a `window` with limit `max` were read:
    /// a full window ahead when half of it is used, as Chrome's flow controller moves it.
    pub(crate) const fn moved(read: u64, max: u64, window: u64) -> Option<u64> {
        if max.saturating_sub(read) < window / 2 {
            Some(read.saturating_add(window))
        } else {
            None
        }
    }
}

/// What the client must know of the server's transport parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeerParams {
    pub(crate) idle_timeout: Option<Duration>,
    pub(crate) max_udp_payload: u64,
    pub(crate) max_data: u64,
    /// For streams the client opens.
    pub(crate) max_stream_data_bidi: u64,
    pub(crate) max_stream_data_uni: u64,
    pub(crate) max_streams_bidi: u64,
    pub(crate) max_streams_uni: u64,
    pub(crate) ack_delay_exponent: u64,
    pub(crate) max_ack_delay: Duration,
}

/// The connection IDs the server's parameters must echo (RFC 9000 section 7.3).
pub(crate) struct Echoed<'a> {
    pub(crate) original_dcid: &'a [u8],
    pub(crate) server_scid: &'a [u8],
    pub(crate) retry_scid: Option<&'a [u8]>,
}

/// Reads the server's parameters, or names the one that breaks RFC 9000: a
/// `TRANSPORT_PARAMETER_ERROR`.
pub(crate) fn read(body: &[u8], echoed: &Echoed<'_>) -> Result<PeerParams, &'static str> {
    let parameters = decode(body).ok_or("malformed transport parameters")?;
    let mut params = PeerParams {
        idle_timeout: None,
        max_udp_payload: 65_527,
        max_data: 0,
        max_stream_data_bidi: 0,
        max_stream_data_uni: 0,
        max_streams_bidi: 0,
        max_streams_uni: 0,
        ack_delay_exponent: 3,
        max_ack_delay: Duration::from_millis(25),
    };
    let mut seen = Vec::new();
    let (mut original, mut initial, mut retry) = (None, None, None);
    for (id, value) in &parameters {
        if seen.contains(id) {
            return Err("a transport parameter repeats");
        }
        seen.push(*id);
        let number = || number(value);
        match id {
            0x00 => original = Some(value.as_slice()),
            0x01 => {
                let millis = number()?;
                params.idle_timeout = (millis > 0).then(|| Duration::from_millis(millis));
            }
            0x02 if value.len() != 16 => return Err("malformed stateless reset token"),
            0x03 => params.max_udp_payload = number()?,
            0x04 => params.max_data = number()?,
            0x06 => params.max_stream_data_bidi = number()?,
            0x07 => params.max_stream_data_uni = number()?,
            0x08 => params.max_streams_bidi = number()?,
            0x09 => params.max_streams_uni = number()?,
            0x0a => params.ack_delay_exponent = number()?,
            0x0b => params.max_ack_delay = Duration::from_millis(number()?),
            0x0f => initial = Some(value.as_slice()),
            0x10 => retry = Some(value.as_slice()),
            _ => {}
        }
    }
    if params.max_udp_payload < 1_200
        || params.ack_delay_exponent > 20
        || params.max_ack_delay >= Duration::from_millis(1 << 14)
        || params.max_streams_bidi > 1 << 60
        || params.max_streams_uni > 1 << 60
    {
        return Err("a transport parameter is out of range");
    }
    if original != Some(echoed.original_dcid)
        || initial != Some(echoed.server_scid)
        || retry != echoed.retry_scid
    {
        return Err("transport parameters do not echo the connection IDs");
    }
    Ok(params)
}

/// A transport parameter's value as one varint.
fn number(value: &[u8]) -> Result<u64, &'static str> {
    let mut input = value;
    let parsed = varint::take(&mut input).filter(|_| input.is_empty());
    parsed.ok_or("malformed transport parameter value")
}

#[cfg(test)]
mod tests {
    use super::{Echoed, read};

    #[test]
    fn parameters_must_echo_the_connection_ids() {
        let body = [
            0x00, 0x02, 0xaa, 0xbb, 0x0f, 0x01, 0xcc, 0x04, 0x02, 0x40, 0x64, 0x08, 0x01, 0x0a,
        ];
        let echoed = Echoed {
            original_dcid: &[0xaa, 0xbb],
            server_scid: &[0xcc],
            retry_scid: None,
        };
        let params = read(&body, &echoed).unwrap();
        assert_eq!((params.max_data, params.max_streams_bidi), (100, 10));
        let retried = Echoed {
            retry_scid: Some(&[0xdd]),
            ..echoed
        };
        assert!(read(&body, &retried).is_err());
        let mut repeated = body.to_vec();
        repeated.extend([0x04, 0x01, 0x01]);
        assert!(read(&repeated, &echoed).is_err());
    }
}
