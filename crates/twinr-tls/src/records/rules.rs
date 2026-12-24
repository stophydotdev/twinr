use std::io;

use boring::ssl::SslRef;

use super::keys::Keys;
use crate::{ffi, resume};

const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
pub(super) const APPLICATION_DATA: u8 = 23;
const NEW_SESSION_TICKET: u8 = 4;
const KEY_UPDATE: u8 = 24;
const CLOSE_NOTIFY: u8 = 0;
const USER_CANCELED: u8 = 90;

pub(super) const UNEXPECTED_MESSAGE: Failure = Failure(Some(10), "unexpected TLS message");
pub(super) const BAD_RECORD: Failure = Failure(Some(20), "TLS record does not decrypt");
pub(super) const RECORD_OVERFLOW: Failure = Failure(Some(22), "TLS record too long");
const ILLEGAL_PARAMETER: Failure = Failure(Some(47), "illegal TLS message");
pub(super) const DECODE_ERROR: Failure = Failure(Some(50), "malformed TLS message");
pub(super) const DECRYPT_ERROR: Failure = Failure(Some(51), "TLS record without a type");
pub(super) const PROTOCOL_VERSION: Failure = Failure(Some(70), "TLS record of another version");
const INTERNAL_ERROR: Failure = Failure(Some(80), "TLS keys cannot be updated");
const PEER_ALERT: Failure = Failure(None, "the TLS peer sent a fatal alert");

/// BoringSSL's `kMaxEmptyRecords`, `kMaxWarningAlerts`, `kMaxKeyUpdates` and `max_cert_list`.
const MAX_EMPTY: u8 = 32;
const MAX_WARNINGS: u8 = 4;
const MAX_KEY_UPDATES: u8 = 32;
const MAX_MESSAGE: usize = 100 * 1024;

/// Why a connection cannot go on, and the alert BoringSSL would tell the peer so with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Failure(pub(super) Option<u8>, pub(super) &'static str);

impl From<Failure> for io::Error {
    fn from(Failure(_, reason): Failure) -> Self {
        Self::new(io::ErrorKind::InvalidData, reason)
    }
}

/// What BoringSSL holds a peer to between records of application data, with the same limits.
#[derive(Default)]
pub(super) struct Rules {
    empty: u8,
    warnings: u8,
    key_updates: u8,
    /// Part of a post-handshake message whose rest is in a later record.
    message: Vec<u8>,
    /// A `KeyUpdate` waits to go out with the next write, and no other is owed until it has.
    pub(super) update_owed: bool,
}

/// Whether the peer may still send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Heard {
    More,
    Closed,
}

impl Rules {
    /// Counts a record that held `length` bytes of type `kind`.
    pub(super) fn count(&mut self, kind: u8, length: usize) -> Result<(), Failure> {
        if length == 0 {
            one_more(&mut self.empty, MAX_EMPTY)?;
        }
        if kind == ALERT {
            return Ok(());
        }
        if kind != HANDSHAKE && !self.message.is_empty() {
            return Err(UNEXPECTED_MESSAGE);
        }
        if length > 0 {
            (self.empty, self.warnings) = (0, 0);
        }
        if length > 0 && kind == APPLICATION_DATA {
            self.key_updates = 0;
        }
        Ok(())
    }

    /// Acts on a counted record that is not application data; what it owes the peer goes to `out`.
    pub(super) fn control(
        &mut self,
        (kind, content): (u8, &[u8]),
        (ssl, keys): (&mut SslRef, &mut Keys),
        out: &mut Vec<u8>,
    ) -> Result<Heard, Failure> {
        match kind {
            ALERT => self.alert(content),
            HANDSHAKE => self.handshake(content, (ssl, keys), out),
            _ => Err(UNEXPECTED_MESSAGE),
        }
    }

    fn handshake(
        &mut self,
        content: &[u8],
        (ssl, keys): (&mut SslRef, &mut Keys),
        out: &mut Vec<u8>,
    ) -> Result<Heard, Failure> {
        self.message.extend_from_slice(content);
        while let Some(message) = self.next_message()? {
            match message.as_slice() {
                [NEW_SESSION_TICKET, ..] => self.ticket(ssl, &message)?,
                [KEY_UPDATE, _, _, _, body @ ..] => self.key_update(body, keys, out)?,
                _ => return Err(UNEXPECTED_MESSAGE),
            }
        }
        Ok(Heard::More)
    }

    fn alert(&mut self, content: &[u8]) -> Result<Heard, Failure> {
        match *content {
            [1, CLOSE_NOTIFY] => Ok(Heard::Closed),
            [1, USER_CANCELED] => {
                one_more(&mut self.warnings, MAX_WARNINGS)?;
                Ok(Heard::More)
            }
            [2, _] => Err(PEER_ALERT),
            [level, _] if level != 1 => Err(ILLEGAL_PARAMETER),
            _ => Err(DECODE_ERROR),
        }
    }

    fn next_message(&mut self) -> Result<Option<Vec<u8>>, Failure> {
        let Some(&[_, high, middle, low]) = self.message.first_chunk() else {
            return Ok(None);
        };
        let length = [high, middle, low]
            .iter()
            .fold(0, |length, byte| length << 8 | usize::from(*byte));
        if length > MAX_MESSAGE {
            return Err(ILLEGAL_PARAMETER);
        }
        if self.message.len() < 4 + length {
            return Ok(None);
        }
        let rest = self.message.split_off(4 + length);
        Ok(Some(std::mem::replace(&mut self.message, rest)))
    }

    fn ticket(&mut self, ssl: &mut SslRef, message: &[u8]) -> Result<(), Failure> {
        self.key_updates = 0;
        let session = ffi::session_from_ticket(ssl, message).ok_or(DECODE_ERROR)?;
        resume::keep(ssl, session);
        Ok(())
    }

    fn key_update(
        &mut self,
        body: &[u8],
        keys: &mut Keys,
        out: &mut Vec<u8>,
    ) -> Result<(), Failure> {
        one_more(&mut self.key_updates, MAX_KEY_UPDATES)?;
        let [asked @ (0 | 1)] = *body else {
            return Err(DECODE_ERROR);
        };
        if !self.message.is_empty() {
            return Err(UNEXPECTED_MESSAGE);
        }
        keys.update_read().ok_or(INTERNAL_ERROR)?;
        if asked == 1 && !self.update_owed {
            keys.update_write(out).ok_or(INTERNAL_ERROR)?;
            self.update_owed = true;
        }
        Ok(())
    }
}

const fn one_more(count: &mut u8, most: u8) -> Result<(), Failure> {
    *count += 1;
    if *count > most {
        return Err(UNEXPECTED_MESSAGE);
    }
    Ok(())
}
