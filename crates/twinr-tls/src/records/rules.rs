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
/// How many session tickets one connection's server may have read. BoringSSL reads any number, but
/// each costs a key derivation, and only the newest two are kept.
const MAX_TICKETS: u8 = 32;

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
    tickets: u8,
    /// Part of a post-handshake message whose rest is in a later record.
    message: Vec<u8>,
    /// A `KeyUpdate` is to go out before the next record, one for all the peer asked for till then.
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

    /// Acts on a counted record that is not application data.
    pub(super) fn control(
        &mut self,
        (kind, content): (u8, &[u8]),
        (ssl, keys): (&mut SslRef, &mut Keys),
    ) -> Result<Heard, Failure> {
        match kind {
            ALERT => self.alert(content),
            HANDSHAKE => self.handshake(content, (ssl, keys)),
            _ => Err(UNEXPECTED_MESSAGE),
        }
    }

    fn handshake(
        &mut self,
        content: &[u8],
        (ssl, keys): (&mut SslRef, &mut Keys),
    ) -> Result<Heard, Failure> {
        let mut message = std::mem::take(&mut self.message);
        message.extend_from_slice(content);
        let mut read = 0;
        while let Some((next, rest)) = split_message(message.get(read..).unwrap_or_default())? {
            read = message.len() - rest.len();
            match next {
                [NEW_SESSION_TICKET, ..] => self.ticket(ssl, next)?,
                [KEY_UPDATE, _, _, _, body @ ..] => self.key_update((body, rest), keys)?,
                _ => return Err(UNEXPECTED_MESSAGE),
            }
        }
        if read < message.len() {
            message.drain(..read);
            self.message = message;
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

    /// Keeps the ticket, or passes over it once the server sent more than any needs to.
    fn ticket(&mut self, ssl: &mut SslRef, message: &[u8]) -> Result<(), Failure> {
        if self.tickets == MAX_TICKETS {
            return Ok(());
        }
        self.tickets += 1;
        let session = ffi::session_from_ticket(ssl, message).ok_or(DECODE_ERROR)?;
        resume::keep(ssl, session);
        Ok(())
    }

    fn key_update(&mut self, (body, rest): (&[u8], &[u8]), keys: &mut Keys) -> Result<(), Failure> {
        one_more(&mut self.key_updates, MAX_KEY_UPDATES)?;
        let [asked @ (0 | 1)] = *body else {
            return Err(DECODE_ERROR);
        };
        if !rest.is_empty() {
            return Err(UNEXPECTED_MESSAGE);
        }
        keys.update_read().ok_or(INTERNAL_ERROR)?;
        self.update_owed |= asked == 1;
        Ok(())
    }
}

/// A handshake message, and the bytes after it.
type Split<'a> = (&'a [u8], &'a [u8]);

/// The first handshake message in `bytes` and what follows it, once it is whole.
fn split_message(bytes: &[u8]) -> Result<Option<Split<'_>>, Failure> {
    let Some(&[_, high, middle, low]) = bytes.first_chunk() else {
        return Ok(None);
    };
    let length = [high, middle, low]
        .iter()
        .fold(0, |length, byte| length << 8 | usize::from(*byte));
    if length > MAX_MESSAGE {
        return Err(ILLEGAL_PARAMETER);
    }
    Ok(bytes.split_at_checked(4 + length))
}

const fn one_more(count: &mut u8, most: u8) -> Result<(), Failure> {
    *count += 1;
    if *count > most {
        return Err(UNEXPECTED_MESSAGE);
    }
    Ok(())
}
