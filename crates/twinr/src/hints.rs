use std::borrow::Cow;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::h2::Field;
use url::{Position, Url};

use crate::persona::Persona;
use crate::site::is_trustworthy;
pub use memory::HintMemory;
use origins::Origins;

const ACCEPT_CH_FRAME: u8 = 0x89;
const STREAM_ID: u32 = 0x7fff_ffff;
const CLIENT_HINT: &[u8] = b"sec-ch-ua";
const FETCH_METADATA: &[u8] = b"sec-fetch-";

/// How many origins each kind of ask is kept for. Past it the origin that asked first is
/// forgotten, and gets the hints any origin gets until it asks again.
const MAX_ORIGINS: usize = 1_000;

/// The client hints each origin asked for: by `accept-ch`, kept for the session, and by the
/// `ACCEPT_CH` frame in the ALPS settings of its connection, kept until the next one opens.
///
/// A response's `accept-ch` replaces what its origin asked for before, an empty one clears it, and
/// a response without one leaves it, as Chromium's `ParseAndPersistAcceptCHForNavigation` persists
/// hints from every response of a navigation, redirects included. Chrome 159 never persists an
/// `ACCEPT_CH` frame: a later connection without one sends none of its hints.
///
/// With a [`HintMemory`], an origin this session has not heard from sends what the memory kept
/// for it, and every `accept-ch` this session keeps goes into the memory too.
#[derive(Debug, Default)]
pub(crate) struct AcceptCh {
    asked: Mutex<Asked>,
    memory: Option<(HintMemory, String)>,
}

#[derive(Debug, Default)]
struct Asked {
    header: Origins,
    frame: Origins,
}

impl AcceptCh {
    /// Keeps asks for `persona`, a persona's name, in `memory` as well as in the session.
    pub(crate) fn shared(memory: &HintMemory, persona: &str) -> Self {
        Self {
            asked: Mutex::default(),
            memory: Some((memory.clone(), persona.to_owned())),
        }
    }

    /// Keeps the hints a response from `url` asks for by `accept-ch`; only a potentially
    /// trustworthy origin may ask, as Chrome ignores the header elsewhere.
    pub(crate) fn remember(&self, url: &Url, headers: &[Field]) {
        if !is_trustworthy(url) {
            return;
        }
        let Some(hints) = listed(headers, "accept-ch") else {
            return;
        };
        if let Some((memory, persona)) = &self.memory {
            memory.keep(persona, &key(url), hints.clone());
        }
        self.lock()
            .header
            .insert(key(url).into_owned(), hints, MAX_ORIGINS);
    }

    /// What `url`'s origin asked for by `accept-ch`: in this session, or else in the memory.
    fn accepted(&self, url: &Url) -> Vec<String> {
        let origin = key(url);
        let kept = self.lock().header.get(&origin).to_vec();
        match &self.memory {
            Some((memory, persona)) if kept.is_empty() => memory.get(persona, &origin),
            _ => kept,
        }
    }

    /// Keeps what the `ACCEPT_CH` frame in `settings`, the ALPS settings of a connection just
    /// opened to `url`'s origin, asks of that origin. Settings that are not HTTP/2 frames, or an
    /// `ACCEPT_CH` frame off stream 0 or cut short, ask for nothing.
    pub(crate) fn connected(&self, url: &Url, settings: Option<&[u8]>) {
        let hints = settings.and_then(|settings| frame_hints(settings, url));
        let mut asked = self.lock();
        match hints {
            Some(hints) => asked
                .frame
                .insert(key(url).into_owned(), hints, MAX_ORIGINS),
            None => asked.frame.remove(&key(url)),
        }
    }

    /// The hints `url`'s origin asked for by `accept-ch`, with the persona's values.
    pub(crate) fn fields(&self, url: &Url, persona: &Persona) -> Vec<Field> {
        if self.memory.is_some() {
            return valued(&self.accepted(url), persona, &[]);
        }
        valued(self.lock().header.get(&key(url)), persona, &[])
    }

    /// The hints the connection's `ACCEPT_CH` frame asks of `url`'s origin that `sent` lacks.
    pub(crate) fn frame_fields(&self, url: &Url, persona: &Persona, sent: &[Field]) -> Vec<Field> {
        valued(self.lock().frame.get(&key(url)), persona, sent)
    }

    /// The hints `headers`, a response from `url`, names in `critical-ch` that its origin asks
    /// for by `accept-ch` and `unsent` picks.
    pub(crate) fn missing_critical(
        &self,
        url: &Url,
        headers: &[Field],
        unsent: impl Fn(&str) -> bool,
    ) -> Vec<String> {
        let Some(critical) = listed(headers, "critical-ch") else {
            return Vec::new();
        };
        let accepted = self.accepted(url);
        let missing = critical.into_iter();
        let missing = missing.filter(|hint| accepted.contains(hint) && unsent(hint));
        missing.collect()
    }

    fn lock(&self) -> MutexGuard<'_, Asked> {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) fn is_client_hint(field: &Field) -> bool {
    field.name.starts_with(CLIENT_HINT)
}

/// Moves the fields `late` picks to just before the first `sec-fetch-` header in any case,
/// keeping their order. Chromium adds a hint the navigation began without to the headers it already set, so it
/// goes out after `accept` and before the fetch metadata the network service adds: a hint an
/// `ACCEPT_CH` frame asks for, and every hint of a navigation restarted for `critical-ch`.
pub(crate) fn send_late(headers: Vec<Field>, late: impl Fn(&Field) -> bool) -> Vec<Field> {
    if !headers.iter().any(&late) {
        return headers;
    }
    let (moved, mut kept): (Vec<Field>, Vec<Field>) = headers.into_iter().partition(late);
    let fetch = kept.iter().position(|field| {
        let prefix = field.name.get(..FETCH_METADATA.len());
        prefix.is_some_and(|prefix| prefix.eq_ignore_ascii_case(FETCH_METADATA))
    });
    let at = fetch.unwrap_or(kept.len());
    kept.splice(at..at, moved);
    kept
}

/// `url`'s origin as [`url::Origin::ascii_serialization`] writes it. An `http` or `https` URL
/// without credentials already starts with exactly that text, so it is borrowed from the URL.
fn key(url: &Url) -> Cow<'_, str> {
    let plain = matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none();
    if plain {
        Cow::Borrowed(&url[..Position::AfterPort])
    } else {
        Cow::Owned(url.origin().ascii_serialization())
    }
}

fn valued(hints: &[String], persona: &Persona, sent: &[Field]) -> Vec<Field> {
    let unsent = hints.iter().filter(|hint| {
        let name = hint.as_bytes();
        !sent.iter().any(|field| field.name == name)
    });
    let valued = unsent.filter_map(|hint| {
        let value = persona.client_hint(hint.as_bytes())?;
        Some(Field::new(hint.clone(), value.to_owned()))
    });
    valued.collect()
}

fn listed(headers: &[Field], name: &str) -> Option<Vec<String>> {
    let mut values = headers.iter().filter(|field| field.name == name).peekable();
    values.peek()?;
    Some(hint_list(values.map(|field| &field.value[..])))
}

fn hint_list<'a>(values: impl Iterator<Item = &'a [u8]>) -> Vec<String> {
    let texts = values.filter_map(|value| std::str::from_utf8(value).ok());
    let hints = texts.flat_map(|value| value.split(','));
    let hints = hints.map(|hint| hint.trim().to_ascii_lowercase());
    hints.filter(|hint| !hint.is_empty()).collect()
}

/// The hints the first `ACCEPT_CH` frame entry for `url`'s origin asks for, when `settings` are
/// HTTP/2 frames. Each entry is a 16-bit length and an origin, then a 16-bit length and an
/// `Accept-CH` value (draft-davidben-http-client-hint-reliability, section 4.2).
fn frame_hints(mut settings: &[u8], url: &Url) -> Option<Vec<String>> {
    let mut found = None;
    while !settings.is_empty() {
        let (head, rest) = settings.split_first_chunk::<9>()?;
        let [high, middle, low, kind, _, stream @ ..] = *head;
        let length = usize::from(u16::from_be_bytes([high, middle])) << 8 | usize::from(low);
        let (payload, rest) = rest.split_at_checked(length)?;
        settings = rest;
        if kind != ACCEPT_CH_FRAME {
            continue;
        }
        if u32::from_be_bytes(stream) & STREAM_ID != 0 {
            return None;
        }
        let entries = entries(payload)?;
        let mut origins = entries.into_iter();
        let entry = origins.find(|(origin, _)| same_origin(origin, url));
        found = found.or(entry.map(|(_, value)| value));
    }
    found.map(|value| hint_list(std::iter::once(value)))
}

fn entries(mut payload: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let mut entries = Vec::new();
    while !payload.is_empty() {
        let (origin, rest) = prefixed(payload)?;
        let (value, rest) = prefixed(rest)?;
        entries.push((origin, value));
        payload = rest;
    }
    Some(entries)
}

fn prefixed(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
}

fn same_origin(origin: &[u8], url: &Url) -> bool {
    let origin = std::str::from_utf8(origin).ok();
    let origin = origin.and_then(|origin| Url::parse(origin).ok());
    origin.is_some_and(|origin| origin.origin() == url.origin())
}

mod memory;
mod origins;
#[cfg(test)]
pub(crate) mod tests;
