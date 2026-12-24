use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use boring::ex_data::Index;
use boring::ssl::{Ssl, SslCipherRef, SslContextBuilder, SslRef, SslVersion};

use crate::ffi::{Key, Secret, Suite, sequences, silence};

const HANDSHAKE: u8 = 22;
/// `KeyUpdate` that asks for none in return.
const KEY_UPDATE: [u8; 5] = [24, 0, 0, 1, 0];

/// Where a connection leaves the first secrets it reads and writes application data with.
static LOGGED: LazyLock<Option<Index<Ssl, Arc<Logged>>>> =
    LazyLock::new(|| Ssl::new_ex_index().ok());

#[derive(Default)]
struct Logged(Mutex<(Option<Secret>, Option<Secret>)>);

/// Has connections from `builder` leave their secrets for [`Keys::take`]: BoringSSL gives them
/// to C callers only through its key log.
pub(crate) fn install(builder: &mut SslContextBuilder) {
    builder.set_keylog_callback(|ssl, line| {
        let logged = LOGGED.and_then(|index| ssl.ex_data(index));
        let mut words = line.split(' ');
        let (Some(logged), Some(label), Some(secret)) = (logged, words.next(), words.nth(1)) else {
            return;
        };
        let mut secrets = logged.0.lock().unwrap_or_else(PoisonError::into_inner);
        match label {
            "SERVER_TRAFFIC_SECRET_0" => secrets.0 = unhex(secret),
            "CLIENT_TRAFFIC_SECRET_0" => secrets.1 = unhex(secret),
            _ => {}
        }
    });
}

/// Gives `ssl` a place to leave its secrets.
pub(crate) fn log(ssl: &mut SslRef) {
    if let Some(index) = *LOGGED {
        ssl.set_ex_data(index, Arc::default());
    }
}

fn unhex(text: &str) -> Option<Secret> {
    let digit = |byte: &u8| char::from(*byte).to_digit(16);
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    let mut secret = Secret(Vec::with_capacity(pairs.len()));
    for [high, low] in pairs {
        let byte = digit(high)? * 16 + digit(low)?;
        secret.0.push(u8::try_from(byte).ok()?);
    }
    Some(secret)
}

struct Direction {
    secret: Secret,
    key: Key,
}

impl Direction {
    fn next(&self, suite: Suite) -> Option<Self> {
        let length = u8::try_from(self.secret.0.len()).ok()?;
        let secret = self.secret.expand(suite, b"traffic upd", length)?;
        let key = Key::new(suite, &secret, 0)?;
        Some(Self { secret, key })
    }
}

/// The keys of a TLS 1.3 connection past its handshake.
pub(super) struct Keys {
    suite: Suite,
    read: Direction,
    write: Direction,
}

impl Keys {
    /// The keys of `ssl`, unless it is not TLS 1.3, left no secrets or holds unread data. BoringSSL
    /// then sends no more on it, and must read no more.
    pub(super) fn take(ssl: &mut SslRef) -> Option<Self> {
        if ssl.version2() != Some(SslVersion::TLS1_3) {
            return None;
        }
        let suite = match ssl.current_cipher().and_then(SslCipherRef::standard_name)? {
            "TLS_AES_128_GCM_SHA256" => Suite::Aes128,
            "TLS_AES_256_GCM_SHA384" => Suite::Aes256,
            "TLS_CHACHA20_POLY1305_SHA256" => Suite::ChaCha20,
            _ => return None,
        };
        let (reading, writing) = sequences(ssl)?;
        let logged = LOGGED.and_then(|index| ssl.ex_data(index))?;
        let secrets = std::mem::take(&mut *logged.0.lock().unwrap_or_else(PoisonError::into_inner));
        let direction = |secret: Secret, sequence| {
            let key = Key::new(suite, &secret, sequence)?;
            Some(Direction { secret, key })
        };
        let read = direction(secrets.0?, reading)?;
        let write = direction(secrets.1?, writing)?;
        silence(ssl);
        Some(Self { suite, read, write })
    }

    pub(super) const fn reading(&mut self) -> &mut Key {
        &mut self.read.key
    }

    pub(super) fn seal(&mut self, kind: u8, content: &[u8], out: &mut Vec<u8>) -> Option<()> {
        self.write.key.seal(kind, content, out)
    }

    pub(super) fn update_read(&mut self) -> Option<()> {
        self.read = self.read.next(self.suite)?;
        Some(())
    }

    /// Appends a `KeyUpdate` to `out`, and seals what follows it under the next key.
    pub(super) fn update_write(&mut self, out: &mut Vec<u8>) -> Option<()> {
        self.seal(HANDSHAKE, &KEY_UPDATE, out)?;
        self.write = self.write.next(self.suite)?;
        Some(())
    }
}

#[cfg(test)]
impl Keys {
    /// The keys of the server's end of a connection.
    pub(super) fn of_server(ssl: &mut SslRef) -> Self {
        let (reading, writing) = sequences(ssl).unwrap();
        let Self { suite, read, write } = Self::take(ssl).unwrap();
        let direction = |secret: Secret, sequence| Direction {
            key: Key::new(suite, &secret, sequence).unwrap(),
            secret,
        };
        Self {
            suite,
            read: direction(write.secret, reading),
            write: direction(read.secret, writing),
        }
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl Keys {
    pub(super) fn rotate_write(&mut self) -> Option<()> {
        self.write = self.write.next(self.suite)?;
        Some(())
    }
}

#[cfg(feature = "fuzzing")]
impl Keys {
    /// The same made-up keys both ways, so either end of a connection can hold them.
    pub(super) fn made_up(pick: u8) -> Option<Self> {
        let (suite, length) = match pick % 3 {
            0 => (Suite::Aes128, 32),
            1 => (Suite::Aes256, 48),
            _ => (Suite::ChaCha20, 32),
        };
        let direction = || {
            let secret = Secret(vec![7; length]);
            let key = Key::new(suite, &secret, 0)?;
            Some(Direction { secret, key })
        };
        let (read, write) = (direction()?, direction()?);
        Some(Self { suite, read, write })
    }
}
