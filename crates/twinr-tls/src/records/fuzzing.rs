//! Entry point for the `tls_records` target in `fuzz/`, built only with the `fuzzing` feature.

use std::pin::{Pin, pin};
use std::slice::Chunks;
use std::task::{Context, Poll, Waker};

use boring::asn1::Asn1Time;
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::PKey;
use boring::ssl::{Ssl, SslContext, SslMethod};
use boring::x509::X509;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex};

use super::keys::Keys;
use super::{Own, RecordStream};
use crate::connector::TlsStream;
use crate::ffi::{HEADER, silence};

const ROOM: usize = 1 << 24;
const HANDSHAKE: u8 = 22;

/// What a server sends.
#[derive(Clone, Copy, Debug)]
pub enum Sent<'a> {
    /// A record of this type, encrypted as it should be.
    Record(u8, &'a [u8]),
    /// Bytes as they are.
    Raw(&'a [u8]),
}

/// How a connection stood once the client had read all it could.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// Open, and the client then wrote one `x`.
    Open,
    /// Closed by the server.
    Closed,
    /// Given up by the client, for this reason.
    Refused(String),
}

/// What came of the records a server sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The application data the client read.
    pub read: Vec<u8>,
    /// How it ended.
    pub end: End,
    /// Each record the client sent, decrypted, its type last; `None` if one does not decrypt.
    pub answered: Option<Vec<Vec<u8>>>,
}

/// Both ends of one TLS 1.3 connection, whose client reads records again and again.
#[derive(Debug)]
pub struct Records {
    client: RecordStream<DuplexStream>,
    server: TlsStream<DuplexStream>,
}

impl Records {
    /// A connection past its handshake, or `None` if BoringSSL fails.
    #[must_use]
    pub fn new() -> Option<Self> {
        let context = context()?;
        let (near, far) = duplex(ROOM);
        let near = tokio_boring::SslStreamBuilder::new(Ssl::new(&context).ok()?, near);
        let far = tokio_boring::SslStreamBuilder::new(Ssl::new(&context).ok()?, far);
        let (mut connecting, mut accepting) = (pin!(near.connect()), pin!(far.accept()));
        let (mut connected, mut accepted) = (None, None);
        while connected.is_none() || accepted.is_none() {
            step(connecting.as_mut(), &mut connected);
            step(accepting.as_mut(), &mut accepted);
        }
        let mut tls = connected?.ok()?;
        silence(tls.ssl_mut());
        Some(Self {
            client: RecordStream { tls, own: None },
            server: accepted?.ok()?,
        })
    }

    /// Sends `sent` under new keys of the cipher `pick` picks, `step` bytes at a time, to a client
    /// that reads up to `room` bytes at a time. `None` if a record cannot be encrypted.
    pub fn run(
        &mut self,
        pick: u8,
        sent: &[Sent<'_>],
        (step, room): (usize, usize),
    ) -> Option<Outcome> {
        let mut keys = Keys::made_up(pick)?;
        self.client.own = Some(Own::new(Keys::made_up(pick)?));
        drain(self.client.tls.get_mut());
        let sealed = sealed(&mut keys, sent)?;
        let (read, end) = self.feed(sealed.chunks(step.max(1)), room.max(1))?;
        if end == End::Open {
            write(&mut self.client, b"x")?;
        }
        let answered = opened(&mut keys, drain(self.server.get_mut()));
        Some(Outcome {
            read,
            end,
            answered,
        })
    }

    fn feed(&mut self, mut chunks: Chunks<'_, u8>, room: usize) -> Option<(Vec<u8>, End)> {
        let (mut read, mut end) = (Vec::new(), End::Open);
        while end == End::Open
            && let Some(chunk) = chunks.next()
        {
            write(self.server.get_mut(), chunk)?;
            end = read_all(&mut self.client, room, &mut read);
        }
        Some((read, end))
    }
}

fn step<F: Future>(future: Pin<&mut F>, done: &mut Option<F::Output>) {
    if done.is_none()
        && let Poll::Ready(output) = future.poll(&mut Context::from_waker(Waker::noop()))
    {
        *done = Some(output);
    }
}

fn read_all(client: &mut RecordStream<DuplexStream>, room: usize, read: &mut Vec<u8>) -> End {
    let mut cx = Context::from_waker(Waker::noop());
    let mut buffer = vec![0; room];
    loop {
        let mut out = ReadBuf::new(&mut buffer);
        match Pin::new(&mut *client).poll_read(&mut cx, &mut out) {
            Poll::Pending => return End::Open,
            Poll::Ready(Err(error)) => return End::Refused(error.to_string()),
            Poll::Ready(Ok(())) if out.filled().is_empty() => return End::Closed,
            Poll::Ready(Ok(())) => read.extend_from_slice(out.filled()),
        }
    }
}

fn context() -> Option<SslContext> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).ok()?;
    let key = PKey::from_ec_key(EcKey::generate(&group).ok()?).ok()?;
    let mut certificate = X509::builder().ok()?;
    certificate.set_pubkey(&key).ok()?;
    certificate
        .set_not_before(Asn1Time::days_from_now(0).ok()?.as_ref())
        .ok()?;
    certificate
        .set_not_after(Asn1Time::days_from_now(1).ok()?.as_ref())
        .ok()?;
    certificate.sign(&key, MessageDigest::sha256()).ok()?;
    let mut builder = SslContext::builder(SslMethod::tls()).ok()?;
    builder.set_certificate(&certificate.build()).ok()?;
    builder.set_private_key(&key).ok()?;
    Some(builder.build())
}

/// `sent` as it crosses the network.
fn sealed(keys: &mut Keys, sent: &[Sent<'_>]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for each in sent {
        match *each {
            Sent::Raw(bytes) => out.extend_from_slice(bytes),
            Sent::Record(kind, content) => seal(keys, (kind, content), &mut out)?,
        }
    }
    Some(out)
}

/// Seals a record. The keys change after a `KeyUpdate`, as a server's do.
fn seal(keys: &mut Keys, (kind, content): (u8, &[u8]), out: &mut Vec<u8>) -> Option<()> {
    keys.seal(kind, content, out)?;
    if kind == HANDSHAKE && matches!(content, [24, 0, 0, 1, 0 | 1]) {
        keys.rotate_write()?;
    }
    Some(())
}

fn opened(keys: &mut Keys, mut bytes: Vec<u8>) -> Option<Vec<Vec<u8>>> {
    let (mut records, mut rest) = (Vec::new(), bytes.as_mut_slice());
    while !rest.is_empty() {
        let &[_, _, _, high, low] = rest.first_chunk::<HEADER>()?;
        let length = HEADER + usize::from(u16::from_be_bytes([high, low]));
        let (record, after) = rest.split_at_mut_checked(length)?;
        let content = keys.reading().open(record)?.to_vec();
        if content == [24, 0, 0, 1, 0, HANDSHAKE] {
            keys.update_read()?;
        }
        records.push(content);
        rest = after;
    }
    Some(records)
}

fn write(to: &mut (impl AsyncWrite + Unpin), mut bytes: &[u8]) -> Option<()> {
    let mut cx = Context::from_waker(Waker::noop());
    while !bytes.is_empty() {
        let Poll::Ready(Ok(written)) = Pin::new(&mut *to).poll_write(&mut cx, bytes) else {
            return None;
        };
        bytes = bytes.get(written..)?;
    }
    Some(())
}

fn drain(from: &mut DuplexStream) -> Vec<u8> {
    let mut cx = Context::from_waker(Waker::noop());
    let (mut read, mut buffer) = (Vec::new(), vec![0; 1 << 14]);
    loop {
        let mut out = ReadBuf::new(&mut buffer);
        let polled = Pin::new(&mut *from).poll_read(&mut cx, &mut out);
        if !matches!(polled, Poll::Ready(Ok(()))) || out.filled().is_empty() {
            return read;
        }
        read.extend_from_slice(out.filled());
    }
}
