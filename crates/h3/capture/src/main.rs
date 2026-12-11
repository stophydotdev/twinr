//! Records what a real browser sends over HTTP/3, for twinr-h3's golden tests: its first
//! flight, and the control and request streams of the first connection with a request.
//!
//! `cargo run --manifest-path crates/h3/capture/Cargo.toml -- <chrome> <out.json> [qpack capacity]`
//! serves `example.test` over QUIC on a free UDP port, points the browser at it with
//! `--origin-to-force-quic-on`, answers each request with `200`, and writes the capture. The
//! server's SETTINGS advertise `qpack capacity` bytes of QPACK table, 0 by default.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as _;
use std::io::{ErrorKind, Write as _};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs, io};

use serde::Serialize;

const HOST: &str = "example.test";
const PATIENCE: Duration = Duration::from_secs(20);
const SETTLE: Duration = Duration::from_secs(2);
const SERVER_CID_LEN: usize = 8;

#[derive(Serialize)]
struct Capture {
    browser: String,
    server_qpack_capacity: u64,
    first_flight: Vec<String>,
    control: String,
    request: String,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [chrome, out, rest @ ..] = args.as_slice() else {
        return Err("usage: capture <chrome> <out.json> [qpack capacity]".into());
    };
    let capacity = rest.first().map_or(Ok(0), |text| text.parse::<u64>())?;
    if capacity >= 1 << 62 {
        return Err("capacity must be under 2^62".into());
    }
    let dir = env::temp_dir().join(format!("twinr-h3-capture-{}", std::process::id()));
    fs::create_dir_all(&dir)?;
    let (mut config, spki) = server_config(&dir)?;
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let local = socket.local_addr()?;
    let mut browser = launch(chrome, &dir, local.port(), &spki)?;
    let recorded = serve(&socket, &mut config, capacity);
    browser.kill().ok();
    browser.wait().ok();
    fs::remove_dir_all(&dir).ok();
    let peers = recorded?;
    let first = peers.first().ok_or("no connection")?;
    let answered = (peers.iter())
        .find(|peer| !peer.answered.is_empty())
        .ok_or("no request")?;
    let stream = |id| {
        answered
            .streams
            .get(&id)
            .map_or_else(String::new, |data| hex(data))
    };
    let version = Command::new(chrome).arg("--version").output()?.stdout;
    let capture = Capture {
        browser: String::from_utf8_lossy(&version).trim().to_owned(),
        server_qpack_capacity: capacity,
        first_flight: first.flight.iter().map(|datagram| hex(datagram)).collect(),
        control: stream(2),
        request: stream(answered.answered.first().copied().ok_or("no request")?),
    };
    fs::write(out, serde_json::to_string_pretty(&capture)? + "\n")?;
    writeln!(io::stderr(), "wrote {out}")?;
    Ok(())
}

/// The server's config and the base64 SHA-256 of its public key, which Chrome needs to trust a
/// self-signed certificate over QUIC.
fn server_config(dir: &std::path::Path) -> Result<(quiche::Config, String), Box<dyn Error>> {
    let key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec![HOST.to_owned()])?.self_signed(&key)?;
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    fs::write(&cert_path, cert.pem())?;
    fs::write(&key_path, key.serialize_pem())?;
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    config.load_cert_chain_from_pem_file(&cert_path.to_string_lossy())?;
    config.load_priv_key_from_pem_file(&key_path.to_string_lossy())?;
    config.set_application_protos(&[b"h3"])?;
    config.set_max_idle_timeout(30_000);
    config.set_initial_max_data(10_000_000);
    config.set_initial_max_stream_data_bidi_remote(1_000_000);
    config.set_initial_max_stream_data_uni(1_000_000);
    config.set_initial_max_streams_bidi(100);
    config.set_initial_max_streams_uni(100);
    config.set_max_recv_udp_payload_size(1_500);
    let spki = rcgen::PublicKeyData::subject_public_key_info(&key);
    let spki = boring::base64::encode_block(&boring::sha::sha256(&spki));
    Ok((config, spki))
}

fn launch(chrome: &str, dir: &std::path::Path, port: u16, spki: &str) -> io::Result<Child> {
    Command::new(chrome)
        .args([
            "--headless=new",
            "--no-sandbox",
            "--ignore-certificate-errors",
        ])
        .args([
            "--no-first-run",
            "--disable-field-trial-config",
            "--lang=en-US",
        ])
        .arg(format!("--user-data-dir={}", dir.join("profile").display()))
        .arg(format!("--origin-to-force-quic-on={HOST}:{port}"))
        .arg(format!("--ignore-certificate-errors-spki-list={spki}"))
        .arg(format!("--host-resolver-rules=MAP {HOST} 127.0.0.1"))
        .arg(format!("https://{HOST}:{port}/"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

struct Peer {
    conn: quiche::Connection,
    address: SocketAddr,
    original: Vec<u8>,
    settings_sent: bool,
    answered: Vec<u64>,
    flight: Vec<Vec<u8>>,
    flight_over: bool,
    streams: BTreeMap<u64, Vec<u8>>,
}

struct Server<'a> {
    socket: &'a UdpSocket,
    local: SocketAddr,
    config: &'a mut quiche::Config,
    capacity: u64,
    peers: Vec<Peer>,
    buf: Vec<u8>,
}

/// Serves every connection the browser opens until a request was answered and [`SETTLE`]
/// passed.
fn serve(
    socket: &UdpSocket,
    config: &mut quiche::Config,
    capacity: u64,
) -> Result<Vec<Peer>, Box<dyn Error>> {
    let mut server = Server {
        socket,
        local: socket.local_addr()?,
        config,
        capacity,
        peers: Vec::new(),
        buf: vec![0; 65_535],
    };
    let mut done: Option<Instant> = None;
    let deadline = Instant::now() + PATIENCE;
    while done.is_none_or(|at| at.elapsed() < SETTLE) && Instant::now() < deadline {
        server.receive()?;
        if server.exchange()? {
            done.get_or_insert_with(Instant::now);
        }
    }
    if done.is_none() {
        let opened = server.peers.len();
        return Err(format!("no request on any of {opened} connections").into());
    }
    Ok(server.peers)
}

impl Server<'_> {
    /// Waits for one datagram, or the earliest connection timer.
    fn receive(&mut self) -> Result<(), Box<dyn Error>> {
        let wait = self
            .peers
            .iter()
            .filter_map(|peer| peer.conn.timeout())
            .min();
        let wait = wait.unwrap_or(Duration::from_millis(100));
        let wait = wait.clamp(Duration::from_millis(1), Duration::from_millis(100));
        self.socket.set_read_timeout(Some(wait))?;
        let (len, from) = match self.socket.recv_from(&mut self.buf) {
            Ok(received) => received,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                self.peers.iter_mut().for_each(Peer::on_timeout);
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        let mut packet = self
            .buf
            .get(..len)
            .ok_or("datagram overran the buffer")?
            .to_vec();
        let header = quiche::Header::from_slice(&mut packet, SERVER_CID_LEN)?;
        let first_flight = header.ty == quiche::Type::Initial;
        let index = self.peer_for(&header.dcid, from)?;
        let peer = self.peers.get_mut(index).ok_or("lost a connection")?;
        peer.flight_over |= !first_flight || peer.original != header.dcid.as_ref();
        if !peer.flight_over {
            peer.flight.push(packet.clone());
        }
        let info = quiche::RecvInfo {
            from,
            to: self.local,
        };
        peer.conn.recv(&mut packet, info).ok();
        Ok(())
    }

    /// The index of the connection `dcid` belongs to, accepting a new one for an unknown ID.
    fn peer_for(&mut self, dcid: &[u8], from: SocketAddr) -> Result<usize, Box<dyn Error>> {
        if let Some(index) = self.peers.iter().position(|peer| owns(peer, dcid)) {
            return Ok(index);
        }
        let mut scid = vec![0; SERVER_CID_LEN];
        boring::rand::rand_bytes(&mut scid)?;
        let scid = quiche::ConnectionId::from_vec(scid);
        self.peers.push(Peer {
            conn: quiche::accept(&scid, None, self.local, from, self.config)?,
            address: from,
            original: dcid.to_vec(),
            settings_sent: false,
            answered: Vec::new(),
            flight: Vec::new(),
            flight_over: false,
            streams: BTreeMap::new(),
        });
        Ok(self.peers.len() - 1)
    }

    /// Sends SETTINGS once established, records what arrives, answers each finished request and
    /// flushes. True once a request was answered.
    fn exchange(&mut self) -> Result<bool, Box<dyn Error>> {
        let mut answered = false;
        for peer in &mut self.peers {
            answered |= exchange(peer, self.socket, self.capacity, &mut self.buf)?;
        }
        Ok(answered)
    }
}

impl Peer {
    fn on_timeout(&mut self) {
        self.conn.on_timeout();
    }
}

fn exchange(
    peer: &mut Peer,
    socket: &UdpSocket,
    capacity: u64,
    buf: &mut [u8],
) -> Result<bool, Box<dyn Error>> {
    if peer.conn.is_established() && !peer.settings_sent {
        send_settings(peer, capacity)?;
    }
    for id in peer.conn.readable().collect::<Vec<_>>() {
        read_stream(peer, id, buf)?;
    }
    flush(socket, peer, buf)?;
    Ok(!peer.answered.is_empty())
}

fn owns(peer: &Peer, dcid: &[u8]) -> bool {
    peer.original == dcid || peer.conn.source_ids().any(|id| id.as_ref() == dcid)
}

fn send_settings(peer: &mut Peer, capacity: u64) -> Result<(), Box<dyn Error>> {
    let settings = settings(capacity);
    let mut control = vec![0x00, 0x04, u8::try_from(settings.len())?];
    control.extend(settings);
    peer.conn.stream_send(3, &control, false)?;
    peer.settings_sent = true;
    Ok(())
}

fn flush(socket: &UdpSocket, peer: &mut Peer, buf: &mut [u8]) -> Result<(), Box<dyn Error>> {
    while let Ok((len, _)) = peer.conn.send(buf) {
        let datagram = buf.get(..len).ok_or("send overran the buffer")?;
        socket.send_to(datagram, peer.address)?;
    }
    Ok(())
}

fn read_stream(peer: &mut Peer, id: u64, buf: &mut [u8]) -> Result<(), Box<dyn Error>> {
    while let Ok((len, fin)) = peer.conn.stream_recv(id, buf) {
        let data = buf.get(..len).ok_or("stream read overran the buffer")?;
        peer.streams.entry(id).or_default().extend_from_slice(data);
        if fin && id.is_multiple_of(4) && !peer.answered.contains(&id) {
            peer.conn.stream_send(id, &response(), true)?;
            peer.answered.push(id);
        }
    }
    Ok(())
}

fn settings(capacity: u64) -> Vec<u8> {
    if capacity == 0 {
        return Vec::new();
    }
    let mut settings = vec![0x01];
    varint(capacity, &mut settings);
    settings.extend([0x07, 0x10]);
    settings
}

fn response() -> Vec<u8> {
    let headers = [0x00, 0x00, 0xd9];
    let body = b"ok\n";
    let mut frames = vec![0x01, 0x03];
    frames.extend(headers);
    frames.extend([0x00, 0x03]);
    frames.extend(body);
    frames
}

fn varint(value: u64, out: &mut Vec<u8>) {
    let bytes = value.to_be_bytes();
    let (prefix, tail) = match value {
        0..0x40 => (0x00, bytes.get(7..)),
        0x40..0x4000 => (0x40, bytes.get(6..)),
        0x4000..0x4000_0000 => (0x80, bytes.get(4..)),
        _ => (0xc0, bytes.get(..)),
    };
    let tail = tail.unwrap_or_default();
    out.extend(tail.iter().enumerate().map(
        |(index, byte)| {
            if index == 0 { byte | prefix } else { *byte }
        },
    ));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").ok();
        text
    })
}
