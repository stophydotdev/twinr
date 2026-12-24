//! Client CPU per full and per resumed TLS 1.3 handshake, and the memory a kept session takes.
//!
//! `cargo run --release -p twinr-tls --example resume` on Linux. The server runs on a thread of
//! its own, and the client's CPU is read from its thread's `schedstat`, so load on the machine
//! matters little. The chain is an ECDSA leaf and intermediate under a root the client trusts.

#![expect(
    clippy::unwrap_used,
    clippy::print_stdout,
    reason = "a benchmark reports to its terminal and stops on any failure"
)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread;

use boring::pkey::PKey;
use boring::ssl::{SslAcceptor, SslMethod};
use boring::x509::X509;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use twinr_tls::{Roots, Tickets, TlsConnector, TlsSpec};

const HOST: &str = "example.test";
const HANDSHAKES: u64 = 1_000;
const ROUNDS: usize = 5;
const KEPT: u64 = 1_000;

fn authority(name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
}

/// A server that writes one byte per connection, after its tickets, and the root it chains to.
fn serve() -> (SocketAddr, Roots) {
    let keys = [(); 3].map(|()| KeyPair::generate().unwrap());
    let [root_key, middle_key, leaf_key] = &keys;
    let (root, middle) = (authority("root"), authority("intermediate"));
    let root_der = root.self_signed(root_key).unwrap();
    let root_pem = X509::from_der(root_der.der()).unwrap().to_pem().unwrap();
    let signed = middle.signed_by(middle_key, &Issuer::from_params(&root, root_key));
    let signed = X509::from_der(signed.unwrap().der()).unwrap();
    let leaf = CertificateParams::new(vec![HOST.to_owned()]).unwrap();
    let leaf = leaf.signed_by(leaf_key, &Issuer::from_params(&middle, middle_key));
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    let key = PKey::private_key_from_der(&leaf_key.serialize_der()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    let leaf = X509::from_der(leaf.unwrap().der()).unwrap();
    acceptor.set_certificate(&leaf).unwrap();
    acceptor.add_extra_chain_cert(signed).unwrap();
    let acceptor = acceptor.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for socket in listener.incoming() {
            let socket = socket.unwrap();
            socket.set_nodelay(true).unwrap();
            let mut stream = acceptor.accept(socket).unwrap();
            stream.write_all(b"!").unwrap();
            stream.read_to_end(&mut Vec::new()).ok();
        }
    });
    (address, Roots::Pem(root_pem))
}

async fn visit(tickets: &Tickets, address: SocketAddr) -> bool {
    let socket = TcpStream::connect(address).await.unwrap();
    socket.set_nodelay(true).unwrap();
    let mut stream = tickets.connect(socket).await.unwrap();
    stream.read_u8().await.unwrap();
    stream.ssl().session_reused()
}

async fn full(connector: &Arc<TlsConnector>, address: SocketAddr) {
    for _ in 0..HANDSHAKES {
        let fresh = Tickets::new(Arc::clone(connector), HOST);
        assert!(!visit(&fresh, address).await);
    }
}

async fn resumed(tickets: &Tickets, address: SocketAddr) {
    for _ in 0..HANDSHAKES {
        assert!(visit(tickets, address).await);
    }
}

fn cpu_nanos() -> u64 {
    let stat = fs::read_to_string("/proc/thread-self/schedstat").unwrap();
    stat.split(' ').next().unwrap().parse().unwrap()
}

fn resident_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with("VmRSS"));
    let size = line.unwrap().split_whitespace().nth(1).unwrap();
    size.parse().unwrap()
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let (address, roots) = serve();
    let profile = include_str!("../testdata/chromium-156-linux.json");
    let mut spec: TlsSpec = serde_json::from_str(profile).unwrap();
    spec.resumption = true;
    let connector = Arc::new(TlsConnector::new(&spec, &roots).unwrap());
    let fresh = || Tickets::new(Arc::clone(&connector), HOST);
    let returning = fresh();
    visit(&returning, address).await;
    for _ in 0..ROUNDS {
        let start = cpu_nanos();
        full(&connector, address).await;
        let between = cpu_nanos();
        resumed(&returning, address).await;
        let (full, resumed) = (between - start, cpu_nanos() - between);
        let micros = |nanos: u64| nanos / HANDSHAKES / 1_000;
        println!("full {} us, resumed {} us", micros(full), micros(resumed));
    }
    let before = resident_kib();
    let mut kept = Vec::new();
    for _ in 0..KEPT {
        let tickets = fresh();
        visit(&tickets, address).await;
        kept.push(tickets);
    }
    let grown = resident_kib() - before;
    println!("{} bytes per host kept", grown * 1024 / KEPT);
}
