use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{CertificateParams, CustomExtension, KeyPair, PublicKeyData, SigningKey};
use tokio::net::{TcpListener, TcpStream};

use crate::tls::ffi::{Context, Stream};
use crate::tls::testing::{firefox_153, pem};
use crate::tls::{Alpn, Error, Roots, TlsConnector, TlsStream};

const HOST: &str = "example.test";
const DELEGATION_USAGE: &[u64] = &[1, 3, 6, 1, 4, 1, 44363, 44];
const ECDSA_P256_SHA256: u16 = 0x0403;
const DAY: u64 = 24 * 60 * 60;

struct Delegation {
    leaf: Vec<u8>,
    leaf_key: KeyPair,
    not_before: u64,
}

fn p256() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
}

fn leaf(usage: bool) -> Delegation {
    let leaf_key = p256();
    let mut params = CertificateParams::new(vec![HOST.to_owned()]).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let not_before = now - DAY;
    params.not_before = (SystemTime::UNIX_EPOCH + Duration::from_secs(not_before)).into();
    if usage {
        let extension = CustomExtension::from_oid_content(DELEGATION_USAGE, vec![0x05, 0x00]);
        params.custom_extensions.push(extension);
    }
    let leaf = params.self_signed(&leaf_key).unwrap();
    Delegation {
        leaf: leaf.der().to_vec(),
        leaf_key,
        not_before,
    }
}

/// A delegated credential for `key`, valid until `lasts` from now, signed by the leaf.
fn credential(delegation: &Delegation, key: &KeyPair, lasts: Duration) -> Vec<u8> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let valid_time = u32::try_from(now - delegation.not_before + lasts.as_secs()).unwrap();
    let spki = key.subject_public_key_info();
    let mut credential = valid_time.to_be_bytes().to_vec();
    credential.extend(ECDSA_P256_SHA256.to_be_bytes());
    credential.extend(&u32::try_from(spki.len()).unwrap().to_be_bytes()[1..]);
    credential.extend(spki);
    let mut message = vec![0x20; 64];
    message.extend(b"TLS, server delegated credentials\0");
    message.extend(&delegation.leaf);
    message.extend(&credential);
    message.extend(ECDSA_P256_SHA256.to_be_bytes());
    let signature = delegation.leaf_key.sign(&message).unwrap();
    credential.extend(ECDSA_P256_SHA256.to_be_bytes());
    credential.extend(u16::try_from(signature.len()).unwrap().to_be_bytes());
    credential.extend(signature);
    credential
}

async fn handshake(delegation: &Delegation, dc_key: &KeyPair, dc: &[u8]) -> Result<(), Error> {
    let mut context = Context::server(Alpn::H2).unwrap();
    let key = dc_key.serialize_der();
    context.set_delegated(&delegation.leaf, &key, dc).unwrap();
    let tls = Stream::server(&Arc::new(context), None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        TlsStream::handshake(socket, tls).await.ok();
    });
    let pem = pem(&delegation.leaf);
    let connector = TlsConnector::new(&firefox_153(), &Roots::Pem(pem)).unwrap();
    let socket = TcpStream::connect(address).await.unwrap();
    connector.connect(HOST, socket).await.map(drop)
}

#[tokio::test]
async fn a_delegated_credential_signed_by_the_leaf_carries_the_handshake() {
    let delegation = leaf(true);
    let dc_key = p256();
    let dc = credential(&delegation, &dc_key, Duration::from_secs(DAY));
    handshake(&delegation, &dc_key, &dc).await.unwrap();
}

#[tokio::test]
async fn a_forged_expired_long_lived_or_undelegated_credential_is_refused() {
    let delegation = leaf(true);
    let dc_key = p256();
    let mut forged = credential(&delegation, &dc_key, Duration::from_secs(DAY));
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let expired = credential(&delegation, &dc_key, Duration::ZERO);
    let long_lived = credential(&delegation, &dc_key, Duration::from_secs(8 * DAY));
    let undelegated = leaf(false);
    let unmarked = credential(&undelegated, &dc_key, Duration::from_secs(DAY));
    for (leaf, dc) in [
        (&delegation, forged),
        (&delegation, expired),
        (&delegation, long_lived),
        (&undelegated, unmarked),
    ] {
        let refused = handshake(leaf, &dc_key, &dc).await;
        assert!(matches!(refused, Err(Error::Handshake(_))), "{refused:?}");
    }
}
