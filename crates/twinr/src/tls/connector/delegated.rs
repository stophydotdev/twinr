use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::sign::Signer;
use boring::ssl::{Ssl, SslAcceptor, SslMethod};
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use tokio::net::{TcpListener, TcpStream};

use crate::tls::testing::firefox_153;
use crate::tls::{Error, Roots, TlsConnector, ffi};

const HOST: &str = "example.test";
const DELEGATION_USAGE: &[u64] = &[1, 3, 6, 1, 4, 1, 44363, 44];
const ECDSA_P256_SHA256: u16 = 0x0403;
const DAY: u64 = 24 * 60 * 60;

struct Delegation {
    leaf: Vec<u8>,
    leaf_key: PKey<Private>,
    not_before: u64,
}

fn p256() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn leaf(usage: bool) -> Delegation {
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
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
    Delegation {
        leaf: params.self_signed(&leaf_key).unwrap().der().to_vec(),
        leaf_key: PKey::private_key_from_der(&leaf_key.serialize_der()).unwrap(),
        not_before,
    }
}

/// A delegated credential for `key`, valid until `lasts` from now, signed by the leaf.
fn credential(delegation: &Delegation, key: &PKey<Private>, lasts: Duration) -> Vec<u8> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let valid_time = u32::try_from(now - delegation.not_before + lasts.as_secs()).unwrap();
    let spki = key.public_key_to_der().unwrap();
    let mut credential = valid_time.to_be_bytes().to_vec();
    credential.extend(ECDSA_P256_SHA256.to_be_bytes());
    credential.extend(&u32::try_from(spki.len()).unwrap().to_be_bytes()[1..]);
    credential.extend(spki);
    let mut message = vec![0x20; 64];
    message.extend(b"TLS, server delegated credentials\0");
    message.extend(&delegation.leaf);
    message.extend(&credential);
    message.extend(ECDSA_P256_SHA256.to_be_bytes());
    let mut signer = Signer::new(MessageDigest::sha256(), &delegation.leaf_key).unwrap();
    let signature = signer.sign_oneshot_to_vec(&message).unwrap();
    credential.extend(ECDSA_P256_SHA256.to_be_bytes());
    credential.extend(u16::try_from(signature.len()).unwrap().to_be_bytes());
    credential.extend(signature);
    credential
}

async fn handshake(
    delegation: &Delegation,
    dc_key: &PKey<Private>,
    dc: &[u8],
) -> Result<(), Error> {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    ffi::add_delegated_credential(&mut acceptor, &delegation.leaf, dc_key, dc).unwrap();
    let context = acceptor.build().into_context();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let ssl = Ssl::new(&context).unwrap();
        tokio_boring::SslStreamBuilder::new(ssl, socket)
            .accept()
            .await
            .ok();
    });
    let pem = boring::x509::X509::from_der(&delegation.leaf)
        .unwrap()
        .to_pem()
        .unwrap();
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
