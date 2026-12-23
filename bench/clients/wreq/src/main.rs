//! `wreq-bench <scenario> ...` runs the scenarios [`bench_harness`] lists through wreq's Rust API
//! with the newest Chrome wreq-util ships, on Linux.

use bench_harness::{BoxError, Client, scenario};
use wreq::tls::trust::CertStore;
use wreq_util::{Emulation, Platform, Profile};

fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    if runtime.block_on(scenario::<Wreq>(&args))? {
        Ok(())
    } else {
        Err("usage: wreq-bench run|cold|burst|idle ...".into())
    }
}

#[derive(Clone)]
struct Wreq(wreq::Client);

impl Client for Wreq {
    fn trusting(ca: Vec<u8>) -> Result<Self, BoxError> {
        let chrome = Emulation::builder()
            .profile(Profile::Chrome149)
            .platform(Platform::Linux)
            .build();
        let client = wreq::Client::builder()
            .emulation(chrome)
            .cookie_store(true)
            .tls_cert_store(CertStore::from_pem_stack(ca)?);
        Ok(Self(client.build()?))
    }

    async fn get(&self, url: &str) -> Option<(u16, usize)> {
        let page = self.0.get(url).send().await.ok()?;
        let status = page.status().as_u16();
        Some((status, page.bytes().await.ok()?.len()))
    }
}
