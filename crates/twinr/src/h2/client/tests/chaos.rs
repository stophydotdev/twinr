use std::time::Duration;

use bytes::Bytes;

use super::peer::{Peer, block, data, headers, reset, start};
use super::{chrome_like, get, within};
use crate::h2::frame::{ErrorCode, Frame, GoAway, StreamId};
use crate::h2::{Client, Error};

const SEED: u64 = 0x7477_696e_7232;
const REQUESTS: usize = 300;
const DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    Reset,
    GoAway,
    Stall,
    Truncate,
    Malformed,
}

/// splitmix64: a fixed seed gives the same faults in the same order on every run.
struct Seeded(u64);

impl Seeded {
    fn fault(&mut self) -> Fault {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        match (mixed ^ (mixed >> 31)) % 10 {
            0 => Fault::Reset,
            1 => Fault::GoAway,
            2 => Fault::Stall,
            3 => Fault::Truncate,
            4 => Fault::Malformed,
            _ => Fault::None,
        }
    }
}

type Outcome = Result<Result<Bytes, Error>, tokio::time::error::Elapsed>;

async fn fetch(client: Client, path: String) -> Result<Bytes, Error> {
    let mut response = client.send(get(&path)).await?;
    response.body.read_all().await
}

async fn opened(peer: &mut Peer) -> u32 {
    loop {
        if let Frame::Headers(head) = peer.frame().await {
            return head.stream_id.get();
        }
    }
}

/// Plays `fault` on the stream just opened. Returns the connection if it survives.
async fn play(mut peer: Peer, stream: u32, fault: Fault, tag: &str) -> Option<Peer> {
    let head = |end| headers(stream, block(&[(":status", "200")]), end);
    match fault {
        Fault::None => {
            peer.write(&[head(false), data(stream, tag.to_owned(), true)])
                .await;
        }
        Fault::Reset => {
            peer.write(&[reset(stream, ErrorCode::INTERNAL_ERROR)])
                .await;
        }
        Fault::Stall => {}
        Fault::GoAway => {
            let last_stream_id = stream.checked_sub(2).and_then(StreamId::new);
            let (code, debug) = (ErrorCode::NO_ERROR, Bytes::new());
            peer.write(&[Frame::GoAway(GoAway {
                last_stream_id,
                code,
                debug,
            })])
            .await;
            return None;
        }
        Fault::Truncate => {
            peer.write(&[head(false), data(stream, "trunc", false)])
                .await;
            let ended = within(peer.hang_up()).await.unwrap();
            assert!(matches!(ended, Err(Error::Closed)), "{ended:?}");
            return None;
        }
        Fault::Malformed => {
            peer.write_raw(b"\x00\x00\x07\x06\x00\x00\x00\x00\x00short!!")
                .await;
            return None;
        }
    }
    Some(peer)
}

fn expected(fault: Fault, tag: &str, outcome: &Outcome) -> bool {
    match (fault, outcome) {
        (Fault::None, Ok(Ok(body))) => body == tag,
        (Fault::Reset, Ok(Err(Error::Reset(ErrorCode::INTERNAL_ERROR))))
        | (Fault::GoAway, Ok(Err(Error::Refused)))
        | (Fault::Stall, Err(_))
        | (Fault::Truncate, Ok(Err(Error::Closed))) => true,
        (Fault::Malformed, Ok(Err(Error::Protocol { code, .. }))) => {
            *code == ErrorCode::FRAME_SIZE_ERROR
        }
        _ => false,
    }
}

#[tokio::test(start_paused = true)]
async fn seeded_faults_give_every_request_exactly_the_outcome_its_fault_calls_for() {
    let mut seeded = Seeded(SEED);
    let mut connection: Option<(Client, Peer)> = None;
    let mut seen = Vec::new();
    for index in 0..REQUESTS {
        let (client, mut peer) = match connection.take() {
            Some(live) => live,
            None => start(&chrome_like(), &[]).await,
        };
        let (fault, tag) = (seeded.fault(), format!("/{index}"));
        let request = fetch(client.clone(), tag.clone());
        let outcome = tokio::spawn(tokio::time::timeout(DEADLINE, request));
        let stream = opened(&mut peer).await;
        let survivor = play(peer, stream, fault, &tag).await;
        let outcome = within(outcome).await.unwrap();
        assert!(
            expected(fault, &tag, &outcome),
            "{index} {fault:?}: {outcome:?}"
        );
        connection = survivor.map(|kept| (client, kept));
        seen.push(fault);
    }
    for fault in [
        Fault::None,
        Fault::Reset,
        Fault::GoAway,
        Fault::Stall,
        Fault::Truncate,
        Fault::Malformed,
    ] {
        assert!(seen.contains(&fault), "the seed never played {fault:?}");
    }
}
