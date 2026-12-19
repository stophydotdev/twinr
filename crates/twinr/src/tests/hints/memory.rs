use super::{ACCEPT_CH, ASKED, CRITICAL_CH, get, golden, high_entropy};
use crate::tests::profiles::profile;
use crate::tests::server::{Reply, Seen, Server};
use crate::{Browser, HintMemory, Persona, PrivateAddresses, Session};

fn remembering(server: &Server, persona: Persona, memory: &HintMemory) -> Session {
    Session::builder()
        .persona(persona)
        .roots(server.roots.clone())
        .private_addresses(PrivateAddresses::Allow)
        .hint_memory(memory)
        .build()
        .unwrap()
}

async fn asking() -> Server {
    Server::start(|seen| match seen.path.as_str() {
        "/forget" => Reply::ok("forgotten").with("accept-ch", ""),
        _ => Reply::ok("hinted")
            .with("accept-ch", ASKED)
            .with("critical-ch", ASKED),
    })
    .await
}

fn sorted_hints(seen: &Seen) -> Vec<(String, String)> {
    let hints = seen
        .headers
        .iter()
        .filter(|(name, _)| name.starts_with("sec-ch-ua"));
    let mut hints: Vec<(String, String)> = hints.cloned().collect();
    hints.sort();
    hints
}

#[tokio::test]
async fn a_second_session_sharing_memory_sends_the_hints_up_front_as_chrome_does() {
    let server = asking().await;
    let memory = HintMemory::new();
    let first = remembering(&server, profile(Browser::Chrome, 159), &memory);
    assert_eq!(get(&first, &server).await.attempts.len(), 2);
    assert_eq!(memory.len(), 1);
    let second = remembering(&server, profile(Browser::Chrome, 159), &memory);
    let page = get(&second, &server).await;
    assert_eq!(page.attempts.len(), 1, "{:?}", page.attempts);
    let seen = server.seen();
    let [unhinted, restarted, remembered] = seen.as_slice() else {
        panic!("{seen:?}");
    };
    assert_eq!(high_entropy(unhinted), [""; 0]);
    assert_eq!(restarted.headers, golden(CRITICAL_CH));
    assert_eq!(remembered.headers, golden(ACCEPT_CH));
    assert_eq!(sorted_hints(remembered), sorted_hints(restarted));
    assert_eq!(server.connections(), 2);
}

#[tokio::test]
async fn origins_never_heard_from_and_other_personas_send_what_they_would_without_memory() {
    let (asked, unseen) = (asking().await, asking().await);
    let memory = HintMemory::new();
    get(
        &remembering(&asked, profile(Browser::Chrome, 159), &memory),
        &asked,
    )
    .await;
    let plain = super::session(&unseen, profile(Browser::Chrome, 159));
    get(&plain, &unseen).await;
    let shared = remembering(&unseen, profile(Browser::Chrome, 159), &memory);
    get(&shared, &unseen).await;
    let seen = unseen.seen();
    assert_eq!(seen.len(), 4);
    assert_eq!(seen[2].headers, seen[0].headers);
    assert_eq!(seen[3].headers, seen[1].headers);
    for other in [
        profile(Browser::Chrome, 158),
        profile(Browser::Firefox, 162),
    ] {
        let before = asked.seen().len();
        get(&remembering(&asked, other, &memory), &asked).await;
        assert_eq!(high_entropy(&asked.seen()[before]), [""; 0]);
    }
}

#[tokio::test]
async fn an_empty_accept_ch_clears_the_origins_ask_for_every_session() {
    let server = asking().await;
    let memory = HintMemory::new();
    let first = remembering(&server, profile(Browser::Chrome, 159), &memory);
    get(&first, &server).await;
    let forget = first.get(&server.url("/forget")).send().await.unwrap();
    assert_eq!(forget.status, 200);
    assert!(memory.is_empty());
    let later = remembering(&server, profile(Browser::Chrome, 159), &memory);
    let page = later.get(&server.url("/forget")).send().await.unwrap();
    assert_eq!(page.attempts.len(), 1);
    assert_eq!(high_entropy(&server.seen().pop().unwrap()), [""; 0]);
}
