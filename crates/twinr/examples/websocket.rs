//! Opens a WebSocket from a page, sends each message given, prints as many answers, then closes:
//! `cargo run -p twinr --example websocket -- wss://echo.example/ https://echo.example/ hello`.
#![expect(clippy::print_stdout, reason = "an example prints what it received")]

use std::error::Error;

use twinr::{Browser, Os, Session};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(url), Some(page)) = (args.next(), args.next()) else {
        return Err("usage: websocket <url> <page> [message]...".into());
    };
    let session = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .build()?;
    let mut socket = session.websocket(&url, &page).connect().await?;
    for text in args {
        socket.send(text).await?;
        let answer = socket.receive().await?;
        println!("{answer:?}");
    }
    let closed = socket.close(1000, "").await?;
    println!("{closed:?}");
    Ok(())
}
