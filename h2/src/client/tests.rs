mod lifecycle;
mod messages;
mod peer;
mod server;
mod server_edges;
mod wire;

use crate::H2Spec;

const CHROME_LIKE: &str = include_str!("../../testdata/chrome_like.json");

fn chrome_like_json() -> serde_json::Value {
    serde_json::from_str(CHROME_LIKE).unwrap()
}

fn spec(json: serde_json::Value) -> H2Spec {
    serde_json::from_value(json).unwrap()
}

fn chrome_like() -> H2Spec {
    spec(chrome_like_json())
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
