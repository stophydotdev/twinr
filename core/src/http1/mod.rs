//! HTTP/1.1 on one connection at a time: the request head in the persona's order and casing.

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "sessions send HTTP/1.1 once the exchange lands")
)]
mod head;

pub(crate) use head::is_token;
#[cfg_attr(
    not(test),
    expect(
        unused_imports,
        reason = "sessions send HTTP/1.1 once the exchange lands"
    )
)]
pub(crate) use head::{encode, ordered, template};
