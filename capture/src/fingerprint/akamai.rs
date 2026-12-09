//! The Akamai HTTP/2 fingerprint: `settings|window update|priority frames|pseudo-header order`.

use crate::http2::{Body, Frame, HeaderBlock};

/// The Akamai fingerprint of the client frames up to the first request, or `None` without a request.
///
/// Settings are `id:value` joined by `;`; the window update is the connection increment, or `00` when none was sent;
/// priority frames are `stream:exclusive:depends_on:weight` joined by `,`, or `0`; the pseudo-headers are their
/// first letters in order, such as `m,a,s,p`.
#[must_use]
pub fn akamai(frames: &[Frame]) -> Option<String> {
    let mut settings = None;
    let mut window = None;
    let mut priorities = Vec::new();
    for frame in frames {
        match &frame.body {
            Body::Settings(values) if settings.is_none() && !values.is_empty() => {
                let pairs: Vec<String> = values
                    .iter()
                    .map(|setting| format!("{}:{}", setting.id, setting.value))
                    .collect();
                settings = Some(pairs.join(";"));
            }
            Body::Increment(increment) if frame.stream_id == 0 && window.is_none() => {
                window = Some(increment.to_string());
            }
            Body::Priority(priority) => priorities.push(format!(
                "{}:{}:{}:{}",
                frame.stream_id,
                u8::from(priority.exclusive),
                priority.depends_on,
                priority.weight
            )),
            Body::Headers(block) => {
                return Some(format!(
                    "{}|{}|{}|{}",
                    settings.unwrap_or_default(),
                    window.unwrap_or_else(|| "00".to_owned()),
                    priority_frames(&priorities),
                    pseudo_header_order(block),
                ));
            }
            Body::Settings(_) | Body::Increment(_) | Body::Payload(_) => {}
        }
    }
    None
}

fn priority_frames(priorities: &[String]) -> String {
    if priorities.is_empty() {
        "0".to_owned()
    } else {
        priorities.join(",")
    }
}

fn pseudo_header_order(block: &HeaderBlock) -> String {
    let letters: Vec<&str> = block
        .fields
        .iter()
        .filter_map(|field| field.name.strip_prefix(':')?.get(..1))
        .collect();
    letters.join(",")
}
