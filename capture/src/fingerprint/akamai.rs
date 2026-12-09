//! The Akamai HTTP/2 fingerprint: `settings|window update|priority frames|pseudo-header order`.

use crate::http2::{Body, Frame, HeaderBlock};

const ACK: u8 = 0x1;

/// The Akamai fingerprint of the client frames up to the first request, or `None` without a
/// request.
///
/// Settings are the first non-ACK SETTINGS frame on stream 0, `id:value` joined by `;`; the window
/// update is the connection increment, or `00` when none was sent; priority frames are
/// `stream:exclusive:depends_on:weight` joined by `,`, or `0`; the pseudo-headers are their first
/// letters in order, such as `m,a,s,p`.
#[must_use]
pub fn akamai(frames: &[Frame]) -> Option<String> {
    let mut settings = None;
    let mut window = None;
    let mut priorities = Vec::new();
    for frame in frames {
        let on_connection = frame.stream_id == 0;
        match &frame.body {
            Body::Settings(values)
                if settings.is_none() && on_connection && frame.flags & ACK == 0 =>
            {
                let pairs: Vec<String> = values
                    .iter()
                    .map(|setting| format!("{}:{}", setting.id, setting.value))
                    .collect();
                settings = Some(pairs.join(";"));
            }
            Body::Increment(increment) if on_connection && window.is_none() => {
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

#[cfg(test)]
mod tests {
    use super::akamai;
    use crate::http2::{Body, Frame, HeaderBlock, Setting};

    fn settings(flags: u8, stream_id: u32, values: &[(u16, u32)]) -> Frame {
        let values = values
            .iter()
            .map(|&(id, value)| Setting { id, value })
            .collect();
        Frame {
            kind: 4,
            name: "SETTINGS".to_owned(),
            flags,
            stream_id,
            length: 0,
            body: Body::Settings(values),
        }
    }

    #[test]
    fn settings_come_from_the_first_non_ack_settings_on_stream_zero() {
        let headers = Frame {
            kind: 1,
            name: "HEADERS".to_owned(),
            flags: 4,
            stream_id: 1,
            length: 0,
            body: Body::Headers(HeaderBlock::default()),
        };
        let frames = [
            settings(1, 0, &[]),
            settings(0, 3, &[(1, 1)]),
            settings(0, 0, &[(2, 0)]),
            settings(0, 0, &[(3, 3)]),
            headers.clone(),
        ];
        assert_eq!(akamai(&frames).as_deref(), Some("2:0|00|0|"));
        let empty_first = [settings(0, 0, &[]), settings(0, 0, &[(2, 0)]), headers];
        assert_eq!(akamai(&empty_first).as_deref(), Some("|00|0|"));
    }
}
