//! RFC 9112 chunk extensions, which a chunk size line may carry and twinr skips.

use crate::http1::is_token;

/// Whether `rest` is RFC 9112 `chunk-ext`: any number of `;name` or `;name=value`, with optional
/// spaces and tabs around `;` and `=`, where a name is a token and a value a token or a quoted
/// string.
pub(super) fn is_chunk_ext(mut rest: &[u8]) -> bool {
    while let Some(after) = one_extension(rest) {
        rest = after;
    }
    rest.is_empty()
}

/// What follows the one extension at the start of `rest`, or `None` when none starts there.
fn one_extension(rest: &[u8]) -> Option<&[u8]> {
    let after = without_whitespace(rest).strip_prefix(b";")?;
    let (name, after) = token(without_whitespace(after));
    if name.is_empty() {
        return None;
    }
    match without_whitespace(after).strip_prefix(b"=") {
        Some(value) => past_value(without_whitespace(value)),
        None => Some(after),
    }
}

/// What follows a token or a quoted string at the start of `value`, or `None` when neither does.
fn past_value(value: &[u8]) -> Option<&[u8]> {
    let Some(mut quoted) = value.strip_prefix(b"\"") else {
        let (name, after) = token(value);
        return (!name.is_empty()).then_some(after);
    };
    loop {
        quoted = match quoted {
            [b'"', after @ ..] => return Some(after),
            [b'\\', escaped, after @ ..] if is_quotable(*escaped) => after,
            [byte, after @ ..] if is_quoted_text(*byte) => after,
            _ => return None,
        };
    }
}

/// Whether `byte` may stand unescaped in a quoted string: RFC 9110 `qdtext`.
const fn is_quoted_text(byte: u8) -> bool {
    matches!(byte, b'\t' | b' ' | 0x21 | 0x23..=0x5b | 0x5d..=0x7e | 0x80..)
}

/// Whether `byte` may follow a backslash in a quoted string: RFC 9110 `quoted-pair`.
const fn is_quotable(byte: u8) -> bool {
    matches!(byte, b'\t' | b' '..=0x7e | 0x80..)
}

fn token(bytes: &[u8]) -> (&[u8], &[u8]) {
    let length = bytes.iter().take_while(|&&byte| is_token(&[byte])).count();
    bytes.split_at(length)
}

fn without_whitespace(bytes: &[u8]) -> &[u8] {
    let blank = bytes
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    bytes.get(blank..).unwrap_or_default()
}
