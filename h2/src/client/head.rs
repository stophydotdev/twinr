//! The HTTP/2 message rules a response head and its trailers must follow (RFC 9113 section 8).

use crate::Field;

pub(super) enum Head {
    Informational,
    Final { status: u16, headers: Vec<Field> },
}

const CONNECTION_SPECIFIC: [&[u8]; 5] = [
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"upgrade",
];

/// Splits a response head into its status and its header fields.
pub(super) fn response_head(mut fields: Vec<Field>) -> Result<Head, &'static str> {
    let Some(first) = fields.first() else {
        return Err("response head without :status");
    };
    if first.name != ":status" {
        return Err("response head must start with :status");
    }
    let status = parse_status(&first.value)?;
    if status == 101 {
        return Err("101 Switching Protocols is not allowed in HTTP/2");
    }
    let headers = fields.split_off(1);
    check_regular(&headers)?;
    if (100..200).contains(&status) {
        return Ok(Head::Informational);
    }
    Ok(Head::Final { status, headers })
}

/// The body length the `content-length` fields promise; when there are several, they must
/// agree.
pub(super) fn content_length(headers: &[Field]) -> Result<Option<u64>, &'static str> {
    let mut length = None;
    for field in headers
        .iter()
        .filter(|field| field.name == "content-length")
    {
        let value = parse_length(&field.value).ok_or("invalid content-length")?;
        if length.is_some_and(|seen| seen != value) {
            return Err("conflicting content-length");
        }
        length = Some(value);
    }
    Ok(length)
}

fn parse_length(value: &[u8]) -> Option<u64> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// Checks trailers: regular fields only.
pub(super) fn trailers(fields: Vec<Field>) -> Result<Vec<Field>, &'static str> {
    check_regular(&fields)?;
    Ok(fields)
}

fn parse_status(value: &[u8]) -> Result<u16, &'static str> {
    let [hundreds, tens, units] =
        <[u8; 3]>::try_from(value).map_err(|_| "status must be three digits")?;
    if ![hundreds, tens, units].iter().all(u8::is_ascii_digit) || hundreds == b'0' {
        return Err("status must be three digits from 100");
    }
    let digit = |byte: u8| u16::from(byte - b'0');
    Ok(digit(hundreds) * 100 + digit(tens) * 10 + digit(units))
}

fn check_regular(fields: &[Field]) -> Result<(), &'static str> {
    for field in fields {
        if field.name.first() == Some(&b':') {
            return Err("pseudo-header out of place");
        }
        if field.name.iter().any(u8::is_ascii_uppercase) {
            return Err("uppercase field name");
        }
        if CONNECTION_SPECIFIC.contains(&&field.name[..]) {
            return Err("connection-specific field");
        }
    }
    Ok(())
}
