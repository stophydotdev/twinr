use twinr_h2::Field;

use super::static_table::{self, Match};
use super::{prefix, put_int, put_string};
use crate::QpackPolicy;

/// Appends `fields` as one field section that refers to the static table only, as Chrome
/// encodes while it may not insert into the peer's dynamic table: before the peer's SETTINGS
/// arrive, or when the peer allows no capacity.
///
/// A field in the static table goes out indexed, a name in it as a literal with a name
/// reference, any other field as literal name and value. `cookie` is split into one field per
/// crumb when the policy says so (RFC 9114 section 4.2.1).
pub fn encode_field_section(fields: &[Field], policy: QpackPolicy, out: &mut Vec<u8>) {
    out.extend([0x00, 0x00]);
    let lines = fields.iter().flat_map(|field| {
        let crumbled = policy.cookie_crumbling && field.name.as_ref() == b"cookie";
        let values = if crumbled {
            crumbs(&field.value)
        } else {
            vec![field.value.as_ref()]
        };
        values.into_iter().map(|value| (field.name.as_ref(), value))
    });
    for (name, value) in lines {
        encode_field(name, value, policy, out);
    }
}

fn encode_field(name: &[u8], value: &[u8], policy: QpackPolicy, out: &mut Vec<u8>) {
    let use_huffman = |raw: &[u8]| policy.use_huffman(raw);
    match static_table::find(name, value) {
        Match::Field(index) => put_int(index, prefix(6, 0b1100_0000), out),
        Match::Name(index) => {
            put_int(index, prefix(4, 0b0101_0000), out);
            put_string(value, use_huffman(value), prefix(7, 0), out);
        }
        Match::None => {
            put_string(name, use_huffman(name), prefix(3, 0b0010_0000), out);
            put_string(value, use_huffman(value), prefix(7, 0), out);
        }
    }
}

/// The crumbs of a cookie value: split at each `;`, dropping one space after it, as Chrome's
/// `ValueSplittingHeaderList` does.
fn crumbs(value: &[u8]) -> Vec<&[u8]> {
    let crumbs = value.split(|&byte| byte == b';').enumerate();
    crumbs
        .map(|(index, crumb)| trim_crumb(index, crumb))
        .collect()
}

fn trim_crumb(index: usize, crumb: &[u8]) -> &[u8] {
    if index > 0 {
        crumb.strip_prefix(b" ").unwrap_or(crumb)
    } else {
        crumb
    }
}
