use std::fmt;

use serde::{Deserialize, Serialize};

/// A Google QUIC tag: four ASCII bytes such as `ORIG`, serialized as that text.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct QuicTag(pub [u8; 4]);

impl TryFrom<String> for QuicTag {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let bytes = <[u8; 4]>::try_from(text.as_bytes()).ok();
        let tag = bytes.filter(|bytes| bytes.iter().all(u8::is_ascii_graphic));
        tag.map(Self)
            .ok_or("a QUIC tag is four visible ASCII characters")
    }
}

impl From<QuicTag> for String {
    fn from(tag: QuicTag) -> Self {
        String::from_utf8_lossy(&tag.0).into_owned()
    }
}

impl fmt::Debug for QuicTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", String::from_utf8_lossy(&self.0))
    }
}
