//! Request pseudo-headers and the order a browser sends them in.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A request pseudo-header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PseudoHeader {
    /// `:method`.
    #[serde(rename = ":method")]
    Method,
    /// `:authority`.
    #[serde(rename = ":authority")]
    Authority,
    /// `:scheme`.
    #[serde(rename = ":scheme")]
    Scheme,
    /// `:path`.
    #[serde(rename = ":path")]
    Path,
}

impl PseudoHeader {
    /// The name as it goes on the wire.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Method => ":method",
            Self::Authority => ":authority",
            Self::Scheme => ":scheme",
            Self::Path => ":path",
        }
    }
}

/// The order a request's four pseudo-headers go out in, each exactly once.
///
/// Serialized as a list of names, such as `[":method", ":authority", ":scheme", ":path"]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<PseudoHeader>", into = "Vec<PseudoHeader>")]
pub struct PseudoOrder([PseudoHeader; 4]);

impl PseudoOrder {
    /// `Some` when `order` names each pseudo-header once.
    #[must_use]
    pub fn new(order: [PseudoHeader; 4]) -> Option<Self> {
        let unique = order
            .iter()
            .enumerate()
            .all(|(index, header)| !order.iter().skip(index + 1).any(|later| later == header));
        unique.then_some(Self(order))
    }

    /// The pseudo-headers in order.
    #[must_use]
    pub const fn get(self) -> [PseudoHeader; 4] {
        self.0
    }
}

/// A pseudo-header order that is not a permutation of the four request pseudo-headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidPseudoOrder;

impl fmt::Display for InvalidPseudoOrder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("pseudo_order must list :method, :authority, :scheme and :path once each")
    }
}

impl TryFrom<Vec<PseudoHeader>> for PseudoOrder {
    type Error = InvalidPseudoOrder;

    fn try_from(order: Vec<PseudoHeader>) -> Result<Self, InvalidPseudoOrder> {
        <[PseudoHeader; 4]>::try_from(order)
            .ok()
            .and_then(Self::new)
            .ok_or(InvalidPseudoOrder)
    }
}

impl From<PseudoOrder> for Vec<PseudoHeader> {
    fn from(order: PseudoOrder) -> Self {
        order.0.to_vec()
    }
}
