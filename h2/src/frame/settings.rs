//! SETTINGS identifiers and values, validated against the ranges RFC 9113 allows.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::values::{ErrorCode, MAX_31_BIT};

/// A SETTINGS identifier. Any 16-bit value is valid, because peers must ignore ids they do
/// not know and browsers send reserved ids on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "u16", into = "u16")]
pub struct SettingId(pub u16);

impl SettingId {
    /// `SETTINGS_HEADER_TABLE_SIZE` (1): the HPACK table the sender's decoder allows.
    pub const HEADER_TABLE_SIZE: Self = Self(0x1);
    /// `SETTINGS_ENABLE_PUSH` (2): whether server push is allowed, 0 or 1.
    pub const ENABLE_PUSH: Self = Self(0x2);
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` (3): streams the sender lets its peer open.
    pub const MAX_CONCURRENT_STREAMS: Self = Self(0x3);
    /// `SETTINGS_INITIAL_WINDOW_SIZE` (4): each stream's starting receive window.
    pub const INITIAL_WINDOW_SIZE: Self = Self(0x4);
    /// `SETTINGS_MAX_FRAME_SIZE` (5): the largest frame payload the sender accepts.
    pub const MAX_FRAME_SIZE: Self = Self(0x5);
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` (6): the advisory limit on a decoded field list.
    pub const MAX_HEADER_LIST_SIZE: Self = Self(0x6);
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (8, RFC 8441): extended CONNECT, 0 or 1.
    pub const ENABLE_CONNECT_PROTOCOL: Self = Self(0x8);
    /// `SETTINGS_NO_RFC7540_PRIORITIES` (9, RFC 9218): 1 drops RFC 7540 priorities.
    pub const NO_RFC7540_PRIORITIES: Self = Self(0x9);
}

impl From<u16> for SettingId {
    fn from(id: u16) -> Self {
        Self(id)
    }
}

impl From<SettingId> for u16 {
    fn from(id: SettingId) -> Self {
        id.0
    }
}

/// The smallest `SETTINGS_MAX_FRAME_SIZE`, which is also every peer's starting value.
pub const MIN_MAX_FRAME_SIZE: u32 = 16_384;
/// The largest `SETTINGS_MAX_FRAME_SIZE`: `2^24 - 1`.
pub const MAX_MAX_FRAME_SIZE: u32 = 16_777_215;

/// One SETTINGS entry. Known ids only hold values RFC 9113 allows; unknown ids hold anything.
///
/// Serialized as `[id, value]`, the order a fingerprint string lists them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "(SettingId, u32)", into = "(SettingId, u32)")]
pub struct Setting {
    id: SettingId,
    value: u32,
}

impl Setting {
    /// A setting, checked against the range its id allows.
    ///
    /// # Errors
    ///
    /// [`InvalidSetting`] when the value is out of range for a known id, carrying the error
    /// code a peer must answer it with.
    pub fn new(id: SettingId, value: u32) -> Result<Self, InvalidSetting> {
        let code = match id {
            SettingId::ENABLE_PUSH
            | SettingId::ENABLE_CONNECT_PROTOCOL
            | SettingId::NO_RFC7540_PRIORITIES
                if value > 1 =>
            {
                Some(ErrorCode::PROTOCOL_ERROR)
            }
            SettingId::INITIAL_WINDOW_SIZE if value > MAX_31_BIT => {
                Some(ErrorCode::FLOW_CONTROL_ERROR)
            }
            SettingId::MAX_FRAME_SIZE
                if !(MIN_MAX_FRAME_SIZE..=MAX_MAX_FRAME_SIZE).contains(&value) =>
            {
                Some(ErrorCode::PROTOCOL_ERROR)
            }
            _ => None,
        };
        match code {
            Some(code) => Err(InvalidSetting { id, value, code }),
            None => Ok(Self { id, value }),
        }
    }

    /// The identifier.
    #[must_use]
    pub const fn id(self) -> SettingId {
        self.id
    }

    /// The value.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.value
    }
}

impl TryFrom<(SettingId, u32)> for Setting {
    type Error = InvalidSetting;

    fn try_from((id, value): (SettingId, u32)) -> Result<Self, InvalidSetting> {
        Self::new(id, value)
    }
}

impl From<Setting> for (SettingId, u32) {
    fn from(setting: Setting) -> Self {
        (setting.id, setting.value)
    }
}

/// A setting value out of range for its id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSetting {
    /// The setting's id.
    pub id: SettingId,
    /// The rejected value.
    pub value: u32,
    /// The connection error a receiver must raise.
    pub code: ErrorCode,
}

impl fmt::Display for InvalidSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "setting {} cannot be {} ({})",
            self.id.0, self.value, self.code
        )
    }
}

impl std::error::Error for InvalidSetting {}
