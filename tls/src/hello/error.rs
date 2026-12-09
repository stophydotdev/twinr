//! Why bytes did not hold a ClientHello.

use std::{error, fmt, io};

/// Why bytes did not hold a ClientHello.
#[derive(Debug)]
pub enum ParseError {
    /// The bytes ended inside a field.
    Truncated,
    /// The bytes break the wire format; the text names the broken rule.
    Malformed(&'static str),
    /// Reading the records failed.
    Io(io::Error),
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => formatter.write_str("the bytes ended inside a field"),
            Self::Malformed(rule) => write!(formatter, "malformed: {rule}"),
            Self::Io(error) => write!(formatter, "i/o: {error}"),
        }
    }
}

impl error::Error for ParseError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Self::Truncated | Self::Malformed(_) => None,
            Self::Io(error) => Some(error),
        }
    }
}

impl From<io::Error> for ParseError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
