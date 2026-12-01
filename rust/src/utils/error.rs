use std::fmt;

/// Unified error type. Variants are coarse on purpose: callers branch on the
/// category, the message carries detail for logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Input bytes could not be parsed (truncated, bad magic, bad length).
    Malformed(String),
    /// Authentication failed (bad HMAC, bad AEAD tag, fingerprint mismatch).
    Auth(String),
    /// Packet replayed or too old for the replay window.
    Replay,
    /// Operation not valid in the current state.
    State(String),
    /// Unsupported feature, codec or cipher.
    Unsupported(String),
    /// A configured limit was reached (room full, too many sessions...).
    Limit(String),
    /// Unknown entity (session, room, track).
    NotFound(String),
    /// IO or runtime failure.
    Io(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Stable machine-readable code, mirrored by `RtcErrorCode` in TypeScript.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Malformed(_) => "ERR_MALFORMED",
            Error::Auth(_) => "ERR_AUTH",
            Error::Replay => "ERR_REPLAY",
            Error::State(_) => "ERR_STATE",
            Error::Unsupported(_) => "ERR_UNSUPPORTED",
            Error::Limit(_) => "ERR_LIMIT",
            Error::NotFound(_) => "ERR_NOT_FOUND",
            Error::Io(_) => "ERR_IO",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(m) => write!(f, "malformed: {m}"),
            Error::Auth(m) => write!(f, "authentication failed: {m}"),
            Error::Replay => write!(f, "replayed packet"),
            Error::State(m) => write!(f, "invalid state: {m}"),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
            Error::Limit(m) => write!(f, "limit reached: {m}"),
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::Io(m) => write!(f, "io: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Malformed(e.to_string())
    }
}

/// Shorthand for building a [`Error::Malformed`].
pub(crate) fn malformed(msg: impl Into<String>) -> Error {
    Error::Malformed(msg.into())
}
