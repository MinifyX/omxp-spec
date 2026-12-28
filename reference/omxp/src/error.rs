//! One error type with a stable code. The codes are used in
//! `application/problem+json` responses (member `omxp`) and in the negative
//! test vectors; the list is the table in 01 §4.7.

use std::fmt;

macro_rules! codes {
    ($($name:ident => $s:literal),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Code { $($name),* }
        impl Code {
            pub fn as_str(self) -> &'static str { match self { $(Code::$name => $s),* } }
            pub fn parse(s: &str) -> Option<Code> { match s { $($s => Some(Code::$name),)* _ => None } }
        }
    };
}

codes! {
    InvalidJson => "invalid-json",
    TooLarge => "too-large",
    TooDeep => "too-deep",
    DuplicateKey => "duplicate-key",
    InvalidNumber => "invalid-number",
    InvalidString => "invalid-string",
    Schema => "schema",
    InvalidAddress => "invalid-address",
    InvalidDisplayString => "invalid-display-string",
    InvalidFileName => "invalid-file-name",
    DanglingCid => "dangling-cid",
    UndeclaredBlob => "undeclared-blob",
    BadSignature => "bad-signature",
    MissingSignature => "missing-signature",
    UnknownKey => "unknown-key",
    RetiredKey => "retired-key",
    RevokedKey => "revoked-key",
    WrongKeyUse => "wrong-key-use",
    Unauthorized => "unauthorized",
    Stale => "stale",
    Future => "future",
    HopClockSkew => "hop-clock-skew",
    HopReplay => "hop-replay",
    DigestMismatch => "digest-mismatch",
    Size => "size",
    Loop => "loop",
    KeyChange => "key-change",
    TransparencyMissing => "transparency-missing",
    TransparencyInvalid => "transparency-invalid",
    PolicyFetch => "policy-fetch-failure",
    PolicyInvalid => "policy-invalid",
    Ssrf => "address-not-allowed",
    Dnssec => "dnssec-bogus",
    NoOmxp => "no-omxp",
    Mismatch => "envelope-mismatch",
    MessageIdMismatch => "message-id-mismatch",
    NotFound => "not-found",
    Conflict => "conflict",
    Idempotency => "idempotency-key",
    AllRejected => "all-rejected",
    Incomplete => "incomplete",
    BlobMismatch => "blob-mismatch",
    UnsupportedExtension => "unsupported-extension",
    TunnelInvalid => "tunnel-invalid",
    TunnelRecipient => "tunnel-recipient",
    DirectPathSession => "direct-path:session",
    NoKeys => "no-keys",
    SealedInvalid => "sealed-invalid",
    SealedMismatch => "sealed-mismatch",
    MlsEpoch => "mls-epoch",
    MlsUnknownGroup => "mls-unknown-group",
    MlsAuth => "mls-auth",
    Http => "http",
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: Code,
    pub detail: String,
    /// HTTP status, when the error came from a peer's response.
    pub status: Option<u16>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        Error {
            code,
            detail: detail.into(),
            status: None,
        }
    }

    /// Retry classification of 01 §4.7: 408, 425, 429, 5xx and network errors
    /// (no status) are temporary, other 4xx permanent.
    pub fn retryable(&self) -> bool {
        match self.status {
            Some(s) => matches!(s, 408 | 425 | 429) || s >= 500,
            None => matches!(
                self.code,
                Code::PolicyFetch
                    | Code::Http
                    | Code::KeyChange
                    | Code::Dnssec
                    | Code::TransparencyMissing
                    | Code::TransparencyInvalid
            ),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.detail)
    }
}

impl std::error::Error for Error {}

/// Retry delay for attempt `n` (0-based): start 1 min, doubling, cap 1 h (01 §4.7).
pub fn backoff(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs(60u64.saturating_mul(1 << attempt.min(6)).min(3600))
}

/// Senders give up after 5 days (01 §4.7).
pub fn give_up(first_attempt: i64, now: i64) -> bool {
    now - first_attempt > 5 * 86400
}
