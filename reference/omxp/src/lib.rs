//! OMXP Draft 2 reference implementation.
//!
//! This crate is a readable reference for implementers, not production mail
//! software: storage is in memory, DNS is a trait with an in-memory fake
//! and, with feature `dns` (default), a DNSSEC-validating resolver, and only
//! the parts of the spec listed in `implementations/omxp-ref.md` exist.

pub mod authz;
pub mod client;
pub mod conformance;
pub mod dane;
pub mod direct;
pub mod discovery;
#[cfg(feature = "dns")]
pub mod dns;
pub mod e2ee;
pub mod error;
pub mod evidence;
pub mod hopsig;
pub mod ijson;
pub mod jcs;
pub mod keys;
pub mod log;
pub mod model;
pub mod msgsig;
#[cfg(feature = "dns")]
pub mod node;
pub mod read_receipt;
pub mod receipt;
pub mod server;
pub mod status;
pub mod store;
pub mod testing;
pub mod transparency;
pub mod tunnel;
pub mod vectors;
pub mod wrapped;

pub use error::{Code, Error, Result};

use base64::Engine;
use sha2::{Digest, Sha256};

/// Maximum size of a message (01 §5.1).
pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024;
/// Maximum size of a policy document (01 §2.5).
pub const MAX_POLICY_SIZE: usize = 256 * 1024;
/// Fast path limit (01 §4.5).
pub const FAST_PATH_LIMIT: usize = 64 * 1024;
/// Allowed clock skew for hop signatures (01 §3.2).
pub const HOP_SKEW: i64 = 300;
/// Freshness window into the past (01 §3.7 rule 3).
pub const MAX_AGE_PAST: i64 = 7 * 86400;
/// Freshness window into the future (01 §3.7 rule 3).
pub const MAX_AGE_FUTURE: i64 = 86400;

/// `sha256:<lowercase hex>`: message IDs and blob IDs (01 §5.1, §5.4).
pub fn sha256_id(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Standard base64 with padding: RFC 8941 Byte Sequences and MIME.
pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// base64url without padding: keys and signatures inside JSON (01 §3.1).
pub fn b64u(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64u_decode(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| Error::new(Code::Schema, "invalid base64url"))
}

/// Signature contexts of 01 §3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    Message,
    Policy,
    KeyEndorsement,
    Receipt,
    TunnelBinding,
    DirectPath,
    TreeHead,
    ReadConsent,
    KeySet,
    Sealed,
    SealedInner,
    UserKeys,
    UserKeysAccount,
    AccountEndorsement,
    MlsCommit,
    MlsCommitAuth,
    PinOverride,
}

impl Context {
    pub fn as_str(self) -> &'static str {
        match self {
            Context::Message => "message",
            Context::Policy => "policy",
            Context::KeyEndorsement => "key-endorsement",
            Context::Receipt => "receipt",
            Context::TunnelBinding => "tunnel-binding",
            Context::DirectPath => "direct-path",
            Context::TreeHead => "tree-head",
            Context::ReadConsent => "read-consent",
            Context::KeySet => "key-set",
            Context::Sealed => "sealed",
            Context::SealedInner => "sealed-inner",
            Context::UserKeys => "user-keys",
            Context::UserKeysAccount => "user-keys-account",
            Context::AccountEndorsement => "account-endorsement",
            Context::MlsCommit => "mls-commit",
            Context::MlsCommitAuth => "mls-commit-auth",
            Context::PinOverride => "pin-override",
        }
    }
}

/// `"OMXP/1 " || context || 0x00 || payload`: the bytes every non-hop
/// signature covers (01 §3.1).
pub fn signed_bytes(ctx: Context, payload: &[u8]) -> Vec<u8> {
    let mut v = format!("OMXP/1 {}\0", ctx.as_str()).into_bytes();
    v.extend_from_slice(payload);
    v
}

/// Parses an RFC 3339 timestamp in UTC (`Z` or `+00:00`) to Unix seconds.
pub fn parse_time(s: &str) -> Result<i64> {
    let t = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .map_err(|_| Error::new(Code::Schema, format!("invalid timestamp {s:?}")))?;
    if t.offset() != time::UtcOffset::UTC {
        return Err(Error::new(
            Code::Schema,
            format!("timestamp not in UTC: {s:?}"),
        ));
    }
    Ok(t.unix_timestamp())
}

/// Formats Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_time(unix: i64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(unix).expect("timestamp in range");
    t.format(&time::format_description::well_known::Rfc3339)
        .expect("formattable")
}

/// Current Unix time in seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// DER blocks of a PEM file (certificates, PKCS#8 keys).
pub fn pem_to_der(pem: &str) -> Result<Vec<Vec<u8>>> {
    pem.split("-----END")
        .map(|block| {
            block
                .lines()
                .filter(|l| !l.contains("-----"))
                .collect::<String>()
        })
        .filter(|b64| !b64.trim().is_empty())
        .map(|b64| {
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|_| Error::new(Code::Schema, "invalid PEM"))
        })
        .collect()
}

/// Random bytes from the OS.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS random source");
    b
}
