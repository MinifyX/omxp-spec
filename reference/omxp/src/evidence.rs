//! Evidence bundles (09 §11): independent evidence that dates an original's
//! signature before its key was retired or revoked. The bundle is unsigned;
//! every element is checked on its own and key states come from the
//! verifier's policies, never from the bundle, so whoever assembles it can
//! only leave evidence out.

use crate::keys::Purpose;
use crate::model::{Message, Policy, ReceiptStatus, split_key_id};
use crate::receipt::verify_receipt;
use crate::{Code, Error, Result, jcs, msgsig, parse_time, sha256_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Bundle {
    pub omxp_evidence: u8,
    pub message: String,
    pub signature: String,
    /// Receipts exactly as received (JSON, so the signed bytes stay intact).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receipts: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timestamps: Vec<Timestamp>,
}

/// Element limits of 09 §11; a larger bundle is `schema` (invalid).
pub const MAX_RECEIPTS: usize = 64;
pub const MAX_TIMESTAMPS: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timestamp {
    pub tst: String,
}

/// Checks an RFC 3161 token (base64url) against a SHA-256 imprint and
/// returns its `genTime` (Unix seconds) if the token is valid and issued by
/// a TSA the verifier trusts.
/// shortcut: the reference has no CMS/X.509 parser, so callers supply this
/// check (tests use a fake); add a real one when a light DER/CMS crate is acceptable.
pub type TsaCheck<'a> = &'a dyn Fn(&str, &[u8; 32]) -> Option<i64>;

/// Result of 09 §11 step 4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Level {
    Valid,
    Dated,
    /// Dated only by receipts of these domains.
    DatedByReceipt(Vec<String>),
    Undated,
    Revoked,
}

impl Level {
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Valid => "valid",
            Level::Dated => "dated",
            Level::DatedByReceipt(_) => "dated-by-receipt",
            Level::Undated => "undated",
            Level::Revoked => "revoked",
        }
    }
}

impl Bundle {
    /// A bundle without evidence yet; add receipts and timestamps.
    pub fn new(message_bytes: &[u8], signature: &str) -> Bundle {
        Bundle {
            omxp_evidence: 1,
            message: sha256_id(message_bytes),
            signature: signature.into(),
            receipts: vec![],
            timestamps: vec![],
        }
    }

    /// The imprint a bundle timestamp must cover: SHA-256 over the JCS of
    /// `{"message", "signature"}` (09 §11).
    pub fn imprint(&self) -> [u8; 32] {
        let v = json!({ "message": self.message, "signature": self.signature });
        Sha256::digest(jcs::canonicalize(&v).expect("strings only").as_bytes()).into()
    }
}

/// Verifies `bundle` for the original `bytes` (09 §11). `policy` returns the
/// verifier's current policy of a domain. `Err` is the result `invalid`.
pub fn verify(
    bytes: &[u8],
    bundle: &Bundle,
    policy: &dyn Fn(&str) -> Option<Arc<Policy>>,
    tsa: TsaCheck,
) -> Result<Level> {
    if bundle.receipts.len() > MAX_RECEIPTS || bundle.timestamps.len() > MAX_TIMESTAMPS {
        return Err(Error::new(
            Code::Schema,
            "bundle has more receipts or timestamps than 09 §11 allows",
        ));
    }
    // Step 1: the original and its signature, key states from `policy`.
    if bundle.omxp_evidence != 1 || sha256_id(bytes) != bundle.message {
        return Err(Error::new(
            Code::MessageIdMismatch,
            "bundle is for another message",
        ));
    }
    let msg = Message::parse(bytes)?;
    let date = parse_time(&msg.date)?;
    let signers = msgsig::verify_message(
        bytes,
        &bundle.signature,
        &msg,
        date,
        Purpose::Evidence { at: date },
        policy,
    )?;
    // Step 2: cutoff (exclusive) and whether a revoked key is involved.
    let mut cutoff: Option<i64> = None;
    let mut revoked = false;
    for s in msgsig::parse(&bundle.signature)? {
        let p = policy(&s.domain).ok_or_else(|| Error::new(Code::UnknownKey, s.domain.clone()))?;
        let t = if let Some(k) = p.revoked.iter().find(|k| k.kid == s.kid) {
            revoked = true;
            parse_time(k.compromised_since.as_deref().unwrap_or(""))?
        } else if let Some(k) = p.retired.iter().find(|k| k.kid == s.kid) {
            parse_time(k.valid_until.as_deref().unwrap_or(""))? + 1
        } else {
            continue;
        };
        cutoff = Some(cutoff.map_or(t, |c| c.min(t)));
    }
    let Some(cutoff) = cutoff else {
        return Ok(Level::Valid);
    };
    // Step 3: each element on its own; failures are ignored.
    let imprint = bundle.imprint();
    if bundle
        .timestamps
        .iter()
        .any(|t| tsa(&t.tst, &imprint).is_some_and(|at| at < cutoff))
    {
        return Ok(Level::Dated);
    }
    let mut domains: Vec<String> = bundle
        .receipts
        .iter()
        .filter_map(|r| receipt_dates(r, bundle, &signers, cutoff, policy, tsa))
        .collect();
    domains.sort();
    domains.dedup();
    // Step 4.
    Ok(if !domains.is_empty() {
        Level::DatedByReceipt(domains)
    } else if revoked {
        Level::Revoked
    } else {
        Level::Undated
    })
}

/// The receipt's domain if the receipt counts as evidence before `cutoff`.
fn receipt_dates(
    v: &Value,
    bundle: &Bundle,
    signers: &[String],
    cutoff: i64,
    policy: &dyn Fn(&str) -> Option<Arc<Policy>>,
    tsa: TsaCheck,
) -> Option<String> {
    let (domain, kid) = split_key_id(v.get("by")?.as_str()?).ok()?;
    if signers.iter().any(|s| s == domain) {
        return None;
    }
    let p = policy(domain)?;
    let at = parse_time(v.get("at")?.as_str()?).ok()?;
    let r = verify_receipt(v, &p, Purpose::Stored { at }).ok()?;
    if r.message != bundle.message
        || !matches!(r.status, ReceiptStatus::Delivered | ReceiptStatus::Relayed)
        || at >= cutoff
    {
        return None;
    }
    // A receipt key retired since then counts only with the receipt's own
    // `tst` inside its window (09 §9: imprint over the receipt without `tst`).
    if let Some(k) = p.retired.iter().find(|k| k.kid == kid) {
        let until = parse_time(k.valid_until.as_deref()?).ok()?;
        let payload = jcs::without(v, &["tst"]).ok()?;
        let imprint: [u8; 32] = Sha256::digest(payload.as_bytes()).into();
        tsa(r.tst.as_deref()?, &imprint).filter(|t| *t <= until)?;
    }
    Some(domain.to_string())
}
