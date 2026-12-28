//! JCS-signed objects: receipts (01 §4.6, context `receipt`, payload without
//! `sig`, `altSigs`, `tst`) and tunnel bindings (06 §5.2, context
//! `tunnel-binding`, payload without `sig`, `altSigs`). Values base64url.

use crate::keys::{KeyPair, Purpose, check_algs, find_key, pq_critical, verify_ctx};
use crate::model::{
    KeyUse, Policy, Reason, Receipt, ReceiptStatus, check_address, check_hash, split_key_id,
};
use crate::{Code, Context, Error, Result, b64u, b64u_decode, format_time, jcs, parse_time};
use serde_json::Value;

fn unsigned_fields(ctx: Context) -> &'static [&'static str] {
    match ctx {
        Context::Receipt => &["sig", "altSigs", "tst"],
        _ => &["sig", "altSigs"],
    }
}

/// Signs `v` in place: sets `by` to the key id and `sig`, and one `altSigs`
/// entry for an ML-DSA-65 companion (01 §3.5).
pub fn sign_object(v: &mut Value, ctx: Context, key: &KeyPair) -> Result<()> {
    v["by"] = Value::String(key.key_id());
    if let Some(pq) = &key.pq {
        // `altSigs` is outside the payload, so its `by` can go in first.
        v["altSigs"] = serde_json::json!([{ "by": pq.key_id(), "sig": "" }]);
    }
    let payload = jcs::without(v, unsigned_fields(ctx))?;
    v["sig"] = Value::String(b64u(&key.sign_ctx(ctx, payload.as_bytes())));
    if let Some(pq) = &key.pq {
        v["altSigs"][0]["sig"] = Value::String(b64u(&pq.sign_ctx(ctx, payload.as_bytes())));
    }
    Ok(())
}

/// Verifies `sig` and every `altSigs` entry of `v` against keys of `policy`
/// with `use_` (01 §3.5 rules, including `pq-sig` stripping protection).
/// Every `by` must be a key of `policy.domain`.
pub fn verify_object(
    v: &Value,
    ctx: Context,
    policy: &Policy,
    use_: KeyUse,
    purpose: Purpose,
) -> Result<()> {
    let payload = jcs::without(v, unsigned_fields(ctx))?;
    let mut sigs = vec![(v.get("by"), v.get("sig"))];
    if let Some(alt) = v.get("altSigs").and_then(Value::as_array) {
        sigs.extend(alt.iter().map(|a| (a.get("by"), a.get("sig"))));
    }
    let mut verified = Vec::new();
    for (by, sig) in sigs {
        let (Some(by), Some(sig)) = (by.and_then(Value::as_str), sig.and_then(Value::as_str))
        else {
            return Err(Error::new(Code::MissingSignature, "by/sig missing"));
        };
        let (domain, kid) = split_key_id(by)?;
        if domain != policy.domain {
            return Err(Error::new(
                Code::Unauthorized,
                format!("{by} is not a key of {}", policy.domain),
            ));
        }
        let key = find_key(policy, kid, use_, purpose)?;
        verify_ctx(&key, ctx, payload.as_bytes(), &b64u_decode(sig)?)?;
        verified.push((domain.to_string(), key.alg()));
    }
    check_algs(&verified, |_| pq_critical(policy))
}

/// Creates a signed receipt.
pub fn sign_receipt(
    message: &str,
    rcpt: &str,
    status: ReceiptStatus,
    reason: Option<Reason>,
    duplicate_of: Option<String>,
    at: i64,
    key: &KeyPair,
) -> Result<Receipt> {
    sign_receipt_epoch(message, rcpt, status, reason, duplicate_of, at, None, key)
}

/// As [`sign_receipt`], stating the recipient's address `epoch` (01 §5.6.1).
#[allow(clippy::too_many_arguments)]
pub fn sign_receipt_epoch(
    message: &str,
    rcpt: &str,
    status: ReceiptStatus,
    reason: Option<Reason>,
    duplicate_of: Option<String>,
    at: i64,
    epoch: Option<u64>,
    key: &KeyPair,
) -> Result<Receipt> {
    let r = Receipt {
        message: message.into(),
        rcpt: rcpt.into(),
        status,
        reason,
        duplicate_of,
        at: format_time(at),
        by: key.key_id(),
        sig: String::new(),
        alt_sigs: None,
        evidence: None,
        tst: None,
        ial: None,
        epoch,
    };
    let mut v = serde_json::to_value(&r).expect("serializable");
    sign_object(&mut v, Context::Receipt, key)?;
    Ok(serde_json::from_value(v).expect("round trip"))
}

/// Parses and verifies a receipt as received (as JSON value, so the signing
/// input is exactly what the receiver signed). `policy` is the receiving
/// domain's policy. Use `Purpose::Current` for a fresh commit response and
/// `Purpose::Stored` (by `at`) for archived receipts.
pub fn verify_receipt(v: &Value, policy: &Policy, purpose: Purpose) -> Result<Receipt> {
    let r: Receipt = crate::model::typed(v.clone())?;
    check_hash(&r.message)?;
    check_address(&r.rcpt)?;
    parse_time(&r.at)?;
    if r.status == ReceiptStatus::Rejected && r.reason.is_none() {
        return Err(Error::new(Code::Schema, "rejected receipt without reason"));
    }
    if r.duplicate_of.is_some() && (r.status != ReceiptStatus::Delivered || r.evidence.is_some()) {
        return Err(Error::new(
            Code::Schema,
            "duplicateOf only with delivered and without evidence",
        ));
    }
    if r.status == ReceiptStatus::Declined && (r.evidence.is_some() || r.reason.is_some()) {
        return Err(Error::new(
            Code::Schema,
            "declined carries no evidence and no reason",
        ));
    }
    verify_object(v, Context::Receipt, policy, KeyUse::Receipt, purpose)?;
    Ok(r)
}
