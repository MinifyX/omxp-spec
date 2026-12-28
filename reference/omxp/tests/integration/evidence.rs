//! Evidence bundles (09 §11): timestamps with a fake TSA, retired receipt
//! keys, and that a bundle can only lose evidence. Receipt-only grading is
//! covered by the `evidence/*.json` vectors.

use omxp::evidence::{Bundle, Level, verify};
use omxp::model::{Key, Policy};
use omxp::vectors::policy_map;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors")
}

fn policies() -> Vec<Policy> {
    ["a.test", "b.test", "c.test"]
        .map(|d| {
            let f = std::fs::read(vectors().join(format!("policy/{d}.json"))).unwrap();
            Policy::parse(&f, d).unwrap()
        })
        .to_vec()
}

fn case(name: &str) -> (Vec<u8>, Bundle) {
    let v: Value = serde_json::from_slice(
        &std::fs::read(vectors().join(format!("evidence/{name}.json"))).unwrap(),
    )
    .unwrap();
    let b = serde_json::from_value(v["bundle"].clone()).unwrap();
    (v["message"].as_str().unwrap().as_bytes().to_vec(), b)
}

/// Fake TSA token "<imprint hex>@<unix time>"; a real verifier parses RFC 3161.
fn token(imprint: &[u8; 32], at: &str) -> String {
    format!("{}@{}", omxp::hex(imprint), omxp::parse_time(at).unwrap())
}

fn fake_tsa(tst: &str, imprint: &[u8; 32]) -> Option<i64> {
    let (h, t) = tst.split_once('@')?;
    (h == omxp::hex(imprint)).then(|| t.parse().ok())?
}

fn grade(ps: &[Policy], bytes: &[u8], b: &Bundle) -> omxp::Result<Level> {
    let pol = policy_map(ps);
    verify(bytes, b, &|d| pol.get(d).cloned(), &fake_tsa)
}

#[test]
fn every_evidence_vector_grades_as_expected() {
    let pol = policy_map(&policies());
    let mut n = 0;
    for entry in std::fs::read_dir(vectors().join("evidence")).unwrap() {
        let v: Value =
            serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
        assert_eq!(
            omxp::vectors::run_evidence(&v, &pol),
            v["expect"].as_str().unwrap()
        );
        n += 1;
    }
    assert!(n >= 10);
    let (bytes, b) = case("retired-dated-by-receipt");
    assert_eq!(
        grade(&policies(), &bytes, &b).unwrap(),
        Level::DatedByReceipt(vec!["b.test".into()])
    );
}

#[test]
fn timestamps_date_only_the_signature_and_only_before_the_cutoff() {
    let ps = policies();
    let (bytes, mut b) = case("retired-no-evidence");
    let imprint = b.imprint();
    // After validUntil (2026-06-30T00:00:00Z) of a.test#k0: no help.
    b.timestamps = vec![
        serde_json::from_value(
            serde_json::json!({ "tst": token(&imprint, "2026-06-30T00:00:01Z") }),
        )
        .unwrap(),
    ];
    assert_eq!(grade(&ps, &bytes, &b).unwrap(), Level::Undated);
    // A timestamp over the message ID alone does not cover the signature.
    let id_only: [u8; 32] = Sha256::digest(b.message.as_bytes()).into();
    b.timestamps[0].tst = token(&id_only, "2026-03-02T00:00:00Z");
    assert_eq!(grade(&ps, &bytes, &b).unwrap(), Level::Undated);
    // Before the cutoff, over message ID and signature: dated.
    b.timestamps[0].tst = token(&imprint, "2026-06-30T00:00:00Z");
    assert_eq!(grade(&ps, &bytes, &b).unwrap(), Level::Dated);
    // Same for a revoked key against compromisedSince (2026-05-01).
    let (rbytes, mut rb) = case("revoked-receipt-after-compromise");
    let ri = rb.imprint();
    rb.timestamps = b.timestamps.clone();
    rb.timestamps[0].tst = token(&ri, "2026-05-01T00:00:00Z");
    assert_eq!(grade(&ps, &rbytes, &rb).unwrap(), Level::Revoked);
    rb.timestamps[0].tst = token(&ri, "2026-04-30T23:59:59Z");
    assert_eq!(grade(&ps, &rbytes, &rb).unwrap(), Level::Dated);
}

#[test]
fn retired_receipt_keys_need_the_receipts_own_timestamp() {
    // b.test has since retired rcpt1 (valid 2026-01-01..2026-09-30).
    let mut ps = policies();
    let rc: Key = ps[1]
        .keys
        .iter()
        .find(|k| k.kid == "rcpt1")
        .unwrap()
        .clone();
    ps[1].keys.retain(|k| k.kid != "rcpt1");
    let mut retired = rc;
    retired.valid_from = Some("2026-01-01T00:00:00Z".into());
    retired.valid_until = Some("2026-09-30T00:00:00Z".into());
    ps[1].retired = vec![retired];
    let (bytes, mut b) = case("retired-dated-by-receipt");
    assert_eq!(grade(&ps, &bytes, &b).unwrap(), Level::Undated);
    let payload = omxp::jcs::without(&b.receipts[0], &["tst"]).unwrap();
    let imprint: [u8; 32] = Sha256::digest(payload.as_bytes()).into();
    b.receipts[0]["tst"] = token(&imprint, "2026-03-01T10:00:06Z").into();
    // `tst` is outside the signed payload, so the receipt still verifies.
    assert_eq!(
        grade(&ps, &bytes, &b).unwrap(),
        Level::DatedByReceipt(vec!["b.test".into()])
    );
    b.receipts[0]["tst"] = token(&imprint, "2026-10-01T00:00:00Z").into();
    assert_eq!(grade(&ps, &bytes, &b).unwrap(), Level::Undated);
}

#[test]
fn a_bundle_cannot_raise_or_break_the_result() {
    let ps = policies();
    let (bytes, mut b) = case("retired-dated-by-receipt");
    // Garbage elements are ignored, never turn the result into `invalid`.
    b.receipts
        .push(serde_json::json!({ "by": "b.test#rcpt1", "at": "x" }));
    b.timestamps = vec![serde_json::from_value(serde_json::json!({ "tst": "garbage" })).unwrap()];
    assert_eq!(
        grade(&ps, &bytes, &b).unwrap(),
        Level::DatedByReceipt(vec!["b.test".into()])
    );
    // Key states come from the verifier's policy: a bundle for other bytes,
    // or one whose signature fails, is `invalid`.
    let (other, _) = case("active-key");
    assert!(grade(&ps, &other, &b).is_err());
    b.signature = b.signature.replacen("s1=:", "s1=:AA", 1);
    assert!(grade(&ps, &bytes, &b).is_err());
}

#[test]
fn oversized_bundles_are_invalid_before_any_work() {
    let ps = policies();
    let (bytes, mut b) = case("retired-dated-by-receipt");
    b.receipts = vec![b.receipts[0].clone(); 65];
    assert_eq!(grade(&ps, &bytes, &b).unwrap_err().code, omxp::Code::Schema);
    b.receipts.truncate(64);
    assert!(grade(&ps, &bytes, &b).is_ok());
    let (bytes, mut b) = case("retired-no-evidence");
    b.timestamps = vec![serde_json::from_value(serde_json::json!({ "tst": "x" })).unwrap(); 17];
    assert_eq!(grade(&ps, &bytes, &b).unwrap_err().code, omxp::Code::Schema);
}
