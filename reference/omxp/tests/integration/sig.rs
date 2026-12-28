//! Signature contexts, key lookup, receipts and hop signature parsing.

use omxp::authz::{delegate_covers, glob};
use omxp::keys::{
    KeyPair, PQ_SIG, PubKey, Purpose, continuity, decode_pub, encode_pub, endorse, find_key,
    sign_policy, verify_endorsement,
};
use omxp::model::{Class, Delegate, KeyUse, Policy, ReceiptStatus};
use omxp::receipt::{sign_receipt, verify_receipt};
use omxp::{Code, Context, hopsig, msgsig, signed_bytes};
use std::sync::Arc;

fn policy(keys: &[(&KeyPair, &[KeyUse])]) -> Policy {
    let mut p: Policy = serde_json::from_value(serde_json::json!({
        "omxp": 1, "domain": "a.test", "endpoint": "https://mx.a.test/omxp/v1", "stage": "coexist",
        "maxAge": 86400, "issued": "2026-12-01T00:00:00Z", "keys": [], "signatures": []
    }))
    .unwrap();
    p.keys = keys.iter().flat_map(|(k, u)| k.policy_keys(u)).collect();
    sign_policy(&mut p, &[keys[0].0]).unwrap();
    p
}

#[test]
fn contexts_separate_signatures() {
    assert_eq!(signed_bytes(Context::Receipt, b"{}"), b"OMXP/1 receipt\0{}");
    let k = KeyPair::insecure_test_key("a.test", "k1");
    let p = policy(&[(&k, &[KeyUse::Message, KeyUse::Hop])]);
    let bytes = br#"{"x":1}"#;
    let m = omxp::testing::message("alice@a.test", "bob@b.test", omxp::now());
    // A raw signature over the bytes (no context) does not verify as a message signature.
    let raw = format!("s1=:{}:;kid=\"a.test#k1\"", omxp::b64(&k.sign(bytes)));
    let get = |_: &str| Some(Arc::new(p.clone()));
    let r = msgsig::verify_message(bytes, &raw, &m, omxp::now(), Purpose::Current, &get);
    assert_eq!(r.unwrap_err().code, Code::BadSignature);
    let good = msgsig::sign(bytes, &[&k]);
    msgsig::verify_message(bytes, &good, &m, omxp::now(), Purpose::Current, &get).unwrap();
    // Duplicate kid makes the header invalid.
    let dup = format!("{good}, s2={}", good.trim_start_matches("s1="));
    assert_eq!(
        msgsig::parse(&dup).unwrap_err().code,
        Code::MissingSignature
    );
}

#[test]
fn key_encoding_and_lifecycle() {
    let k1 = KeyPair::insecure_test_key("a.test", "k1");
    assert_eq!(encode_pub(&k1.verifying()).len(), 43);
    assert_eq!(
        decode_pub(&encode_pub(&k1.verifying())).unwrap(),
        k1.verifying()
    );
    assert!(decode_pub("MCowBQYDK2VwAyEA11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").is_err());

    let rcpt = KeyPair::insecure_test_key("a.test", "rcpt1");
    let mut p = policy(&[
        (&k1, &[KeyUse::Message, KeyUse::Hop]),
        (&rcpt, &[KeyUse::Receipt]),
    ]);
    let old = KeyPair::insecure_test_key("a.test", "k0");
    let mut retired = old.policy_key(&[KeyUse::Message]);
    retired.valid_from = Some("2026-01-01T00:00:00Z".into());
    retired.valid_until = Some("2026-06-01T00:00:00Z".into());
    p.retired.push(retired);
    let bad = KeyPair::insecure_test_key("a.test", "kx");
    let mut revoked = bad.policy_key(&[KeyUse::Message]);
    revoked.compromised_since = Some("2026-03-01T00:00:00Z".into());
    p.revoked.push(revoked);
    p.validate("a.test").unwrap();

    let at = omxp::parse_time("2026-03-01T00:00:00Z").unwrap();
    assert_eq!(
        find_key(&p, "k0", KeyUse::Message, Purpose::Current)
            .unwrap_err()
            .code,
        Code::RetiredKey
    );
    find_key(&p, "k0", KeyUse::Message, Purpose::Stored { at }).unwrap();
    let late = omxp::parse_time("2026-07-01T00:00:00Z").unwrap();
    assert_eq!(
        find_key(&p, "k0", KeyUse::Message, Purpose::Stored { at: late })
            .unwrap_err()
            .code,
        Code::RetiredKey
    );
    assert_eq!(
        find_key(&p, "kx", KeyUse::Message, Purpose::Stored { at })
            .unwrap_err()
            .code,
        Code::RevokedKey
    );
    assert_eq!(
        find_key(&p, "nope", KeyUse::Message, Purpose::Current)
            .unwrap_err()
            .code,
        Code::UnknownKey
    );
    // Receipts need `use: receipt`; a message key no longer counts.
    assert_eq!(
        find_key(&p, "k1", KeyUse::Receipt, Purpose::Current)
            .unwrap_err()
            .code,
        Code::WrongKeyUse
    );

    // kid must be unique across keys, retired and revoked.
    let mut dup = p.clone();
    dup.retired[0].kid = "k1".into();
    assert_eq!(
        dup.validate("a.test").unwrap_err().code,
        Code::PolicyInvalid
    );
    // compromisedSince only in revoked.
    let mut cs = p.clone();
    cs.keys[0].compromised_since = Some("2026-03-01T00:00:00Z".into());
    assert!(cs.validate("a.test").is_err());

    let k2 = KeyPair::insecure_test_key("a.test", "k2");
    let mut nk = k2.policy_key(&[KeyUse::Message]);
    endorse(&mut nk, &k1).unwrap();
    verify_endorsement(&nk, &p).unwrap();
    nk.use_.push(KeyUse::Hop);
    assert_eq!(
        verify_endorsement(&nk, &p).unwrap_err().code,
        Code::BadSignature
    );
}

#[test]
fn receipts() {
    let k1 = KeyPair::insecure_test_key("a.test", "k1");
    let rcpt = KeyPair::insecure_test_key("a.test", "rcpt1");
    let p = policy(&[
        (&k1, &[KeyUse::Message, KeyUse::Hop]),
        (&rcpt, &[KeyUse::Receipt]),
    ]);
    let id = omxp::sha256_id(b"m");
    let r = sign_receipt(
        &id,
        "bob@a.test",
        ReceiptStatus::Delivered,
        None,
        None,
        1_800_000_000,
        &rcpt,
    )
    .unwrap();
    let mut v = serde_json::to_value(&r).unwrap();
    verify_receipt(&v, &p, Purpose::Current).unwrap();
    // `tst` is added after signing and not covered.
    v["tst"] = "AAAA".into();
    verify_receipt(&v, &p, Purpose::Current).unwrap();
    v["status"] = "rejected".into();
    v["reason"] = "policy".into();
    assert_eq!(
        verify_receipt(&v, &p, Purpose::Current).unwrap_err().code,
        Code::BadSignature
    );
    // Signed with a message key: refused.
    let r = sign_receipt(
        &id,
        "bob@a.test",
        ReceiptStatus::Delivered,
        None,
        None,
        1_800_000_000,
        &k1,
    )
    .unwrap();
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(
        verify_receipt(&v, &p, Purpose::Current).unwrap_err().code,
        Code::WrongKeyUse
    );
}

#[test]
fn hop_signature_parameters() {
    let k = KeyPair::insecure_test_key("a.test", "k1");
    let url = "https://mx.b.test/omxp/v1/deliveries";
    let req = hopsig::Request {
        body: b"{}",
        content_type: Some("application/json"),
        idempotency_key: None,
        nonce: Some("n"),
    };
    let s = hopsig::sign("POST", url, req, &k, 1_800_000_000);
    assert!(
        s.signature_input.contains("tag=\"omxp-hop\"")
            && s.signature_input.contains("alg=\"ed25519\"")
    );
    let parsed = hopsig::parse(&s.signature_input, &s.signature).unwrap();
    assert_eq!(
        parsed[0].params,
        s.signature_input.trim_start_matches("sig1=")
    );
    let no_tag = s.signature_input.replace(";tag=\"omxp-hop\"", "");
    assert!(hopsig::parse(&no_tag, &s.signature).is_err());
    // A proxy's own signature next to the hop signature is ignored.
    let proxy_in = format!("{}, px=(\"@method\";req);tag=\"cdn\"", s.signature_input);
    let proxy_sig = format!("{}, px=:AAAA:", s.signature);
    assert_eq!(hopsig::parse(&proxy_in, &proxy_sig).unwrap().len(), 1);

    let mut headers = axum::http::HeaderMap::new();
    headers.insert("content-type", "application/json".parse().unwrap());
    headers.insert("content-digest", s.content_digest.parse().unwrap());
    let p = Arc::new(policy(&[(&k, &[KeyUse::Message, KeyUse::Hop])]));
    let pol = |_: &str| Ok(p.clone());
    let verify = |h: &axum::http::HeaderMap| {
        hopsig::verify_request("POST", url, h, true, &parsed, 1_800_000_000, &pol, false)
    };
    assert_eq!(verify(&headers).unwrap(), "a.test");
    // An Idempotency-Key that is present must be covered.
    headers.insert("idempotency-key", "\"x\"".parse().unwrap());
    let e = verify(&headers).unwrap_err();
    assert_eq!(e.code, Code::MissingSignature);
    hopsig::check_digest(Some(&s.content_digest), b"{}").unwrap();
    assert_eq!(
        hopsig::check_digest(Some(&s.content_digest), b"{ }")
            .unwrap_err()
            .code,
        Code::DigestMismatch
    );
}

#[test]
fn delegate_scope() {
    assert!(glob("*-noreply", "shop-noreply") && glob("news", "news") && !glob("news", "news2"));
    assert!(glob("a*b*c", "aXXbYYc") && !glob("a*b*c", "aXXbYY"));
    assert!(glob(&"*a".repeat(30), &"a".repeat(64)));
    let d = Delegate {
        domain: "esp.test".into(),
        local_parts: Some(vec!["news".into()]),
        classes: None,
        expires: Some("2027-01-01T00:00:00Z".into()),
    };
    let t = omxp::parse_time("2026-12-01T00:00:00Z").unwrap();
    assert!(delegate_covers(&d, "news@a.test", Class::Bulk, t));
    // Absent `classes` excludes verification.
    assert!(!delegate_covers(&d, "news@a.test", Class::Verification, t));
    assert!(!delegate_covers(&d, "alice@a.test", Class::Bulk, t));
    assert!(!delegate_covers(
        &d,
        "news@a.test",
        Class::Bulk,
        t + 86400 * 60
    ));
}

/// 01 §3.5: ML-DSA-65 next to Ed25519 in every slot; stripping is caught
/// when the domain lists `pq-sig` as critical.
#[test]
fn pq_hybrid_signatures() {
    let ml = KeyPair::insecure_test_ml_dsa_key("a.test", "pq1");
    // Pure ML-DSA, empty context: equals the library's deterministic signer.
    let omxp::keys::Signing::MlDsa65 { key, .. } = &ml.signing else {
        unreachable!()
    };
    let want = key.expanded_key().sign_deterministic(b"data", &[]).unwrap();
    assert_eq!(ml.sign(b"data"), want.encode().to_vec());
    assert_eq!((ml.sign(b"data").len(), ml.pub_b64().len()), (3309, 2603));
    // Hedged keys sign with fresh randomness and still verify.
    let hedged = KeyPair::ml_dsa_generate("a.test", "pq2");
    let PubKey::MlDsa65(vk) =
        omxp::keys::decode_key(&hedged.policy_key(&[KeyUse::Message])).unwrap()
    else {
        unreachable!()
    };
    let (s1, s2) = (hedged.sign(b"x"), hedged.sign(b"x"));
    assert_ne!(s1, s2);
    PubKey::MlDsa65(vk).verify(b"x", &s1).unwrap();

    let ed = KeyPair::insecure_test_key("a.test", "k1");
    let k = ed.clone().with_pq(ml);
    let rcpt = KeyPair::insecure_test_key("a.test", "rcpt1")
        .with_pq(KeyPair::insecure_test_ml_dsa_key("a.test", "rcpt-pq1"));
    let mut p = policy(&[
        (&k, &[KeyUse::Message, KeyUse::Hop]),
        (&rcpt, &[KeyUse::Receipt]),
    ]);
    let plain = p.clone();
    p.critical = Some(vec![PQ_SIG.into()]);
    sign_policy(&mut p, &[&k]).unwrap();
    assert_eq!(p.signatures.len(), 2);
    let parse = |p: &Policy| Policy::parse(&serde_json::to_vec(p).unwrap(), "a.test");
    parse(&p).unwrap();
    let mut stripped = p.clone();
    stripped.signatures.truncate(1);
    assert_eq!(parse(&stripped).unwrap_err().code, Code::PolicyInvalid);
    // Continuity: dropping `critical` and signing with Ed25519 alone fails.
    let mut downgraded = plain.clone();
    downgraded.issued = "2026-12-02T00:00:00Z".into();
    sign_policy(&mut downgraded, &[&ed]).unwrap();
    assert_eq!(
        continuity(&p, &downgraded).unwrap_err().code,
        Code::KeyChange
    );
    continuity(&p, &p).unwrap();

    // Message.
    let bytes = br#"{"x":1}"#;
    let m = omxp::testing::message("alice@a.test", "bob@b.test", omxp::now());
    let (pc, pp) = (Arc::new(p.clone()), Arc::new(plain));
    let verify = |sig: &str, pol: &Arc<Policy>| {
        let get = |_: &str| Some(pol.clone());
        msgsig::verify_message(bytes, sig, &m, omxp::now(), Purpose::Current, &get).map(|_| ())
    };
    verify(&msgsig::sign(bytes, &[&k]), &pc).unwrap();
    let ed_only = msgsig::sign(bytes, &[&ed]);
    assert_eq!(
        verify(&ed_only, &pc).unwrap_err().code,
        Code::MissingSignature
    );
    verify(&ed_only, &pp).unwrap();
    // A delegate of a domain with critical pq-sig must sign hybrid as well.
    let esp = KeyPair::insecure_test_key("esp.test", "k1");
    let mut ep = policy(&[(&esp, &[KeyUse::Message])]);
    ep.domain = "esp.test".into();
    sign_policy(&mut ep, &[&esp]).unwrap();
    let mut pd = p.clone();
    pd.delegates = vec![Delegate {
        domain: "esp.test".into(),
        local_parts: None,
        classes: None,
        expires: None,
    }];
    let (pd, ep) = (Arc::new(pd), Arc::new(ep));
    let get = |d: &str| {
        Some(if d == "esp.test" {
            ep.clone()
        } else {
            pd.clone()
        })
    };
    let by_esp = msgsig::sign(bytes, &[&esp]);
    assert_eq!(
        msgsig::verify_message(bytes, &by_esp, &m, omxp::now(), Purpose::Current, &get)
            .unwrap_err()
            .code,
        Code::MissingSignature
    );
    let pq_only = msgsig::sign(bytes, &[&k])
        .split(", ")
        .nth(1)
        .unwrap()
        .replace("s2=", "s1=");
    assert_eq!(
        verify(&pq_only, &pp).unwrap_err().code,
        Code::MissingSignature
    );

    // Receipt with `altSigs`.
    let r = sign_receipt(
        &omxp::sha256_id(bytes),
        "bob@a.test",
        ReceiptStatus::Delivered,
        None,
        None,
        omxp::now(),
        &rcpt,
    )
    .unwrap();
    let mut v = serde_json::to_value(&r).unwrap();
    verify_receipt(&v, &p, Purpose::Current).unwrap();
    v.as_object_mut().unwrap().remove("altSigs");
    assert_eq!(
        verify_receipt(&v, &p, Purpose::Current).unwrap_err().code,
        Code::MissingSignature
    );

    // Hop: `sig2` with alg="ml-dsa-65" and its own nonce.
    let url = "https://mx.b.test/omxp/v1/deliveries";
    let req = hopsig::Request {
        body: b"",
        nonce: None,
        ..Default::default()
    };
    let now = omxp::now();
    let s = hopsig::sign("POST", url, req, &k, now);
    assert!(s.signature_input.contains("sig2=") && s.signature_input.contains("alg=\"ml-dsa-65\""));
    let headers = axum::http::HeaderMap::new();
    let hop = |sigs: &[hopsig::HopSig], pol: &Arc<Policy>, receiver_pq: bool| {
        let get = |_: &str| Ok(pol.clone());
        hopsig::verify_request("POST", url, &headers, false, sigs, now, &get, receiver_pq)
    };
    let both = hopsig::parse(&s.signature_input, &s.signature).unwrap();
    assert_ne!(both[0].params, both[1].params.replace("pq1", "k1"));
    hop(&both, &pc, true).unwrap();
    assert_eq!(
        hop(&both[..1], &pc, false).unwrap_err().code,
        Code::MissingSignature
    );
    hop(&both[..1], &pp, false).unwrap();
    assert_eq!(
        hop(&both[..1], &pp, true).unwrap_err().code,
        Code::MissingSignature
    );
    // alg must match the key.
    let mut lying = both[1].clone();
    lying.alg = omxp::model::Alg::Ed25519;
    assert_eq!(
        hop(&[both[0].clone(), lying], &pc, false).unwrap_err().code,
        Code::BadSignature
    );
}
