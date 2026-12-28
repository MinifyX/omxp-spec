//! Deterministic test vectors (TEST ONLY keys) and the runner that checks
//! them. `cargo run --bin gen-vectors` writes them to `test-vectors/`; the
//! integration test regenerates and compares, and runs every vector.

use crate::authz::check_fresh;
use crate::evidence::{self, Bundle};
use crate::keys::{KeyPair, PQ_SIG, Purpose, continuity, endorse, sign_policy};
use crate::model::{
    Attachment, Delegate, Disposition, KeyUse, Message, Policy, ReadReceipt, Stage, check_address,
    typed,
};
use crate::receipt::{sign_receipt, verify_receipt};
use crate::transparency::{
    KeySet, LogList, LogProof, MemoryLog, TreeHead, check_consistency, check_policy, entry_bytes,
    key_set, leaf_hash, tree_head_payload,
};
use crate::wrapped::{self, LayerLimits};
use crate::{
    Code, Error, Result, b64, direct, hopsig, ijson, jcs, msgsig, parse_time, sha256_id, tunnel,
};
use axum::http::HeaderMap;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

/// Fixed clock of all vectors: 2026-12-12T09:00:00Z.
pub const NOW: i64 = 1_797_066_000;

/// Stand-in for the TLS exporter value of the vector rendezvous (10 §4.4.2):
/// SHA-256 of `omxp-test-session`.
pub fn test_session() -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b"omxp-test-session").into()
}

fn test_candidates() -> Vec<direct::Candidate> {
    let c = |type_, address: &str, priority| direct::Candidate {
        type_,
        address: address.into(),
        priority,
    };
    vec![
        c(direct::CandidateType::Host, "[2001:db8::25]:4433", 200),
        c(direct::CandidateType::Reflexive, "203.0.113.9:50123", 100),
    ]
}

pub type Policies = HashMap<String, Arc<Policy>>;

struct Keys {
    a1: KeyPair,
    a2: KeyPair,
    a0: KeyPair,
    ax: KeyPair,
    arc: KeyPair,
    b1: KeyPair,
    brc: KeyPair,
    c1: KeyPair,
    /// `pq.test#k1` (Ed25519) with ML-DSA-65 companion `pq.test#pq1`.
    pq: KeyPair,
}

fn keys() -> Keys {
    let k = KeyPair::insecure_test_key;
    Keys {
        a1: k("a.test", "k1"),
        a2: k("a.test", "k2"),
        a0: k("a.test", "k0"),
        ax: k("a.test", "kx"),
        arc: k("a.test", "rcpt1"),
        b1: k("b.test", "k1"),
        brc: k("b.test", "rcpt1"),
        c1: k("c.test", "k1"),
        pq: k("pq.test", "k1").with_pq(KeyPair::insecure_test_ml_dsa_key("pq.test", "pq1")),
    }
}

fn base_policy(domain: &str) -> Policy {
    typed(json!({
        "omxp": 1, "domain": domain, "endpoint": format!("https://mx.{domain}/omxp/v1"), "stage": "coexist",
        "maxAge": 604800, "issued": "2026-12-01T00:00:00Z", "keys": [], "signatures": [],
    }))
    .expect("valid")
}

fn policies(k: &Keys) -> Result<[Policy; 4]> {
    let (m, h, r) = (KeyUse::Message, KeyUse::Hop, KeyUse::Receipt);
    let mut a = base_policy("a.test");
    a.stage = Stage::Prefer;
    let mut k2 = k.a2.policy_key(&[m, h]);
    endorse(&mut k2, &k.a1)?;
    a.keys = vec![k.a1.policy_key(&[m, h]), k2, k.arc.policy_key(&[r])];
    let mut k0 = k.a0.policy_key(&[m, h]);
    k0.valid_from = Some("2026-01-01T00:00:00Z".into());
    k0.valid_until = Some("2026-06-30T00:00:00Z".into());
    a.retired = vec![k0];
    let mut kx = k.ax.policy_key(&[m, h]);
    kx.compromised_since = Some("2026-05-01T00:00:00Z".into());
    a.revoked = vec![kx];
    a.delegates = vec![Delegate {
        domain: "esp.test".into(),
        local_parts: Some(vec!["news".into()]),
        classes: Some(vec![crate::model::Class::Bulk]),
        expires: Some("2027-06-30T00:00:00Z".into()),
    }];
    sign_policy(&mut a, &[&k.a1])?;
    let mut b = base_policy("b.test");
    b.keys = vec![k.b1.policy_key(&[m, h]), k.brc.policy_key(&[r])];
    sign_policy(&mut b, &[&k.b1])?;
    let mut c = base_policy("c.test");
    c.keys = vec![k.c1.policy_key(&[m, h])];
    sign_policy(&mut c, &[&k.c1])?;
    let mut pq = base_policy("pq.test");
    pq.keys = k.pq.policy_keys(&[m, h]);
    pq.extensions = Some(vec![PQ_SIG.into()]);
    pq.critical = Some(vec![PQ_SIG.into()]);
    sign_policy(&mut pq, &[&k.pq])?;
    Ok([a, b, c, pq])
}

fn message(from: &str, to: &str, blob: &[u8]) -> Message {
    typed(json!({
        "omxp": 1, "class": "personal",
        "from": { "address": from, "name": "Alice" },
        "to": [{ "address": to, "name": "Bob" }],
        "subject": "Holiday photos",
        "date": crate::format_time(NOW - 60),
        "nonce": "kq3Zr4lW0x8VtM2a",
        "thread": "t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a5d",
        "body": [{ "type": "text/plain", "content": "Hi Bob, notes attached.", "lang": "en" }],
        "attachments": [serde_json::to_value(Attachment {
            blob: sha256_id(blob), size: blob.len() as u64, type_: "text/plain".into(),
            name: Some("notes.txt".into()), disposition: Some(Disposition::Attachment), key: None,
        }).expect("serializable")],
    }))
    .expect("valid")
}

/// A forward of `inner` (signed `inner_sig`) whose `chain` extends `below`,
/// the inner message's own `chain`. Returns bytes, signature and `chain`.
fn forward(
    from: &str,
    to: &str,
    inner: &[u8],
    inner_sig: &str,
    below: &[String],
    key: &KeyPair,
) -> (Vec<u8>, String, Vec<String>) {
    let mut chain = below.to_vec();
    chain.push(sha256_id(inner));
    let m: Message = typed(json!({
        "omxp": 1, "class": "personal",
        "from": { "address": from },
        "to": [{ "address": to }],
        "subject": "Fwd: Holiday photos",
        "date": crate::format_time(NOW - 30),
        "nonce": "Fw4rdN0nce000001",
        "thread": "t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a5d",
        "body": [{ "type": "text/plain", "content": "See below." }],
        "forwarded": { "kind": "omxp", "original": sha256_id(inner), "signature": inner_sig, "chain": chain },
    }))
    .expect("valid");
    let b = m.to_bytes();
    let sig = msgsig::sign(&b, &[key]);
    (b, sig, chain)
}

fn pretty(v: &Value) -> Vec<u8> {
    let mut s = serde_json::to_vec_pretty(v).expect("serializable");
    s.push(b'\n');
    s
}

fn hop_request(url: &str, body: &[u8], key: &KeyPair, created: i64) -> Value {
    let idem = "\"k7Hq2xL0\"";
    let s = hopsig::sign(
        "POST",
        url,
        hopsig::Request {
            body,
            content_type: Some("application/json"),
            idempotency_key: Some(idem),
            nonce: Some("bm9uY2UtMDAwMDAx"),
        },
        key,
        created,
    );
    let mut v = json!({
        "method": "POST",
        "targetUri": url,
        "headers": {
            "content-type": "application/json",
            "idempotency-key": idem,
            "content-digest": s.content_digest,
            "signature-input": s.signature_input,
            "signature": s.signature,
        },
        "body": String::from_utf8(body.to_vec()).expect("utf-8"),
        "signatureBase": s.bases[0],
    });
    if let Some(b) = s.bases.get(1) {
        v["signatureBase2"] = b.as_str().into();
    }
    v
}

/// All vector files: (path relative to `test-vectors/`, bytes).
pub fn generate() -> Result<Vec<(String, Vec<u8>)>> {
    let k = keys();
    let [pa, pb, pc, ppq] = policies(&k)?;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut put = |p: &str, b: Vec<u8>| out.push((p.to_string(), b));

    let key_list: Vec<Value> = [
        (&k.a1, "message, hop"),
        (&k.a2, "message, hop (endorsed by a.test#k1)"),
        (&k.a0, "message, hop (retired)"),
        (&k.ax, "message, hop (revoked)"),
        (&k.arc, "receipt"),
        (&k.b1, "message, hop"),
        (&k.brc, "receipt"),
        (&k.c1, "message, hop (third party)"),
        (&k.pq, "message, hop (pq-sig critical)"),
        (
            k.pq.pq.as_deref().expect("companion"),
            "message, hop (ML-DSA-65)",
        ),
    ]
    .iter()
    .map(|(kp, use_)| {
        json!({
            "keyId": kp.key_id(),
            "alg": kp.alg().as_str(),
            "use": use_,
            "seedHex_TEST_ONLY": crate::hex(&kp.seed()),
            "pub": kp.pub_b64(),
        })
    })
    .collect();
    put(
        "keys.json",
        pretty(
            &json!({ "warning": "TEST ONLY private keys. Never use them for real mail.", "keys": key_list }),
        ),
    );

    for p in [&pa, &pb, &pc, &ppq] {
        put(
            &format!("policy/{}.json", p.domain),
            serde_json::to_vec(p).expect("serializable"),
        );
        put(
            &format!("policy/{}.payload.json", p.domain),
            crate::keys::policy_payload(p)?.into_bytes(),
        );
    }
    put(
        "endorsement/a.test-k2.payload.json",
        crate::keys::endorsement_payload(&pa.keys[1])?.into_bytes(),
    );

    // JCS (RFC 8785) inputs and outputs.
    let jcs_cases = [
        (
            "sorting",
            r#"{"€":"Euro Sign","\r":"Carriage Return","דּ":"Hebrew Letter Dalet With Dagesh","1":"One","😀":"Emoji: Grinning Face","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis"}"#,
        ),
        (
            "strings",
            r#"{"s":"€$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","t":"\u007f\u2028"}"#,
        ),
        (
            "nested",
            r#"{ "b": [ 1, -9007199254740991, { "z": null, "a": false } ], "a": { "y": "", "x": true } }"#,
        ),
    ];
    for (name, input) in jcs_cases {
        let v: Value = serde_json::from_str(input).expect("valid");
        put(&format!("jcs/{name}.input.json"), input.as_bytes().to_vec());
        put(
            &format!("jcs/{name}.output.json"),
            jcs::canonicalize(&v)?.into_bytes(),
        );
    }

    // Message and its signature.
    let blob = b"Notes for Bob\n".to_vec();
    let m = message("alice@a.test", "bob@b.test", &blob);
    let mb = m.to_bytes();
    let sig = msgsig::sign(&mb, &[&k.a1]);
    put("message/message.json", mb.clone());
    put("message/message-id.txt", sha256_id(&mb).into_bytes());
    put("message/omxp-signature.txt", sig.clone().into_bytes());
    put("message/blob-notes.txt", blob.clone());

    // Hop-signed create-delivery request.
    let env = crate::client::Client::envelope(
        &m,
        &mb,
        &["bob@b.test".into()],
        std::slice::from_ref(&blob),
    );
    let env_bytes = serde_json::to_vec(&env).expect("serializable");
    let url = "https://mx.b.test/omxp/v1/deliveries";
    let hop = hop_request(url, &env_bytes, &k.a1, NOW);
    let h = &hop["headers"];
    let http = format!(
        "POST /omxp/v1/deliveries HTTP/1.1\r\nHost: mx.b.test\r\nContent-Type: {}\r\nIdempotency-Key: {}\r\nContent-Digest: {}\r\nSignature-Input: {}\r\nSignature: {}\r\nContent-Length: {}\r\n\r\n{}",
        h["content-type"].as_str().unwrap_or_default(),
        h["idempotency-key"].as_str().unwrap_or_default(),
        h["content-digest"].as_str().unwrap_or_default(),
        h["signature-input"].as_str().unwrap_or_default(),
        h["signature"].as_str().unwrap_or_default(),
        env_bytes.len(),
        String::from_utf8_lossy(&env_bytes),
    );
    put("hop/request.http", http.into_bytes());
    put(
        "hop/signature-base.txt",
        hop["signatureBase"]
            .as_str()
            .unwrap_or_default()
            .as_bytes()
            .to_vec(),
    );
    put("hop/request.json", pretty(&hop));

    // Hybrid (pq-sig): message and hop request of pq.test, Ed25519 and ML-DSA-65.
    let pm = message("alice@pq.test", "bob@b.test", &blob);
    let pmb = pm.to_bytes();
    let psig = msgsig::sign(&pmb, &[&k.pq]);
    put("message/pq-message.json", pmb.clone());
    put("message/pq-omxp-signature.txt", psig.clone().into_bytes());
    let penv = crate::client::Client::envelope(
        &pm,
        &pmb,
        &["bob@b.test".into()],
        std::slice::from_ref(&blob),
    );
    let penv_bytes = serde_json::to_vec(&penv).expect("serializable");
    put(
        "hop/pq-request.json",
        pretty(&hop_request(url, &penv_bytes, &k.pq, NOW)),
    );

    // Receipt.
    let r = sign_receipt(
        &sha256_id(&mb),
        "bob@b.test",
        crate::model::ReceiptStatus::Delivered,
        None,
        None,
        NOW,
        &k.brc,
    )?;
    let rv = serde_json::to_value(&r).expect("serializable");
    put(
        "receipt/receipt.json",
        serde_json::to_vec(&rv).expect("serializable"),
    );
    put(
        "receipt/payload.json",
        jcs::without(&rv, &["sig", "altSigs", "tst"])?.into_bytes(),
    );

    // Read receipts (01 §4.6.1): author-side outcome of each answer.
    let mut rm = m.clone();
    rm.read_receipt = Some(ReadReceipt::Requested);
    let rmb = rm.to_bytes();
    let rcpt_at = |bytes: &[u8], status, at| -> Result<Value> {
        let r = sign_receipt(
            &sha256_id(bytes),
            "bob@b.test",
            status,
            None,
            None,
            at,
            &k.brc,
        )?;
        Ok(serde_json::to_value(&r).expect("serializable"))
    };
    use crate::model::ReceiptStatus::{Declined, Delivered, Displayed};
    for (name, description, bytes, answers, expect) in [
        (
            "requested-displayed",
            "Request, displayed 1 h after delivery",
            &rmb,
            vec![(Displayed, NOW + 3600)],
            json!(["accepted"]),
        ),
        (
            "requested-declined",
            "Request, declined inside [3 days, 5 days]",
            &rmb,
            vec![(Declined, NOW + 300_000)],
            json!(["accepted"]),
        ),
        (
            "displayed-unrequested",
            "displayed for a message without readReceipt",
            &mb,
            vec![(Displayed, NOW + 3600)],
            json!(["not-requested"]),
        ),
        (
            "second-answer",
            "displayed, then declined for the same request",
            &rmb,
            vec![(Displayed, NOW + 3600), (Declined, NOW + 300_000)],
            json!(["accepted", "answered"]),
        ),
        (
            "displayed-after-deadline",
            "displayed exactly 3 days after delivery",
            &rmb,
            vec![(Displayed, NOW + 259_200)],
            json!(["outside-window"]),
        ),
        (
            "declined-early",
            "declined 1 h after delivery, before the answer window",
            &rmb,
            vec![(Declined, NOW + 3600)],
            json!(["outside-window"]),
        ),
        (
            "declined-window-start",
            "declined exactly 3 days after delivery, first second of the answer window",
            &rmb,
            vec![(Declined, NOW + 259_200)],
            json!(["accepted"]),
        ),
        (
            "declined-window-end",
            "declined exactly 5 days after delivery, end included",
            &rmb,
            vec![(Declined, NOW + 432_000)],
            json!(["accepted"]),
        ),
        (
            "declined-late",
            "declined 5 days and 1 s after delivery",
            &rmb,
            vec![(Declined, NOW + 432_001)],
            json!(["outside-window"]),
        ),
    ] {
        let answers: Vec<Value> = answers
            .into_iter()
            .map(|(st, at)| rcpt_at(bytes, st, at))
            .collect::<Result<_>>()?;
        put(
            &format!("read-receipt/{name}.json"),
            pretty(&json!({
                "description": description,
                "message": String::from_utf8(bytes.clone()).expect("utf-8"),
                "delivered": rcpt_at(bytes, Delivered, NOW)?,
                "answers": answers,
                "expect": expect,
            })),
        );
    }

    // Mutual read receipts (01 §4.6.2): alice@a.test asks bob@b.test,
    // carol@b.test and dave@a.test, which starts round R1 (the request's ID),
    // then writes again without a request, carrying her `on` for R1.
    use crate::model::ConsentState::{Off, On};
    use crate::read_receipt::sign_consent;
    let thread = "t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a5d";
    let consent =
        |round: &str, who: &str, st, key: &KeyPair| sign_consent(thread, round, who, st, key);
    let mail = |from: &str, to: &str, cc: [&str; 2], nonce: &str, date: i64| -> Result<Message> {
        typed(json!({
            "omxp": 1, "class": "personal",
            "from": { "address": from },
            "to": [{ "address": to }],
            "cc": [{ "address": cc[0] }, { "address": cc[1] }],
            "subject": "Plans", "date": crate::format_time(date), "nonce": nonce,
            "thread": thread,
            "body": [{ "type": "text/plain", "content": "Saturday?" }],
        }))
    };
    let group = ["carol@b.test", "dave@a.test"];
    let mut m1 = mail("alice@a.test", "bob@b.test", group, "Mutua1N0nce00001", NOW)?;
    m1.read_receipt = Some(ReadReceipt::Requested);
    let g1 = m1.to_bytes();
    let r1 = sha256_id(&g1);
    let mut m2 = mail(
        "alice@a.test",
        "bob@b.test",
        group,
        "Mutua1N0nce00002",
        NOW + 600,
    )?;
    m2.read_consents = Some(vec![consent(&r1, "alice@a.test", On, &k.arc)?]);
    let g2 = m2.to_bytes();
    // eve@a.test, named nowhere, replies to the first message with a request
    // and her `on` for the copied round.
    let outsider: Message = typed(json!({
        "omxp": 1, "class": "personal",
        "from": { "address": "eve@a.test" },
        "to": [{ "address": "bob@b.test" }],
        "cc": [{ "address": "carol@b.test" }],
        "subject": "Re: Plans", "date": crate::format_time(NOW + 900), "nonce": "Mutua1N0nce00003",
        "thread": thread, "inReplyTo": [r1.clone()], "readReceipt": "requested",
        "body": [{ "type": "text/plain", "content": "Me too?" }],
        "readConsents": [consent(&r1, "eve@a.test", On, &k.arc)?],
    }))?;
    let g3 = outsider.to_bytes();
    // eve's request with the copied thread ID arrives before alice's.
    let mut early = mail(
        "eve@a.test",
        "bob@b.test",
        ["alice@a.test", "carol@b.test"],
        "Mutua1N0nce00004",
        NOW - 60,
    )?;
    early.read_receipt = Some(ReadReceipt::Requested);
    let g0 = early.to_bytes();
    // Restart: bob agreed in R1, alice ended R1 in her next message, then bob
    // asks again in the thread, which starts round R2.
    let mut m2e = mail(
        "alice@a.test",
        "bob@b.test",
        group,
        "Mutua1N0nce00005",
        NOW + 600,
    )?;
    m2e.read_consents = Some(vec![
        consent(&r1, "alice@a.test", On, &k.arc)?,
        consent(&r1, "alice@a.test", Off, &k.arc)?,
        consent(&r1, "bob@b.test", On, &k.brc)?,
    ]);
    let g2e = m2e.to_bytes();
    let mut m4 = mail(
        "bob@b.test",
        "alice@a.test",
        group,
        "Mutua1N0nce00006",
        NOW + 7200,
    )?;
    m4.read_receipt = Some(ReadReceipt::Requested);
    let g4 = m4.to_bytes();
    let r2 = sha256_id(&g4);
    // dave, a participant who never agreed in R1, asks without an `on`.
    let mut m5 = mail(
        "dave@a.test",
        "alice@a.test",
        ["bob@b.test", "carol@b.test"],
        "Mutua1N0nce00007",
        NOW + 1200,
    )?;
    m5.read_receipt = Some(ReadReceipt::Requested);
    let g5 = m5.to_bytes();
    let answer_by = |msg: &[u8], who: &str, at, key: &KeyPair| -> Result<Value> {
        let r = sign_receipt(&sha256_id(msg), who, Displayed, None, None, at, key)?;
        Ok(serde_json::to_value(&r).expect("serializable"))
    };
    let answer_for = |msg: &[u8], who: &str, at| answer_by(msg, who, at, &k.brc);
    let answer = |who: &str, at| answer_for(&g2, who, at);
    let (bob_on, carol_on) = (
        consent(&r1, "bob@b.test", On, &k.brc)?,
        consent(&r1, "carol@b.test", On, &k.brc)?,
    );
    let (alice_on_r1, alice_off_r1) = (
        consent(&r1, "alice@a.test", On, &k.arc)?,
        consent(&r1, "alice@a.test", Off, &k.arc)?,
    );
    let (non_member, parallel) = (
        vec![g1.clone(), g2.clone(), g5.clone()],
        vec![g1.clone(), g4.clone()],
    );
    let (two, three, early_three, restart) = (
        vec![g1.clone(), g2.clone()],
        vec![g1.clone(), g2.clone(), g3.clone()],
        vec![g0.clone(), g1.clone(), g2.clone()],
        vec![g1.clone(), g2e.clone(), g4.clone()],
    );
    for (name, description, me, messages, joins, consents, answers, expect) in [
        (
            "mutual-valid",
            "Bob and carol agreed to alice's request; carol takes bob's displayed for the second message",
            "carol@b.test",
            &two,
            vec![0],
            vec![bob_on.clone(), carol_on.clone()],
            vec![answer("bob@b.test", NOW + 3600)?],
            json!({ "consents": ["accepted", "accepted"],
                    "audience": [["alice@a.test", "bob@b.test"], ["alice@a.test", "bob@b.test"]],
                    "answers": ["accepted"] }),
        ),
        (
            "mutual-not-member",
            "dave did not agree: he takes part in no round, answers nobody and ignores bob's displayed",
            "dave@a.test",
            &two,
            vec![],
            vec![bob_on.clone(), carol_on.clone()],
            vec![answer("bob@b.test", NOW + 3600)?],
            json!({ "consents": ["other-round", "other-round"], "audience": [[], []],
                    "answers": ["not-a-member"] }),
        ),
        (
            "mutual-forged-consent",
            "carol's on signed by a.test, eve not named in the thread: bob answers only alice",
            "bob@b.test",
            &two,
            vec![0],
            vec![
                bob_on.clone(),
                consent(&r1, "carol@b.test", On, &k.arc)?,
                consent(&r1, "eve@a.test", On, &k.arc)?,
            ],
            vec![answer("carol@b.test", NOW + 3600)?],
            json!({ "consents": ["accepted", "invalid", "not-participant"],
                    "audience": [["alice@a.test"], ["alice@a.test"]],
                    "answers": ["not-a-member"] }),
        ),
        (
            "mutual-after-end",
            "alice ended the round: no audience, bob's displayed ignored",
            "carol@b.test",
            &two,
            vec![0],
            vec![bob_on.clone(), carol_on.clone(), alice_off_r1.clone()],
            vec![answer("bob@b.test", NOW + 3600)?],
            json!({ "consents": ["accepted", "accepted", "accepted"], "audience": [[], []],
                    "answers": ["ended"] }),
        ),
        (
            "mutual-on-after-end",
            "alice ended the round; dave's later on for it is ignored and makes him no member",
            "carol@b.test",
            &two,
            vec![0],
            vec![
                bob_on.clone(),
                alice_off_r1.clone(),
                consent(&r1, "dave@a.test", On, &k.arc)?,
            ],
            vec![],
            json!({ "consents": ["accepted", "accepted", "ended-round"], "audience": [[], []],
                    "answers": [] }),
        ),
        (
            "mutual-declined-after-end",
            "carol never got bob's on before alice ended; bob's on next to his rule-3 declined lets it through, not his displayed, and makes him no member",
            "carol@b.test",
            &two,
            vec![0],
            vec![alice_off_r1.clone(), bob_on.clone()],
            vec![
                serde_json::to_value(sign_receipt(
                    &sha256_id(&g2),
                    "bob@b.test",
                    Declined,
                    None,
                    None,
                    NOW + 3600,
                    &k.brc,
                )?)
                .expect("serializable"),
                answer("bob@b.test", NOW + 3600)?,
            ],
            json!({ "consents": ["accepted", "ended-round"], "audience": [[], []],
                    "answers": ["accepted", "not-a-member"] }),
        ),
        (
            "mutual-reply-outsider",
            "eve, named by no participant, replies to a known ID with her on for the round: she joins no one",
            "bob@b.test",
            &three,
            vec![0],
            vec![
                bob_on.clone(),
                carol_on.clone(),
                consent(&r1, "eve@a.test", On, &k.arc)?,
            ],
            vec![answer_for(&g3, "carol@b.test", NOW + 3600)?],
            json!({ "consents": ["accepted", "accepted", "not-participant"],
                    "audience": [["alice@a.test", "carol@b.test"], ["alice@a.test", "carol@b.test"], []],
                    "answers": ["not-participant"] }),
        ),
        (
            "mutual-early-stranger",
            "eve's request with the copied thread ID arrives first; bob agrees to alice's request, which alone seeds his round",
            "bob@b.test",
            &early_three,
            vec![1],
            vec![carol_on.clone(), consent(&r1, "eve@a.test", On, &k.arc)?],
            vec![
                answer_for(&g0, "carol@b.test", NOW + 3600)?,
                answer_for(&g2, "carol@b.test", NOW + 3600)?,
            ],
            json!({ "consents": ["accepted", "not-participant"],
                    "audience": [[], ["alice@a.test", "carol@b.test"], ["alice@a.test", "carol@b.test"]],
                    "answers": ["not-participant", "accepted"] }),
        ),
        (
            "mutual-replayed-old-consent",
            "alice ended round R1, bob's new request starts R2; alice's old on and off are replayed and count for nothing in R2",
            "carol@b.test",
            &restart,
            vec![0, 2],
            vec![alice_on_r1.clone(), alice_off_r1.clone()],
            vec![answer_by(&g4, "alice@a.test", NOW + 9000, &k.arc)?],
            json!({ "consents": ["other-round", "other-round"],
                    "audience": [[], [], ["bob@b.test"]],
                    "answers": ["not-a-member"] }),
        ),
        (
            "mutual-restart",
            "alice ended round R1, bob's new request starts R2 and alice agrees anew: R2 runs, an old off does not end it",
            "carol@b.test",
            &restart,
            vec![0, 2],
            vec![
                consent(&r2, "alice@a.test", On, &k.arc)?,
                alice_off_r1.clone(),
            ],
            vec![answer_by(&g4, "alice@a.test", NOW + 9000, &k.arc)?],
            json!({ "consents": ["accepted", "other-round"],
                    "audience": [[], [], ["alice@a.test", "bob@b.test"]],
                    "answers": ["accepted"] }),
        ),
        (
            "mutual-new-round-from-non-member",
            "bob agreed in R1; dave, who never agreed, asks without an on (a new round): no mutual answer, one-way only",
            "bob@b.test",
            &non_member,
            vec![0],
            vec![],
            vec![],
            json!({ "consents": [], "audience": [["alice@a.test"], ["alice@a.test"], []],
                    "answers": [] }),
        ),
        (
            "mutual-parallel-rounds",
            "alice's request R1 got no agreement; she agrees to bob's request R2: her lone R1 does not block, she leaves it and R2 runs",
            "alice@a.test",
            &parallel,
            vec![1],
            vec![bob_on.clone()],
            vec![],
            json!({ "consents": ["other-round"], "audience": [[], ["bob@b.test"]],
                    "answers": [] }),
        ),
    ] {
        put(
            &format!("read-receipt/{name}.json"),
            pretty(&json!({
                "description": description,
                "me": me,
                "messages": messages
                    .iter()
                    .map(|b| String::from_utf8(b.clone()).expect("utf-8"))
                    .collect::<Vec<_>>(),
                "joins": joins,
                "consents": consents,
                "answers": answers,
                "expect": expect,
            })),
        );
    }

    // Tunnel.
    let binding = tunnel::create_binding(&mb, &m, &sig, &["bob@b.test".into()], NOW, &k.a1)?;
    let bv = serde_json::to_value(&binding).expect("serializable");
    let eml = tunnel::build_mime(&mb, &m, &binding, std::slice::from_ref(&blob))?;
    put(
        "tunnel/binding.json",
        serde_json::to_vec(&bv).expect("serializable"),
    );
    put(
        "tunnel/binding.payload.json",
        jcs::without(&bv, &["sig", "altSigs"])?.into_bytes(),
    );
    put("tunnel/message.eml", eml.clone());

    // Addresses that pass 01 §5.6, including the octet limits exactly.
    let valid_addresses = json!([
        "alice@a.test",
        "bob+shop@b.test",
        "o'neil.x@a.test",
        "j\u{f6}rg@a.test",
        "\u{7528}\u{6237}@a.test",
        format!("{}@a.test", "a".repeat(64)),
        format!("{}@a.test", "\u{e9}".repeat(32)),
    ]);
    put("address/valid.json", pretty(&valid_addresses));
    let pol = policy_map(&[pa.clone(), pb.clone(), pc.clone(), ppq.clone()]);

    // Wrapped originals (01 §5.5.1): c.test wraps bob@b.test's forward of
    // alice@a.test's message.
    let utf8 = |b: &[u8]| String::from_utf8(b.to_vec()).expect("utf-8");
    let mbt = utf8(&mb).replace("Holiday", "Holidaz").into_bytes();
    let (l1, l1_sig, l1_chain) = forward("bob@b.test", "carol@c.test", &mb, &sig, &[], &k.b1);
    let (l1t, l1t_sig, l1t_chain) = forward("bob@b.test", "carol@c.test", &mbt, &sig, &[], &k.b1);
    let l1_forged = msgsig::sign(&l1, &[&k.c1]);
    type Case<'a> = (
        &'a str,
        &'a str,
        &'a [u8],
        &'a str,
        &'a [String],
        Value,
        &'a [&'a str],
        [&'a str; 2],
    );
    let wrapped_cases: Vec<Case> = vec![
        (
            "two-layers",
            "c.test wraps b.test's forward of a.test's message; both layers verify",
            &l1,
            &l1_sig,
            &l1_chain,
            Value::Null,
            &[],
            ["omxp", "omxp"],
        ),
        (
            "tampered-inner",
            "b.test forwards an altered copy of a.test's message with a.test's signature",
            &l1t,
            &l1t_sig,
            &l1t_chain,
            Value::Null,
            &[],
            ["omxp", "bad-signature"],
        ),
        (
            "forged-outer",
            "The outer original (b.test mail) is signed by c.test; the inner layer is not verified",
            &l1,
            &l1_forged,
            &l1_chain,
            Value::Null,
            &[],
            ["unauthorized", "outer-unverified"],
        ),
        (
            "limit",
            "As two-layers, but the receiver verifies only one layer",
            &l1,
            &l1_sig,
            &l1_chain,
            json!({ "layers": 1 }),
            &[],
            ["omxp", "limit"],
        ),
        (
            "unconfirmed-inner",
            "As two-layers, but a.test's policy is not log-confirmed: the inner layer verifies with the warning",
            &l1,
            &l1_sig,
            &l1_chain,
            Value::Null,
            &["a.test"],
            ["omxp", "omxp"],
        ),
    ];
    for (name, description, inner, inner_sig, below, limits, unconfirmed, want) in wrapped_cases {
        let (w, w_sig, _) = forward(
            "carol@c.test",
            "dave@c.test",
            inner,
            inner_sig,
            below,
            &k.c1,
        );
        let mut v = json!({
            "description": description,
            "message": utf8(&w),
            "signature": w_sig,
            "blobs": {
                sha256_id(inner): utf8(inner),
                sha256_id(&mb): utf8(&mb),
                sha256_id(&mbt): utf8(&mbt),
                sha256_id(&blob): utf8(&blob),
            },
        });
        if !limits.is_null() {
            v["limits"] = limits;
        }
        if !unconfirmed.is_empty() {
            v["notLogConfirmed"] = json!(unconfirmed);
        }
        v["expect"] = run_wrapped(&v, &pol)?;
        let got: Vec<&str> = v["expect"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|l| s(&l["result"]))
            .collect();
        // A verified SMTP layer is log-confirmed (no policy), an OMXP layer
        // unless its author is listed.
        let confirmed_ok = v["expect"].as_array().into_iter().flatten().all(|l| {
            let author = s(&l["from"]).rsplit('@').next().unwrap_or_default();
            let r = s(&l["result"]);
            l["logConfirmed"]
                == if r == "omxp" {
                    !unconfirmed.contains(&author)
                } else {
                    r.starts_with("smtp-")
                }
        });
        if got != want || !confirmed_ok {
            return Err(Error::new(
                Code::Schema,
                format!(
                    "vector wrapped/{name}: expected {want:?}, got {}",
                    v["expect"]
                ),
            ));
        }
        put(&format!("wrapped/{name}.json"), pretty(&v));
    }

    // Direct-path candidate list from a.test to b.test.
    let session = test_session();
    let cand = test_candidates();
    let dl = direct::create("b.test", &session, &cand, NOW - 10, NOW + 110, &k.a1)?;
    put(
        "direct-path/candidates.json",
        serde_json::to_vec(&dl).expect("serializable"),
    );
    put(
        "direct-path/candidates.payload.json",
        jcs::without(&dl, &["sig", "altSigs"])?.into_bytes(),
    );

    // Evidence bundles (09 §11), graded without a TSA (receipts only).
    for (name, description, bundle, expect) in evidence_cases(&k, &m, &mb, &sig)? {
        let v = json!({
            "description": description,
            "message": bundle.1,
            "bundle": bundle.0,
            "expect": expect,
        });
        let got = run_evidence(&v, &policy_map(&[pa.clone(), pb.clone(), pc.clone()]));
        if got != expect {
            return Err(Error::new(
                Code::Schema,
                format!("evidence vector {name}: expected {expect}, got {got}"),
            ));
        }
        put(&format!("evidence/{name}.json"), pretty(&v));
    }

    // Negative vectors.
    let ms = String::from_utf8(mb.clone()).expect("utf-8");
    let nonctx = format!("s1=:{}:;kid=\"a.test#k1\"", b64(&k.a1.sign(&mb)));
    let mut tampered_receipt = rv.clone();
    tampered_receipt["rcpt"] = "carol@b.test".into();
    let wrong_use = serde_json::to_value(sign_receipt(
        &sha256_id(&mb),
        "bob@b.test",
        crate::model::ReceiptStatus::Delivered,
        None,
        None,
        NOW,
        &k.b1,
    )?)
    .expect("serializable");
    let mut wrong_key = hop_request(url, &env_bytes, &k.c1, NOW);
    let forged = wrong_key["headers"]["signature-input"]
        .as_str()
        .unwrap_or_default()
        .replace("c.test#k1", "a.test#k1");
    wrong_key["headers"]["signature-input"] = forged.into();
    let mut no_tag = hop.clone();
    no_tag["headers"]["signature-input"] = h["signature-input"]
        .as_str()
        .unwrap_or_default()
        .replace(";tag=\"omxp-hop\"", "")
        .into();
    let mut no_nonce = hop.clone();
    no_nonce["headers"]["signature-input"] = h["signature-input"]
        .as_str()
        .unwrap_or_default()
        .replace(";nonce=\"bm9uY2UtMDAwMDAx\"", "")
        .into();
    let mut other_body = hop.clone();
    other_body["body"] = String::from_utf8_lossy(&env_bytes)
        .replace("bob@b.test", "carol@b.test")
        .into();
    let mut pa_tampered = serde_json::to_value(&pa).expect("serializable");
    pa_tampered["stage"] = "none".into();
    let mut fresh = pb.clone();
    fresh.keys.push(k.c1.policy_key(&[KeyUse::Hop]));
    fresh.keys.last_mut().expect("pushed").kid = "k9".into();
    fresh.issued = "2026-12-02T00:00:00Z".into();
    sign_policy(&mut fresh, &[&k.b1])?;
    // A validly signed but older b.test policy with a lower stage (replay).
    let mut older = pb.clone();
    older.issued = "2026-11-01T00:00:00Z".into();
    older.stage = crate::model::Stage::Testing;
    sign_policy(&mut older, &[&k.b1])?;
    let third_binding = tunnel::create_binding(&mb, &m, &sig, &["bob@b.test".into()], NOW, &k.c1)?;
    let mut tampered_binding = bv.clone();
    tampered_binding["rcpt"] = json!(["carol@b.test"]);
    let tb: crate::model::Tunnel = typed(tampered_binding)?;
    let eml_s = |e: Vec<u8>| String::from_utf8(e).expect("ascii");
    let sig_by = |kp: &KeyPair| msgsig::sign(&mb, &[kp]);
    let pq_ed = KeyPair::insecure_test_key("pq.test", "k1");
    let pq_ml = k.pq.pq.as_deref().expect("companion");
    let mut bad_ml = pq_ml.sign_ctx(crate::Context::Message, &pmb);
    bad_ml[100] ^= 1;
    let pq_tampered = format!(
        "s1=:{}:;kid=\"pq.test#k1\", s2=:{}:;kid=\"pq.test#pq1\"",
        b64(&pq_ed.sign_ctx(crate::Context::Message, &pmb)),
        b64(&bad_ml)
    );
    let pms = String::from_utf8(pmb.clone()).expect("utf-8");
    let mut ppq_stripped = serde_json::to_value(&ppq).expect("serializable");
    ppq_stripped["signatures"]
        .as_array_mut()
        .expect("array")
        .retain(|s| s["kid"] != "pq1");

    let other_session = direct::create("b.test", &[7; 32], &cand, NOW - 10, NOW + 110, &k.a1)?;
    let expired = direct::create("b.test", &session, &cand, NOW - 1000, NOW - 900, &k.a1)?;
    let mut dl_tampered = dl.clone();
    dl_tampered["candidates"][1]["address"] = "198.51.100.66:50123".into();
    let dp = |list: &Value, now: i64| {
        json!({"kind": "direct-path", "list": list, "from": "a.test", "to": "b.test",
               "session": crate::b64u(&session), "now": now})
    };

    let (tfiles, tneg) = transparency_vectors(&k, &pa)?;
    for (path, bytes) in tfiles {
        put(&path, bytes);
    }
    let (efiles, eneg) = crate::e2ee::vectors::generate(&k.a1, &k.b1)?;
    for (path, bytes) in efiles {
        put(&path, bytes);
    }
    let mut negatives: Vec<(&str, &str, Value, &str)> = vec![
        (
            "duplicate-key",
            "Duplicate object key",
            json!({"kind": "ijson", "input": r#"{"a":1,"a":2}"#}),
            "duplicate-key",
        ),
        (
            "too-deep",
            "33 nested arrays (limit 32)",
            json!({"kind": "ijson", "input": format!("{}{}", "[".repeat(33), "]".repeat(33))}),
            "too-deep",
        ),
        (
            "fractional-number",
            "OMXP has no fractional numbers",
            json!({"kind": "ijson", "input": r#"{"a":1.5}"#}),
            "invalid-number",
        ),
        (
            "lone-surrogate",
            "Lone surrogate escape",
            json!({"kind": "ijson", "input": r#"{"a":"\ud800"}"#}),
            "invalid-json",
        ),
        (
            "bidi-file-name",
            "RIGHT-TO-LEFT OVERRIDE in a file name",
            json!({"kind": "message", "input": ms.replace("notes.txt", "notes\u{202e}txt.exe")}),
            "invalid-file-name",
        ),
        (
            "unsupported-critical",
            "A critical extension the receiver does not implement",
            json!({"kind": "message", "input": ms.replacen("{", "{\"critical\":[\"x-unknown\"],", 1)}),
            "unsupported-extension",
        ),
        (
            "null-list",
            "`list` must be absent, never null",
            json!({"kind": "message", "input": ms.replacen("{", "{\"list\":null,", 1)}),
            "schema",
        ),
        (
            "uppercase-domain",
            "Domains are lowercase A-labels",
            json!({"kind": "address", "input": "alice@A.test"}),
            "invalid-address",
        ),
        (
            "double-dot-local-part",
            "Local-part must be a dot-atom",
            json!({"kind": "address", "input": "a..b@a.test"}),
            "invalid-address",
        ),
        (
            "tag-character-local-part",
            "TAG LATIN CAPITAL LETTER A (U+E0041) in the local-part; the schema pattern cannot exclude it",
            json!({"kind": "address", "input": "ali\u{e0041}ce@a.test"}),
            "invalid-address",
        ),
        (
            "non-nfc-local-part",
            "Local-part with o + COMBINING DIAERESIS (NFD) instead of U+00F6",
            json!({"kind": "address", "input": "jo\u{308}rg@a.test"}),
            "invalid-address",
        ),
        (
            "local-part-over-64-octets",
            "33 x U+00E9: 33 code points but 66 UTF-8 octets",
            json!({"kind": "address", "input": format!("{}@a.test", "\u{e9}".repeat(33))}),
            "invalid-address",
        ),
        (
            "address-over-254-octets",
            "223 code points but 255 UTF-8 octets (local-part 32 x U+00E9)",
            json!({"kind": "address", "input": format!("{}@{}.{}.{}.test", "\u{e9}".repeat(32), "a".repeat(63), "b".repeat(63), "c".repeat(57))}),
            "invalid-address",
        ),
        (
            "tampered-message",
            "One byte changed after signing",
            json!({"kind": "message-signature", "message": ms.replace("Holiday", "Holidaz"), "signature": sig}),
            "bad-signature",
        ),
        (
            "signature-without-context",
            "Ed25519 over the bare bytes, no \"OMXP/1 message\\0\" prefix",
            json!({"kind": "message-signature", "message": ms, "signature": nonctx}),
            "bad-signature",
        ),
        (
            "retired-key",
            "Direct delivery signed with retired a.test#k0",
            json!({"kind": "message-signature", "message": ms, "signature": sig_by(&k.a0)}),
            "retired-key",
        ),
        (
            "revoked-key",
            "Signed with revoked a.test#kx",
            json!({"kind": "message-signature", "message": ms, "signature": sig_by(&k.ax)}),
            "revoked-key",
        ),
        (
            "third-party-signer",
            "c.test signs a.test mail",
            json!({"kind": "message-signature", "message": ms, "signature": sig_by(&k.c1)}),
            "unauthorized",
        ),
        (
            "stale-date",
            "Message date 8 days before now",
            json!({"kind": "freshness", "date": crate::format_time(NOW - 8 * 86400), "now": NOW}),
            "stale",
        ),
        (
            "hop-wrong-key",
            "Signed by c.test#k1, keyid claims a.test#k1",
            json!({"kind": "hop", "request": wrong_key, "now": NOW}),
            "bad-signature",
        ),
        (
            "hop-missing-tag",
            "No tag=\"omxp-hop\"",
            json!({"kind": "hop", "request": no_tag, "now": NOW}),
            "missing-signature",
        ),
        (
            "hop-missing-nonce",
            "No nonce parameter",
            json!({"kind": "hop", "request": no_nonce, "now": NOW}),
            "missing-signature",
        ),
        (
            "hop-clock-skew",
            "created 301 s before now",
            json!({"kind": "hop", "request": hop, "now": NOW + 301}),
            "hop-clock-skew",
        ),
        (
            "hop-other-body",
            "Body (recipient) swapped, signature unchanged",
            json!({"kind": "hop", "request": other_body, "now": NOW}),
            "digest-mismatch",
        ),
        (
            "receipt-tampered",
            "Receipt rcpt changed after signing",
            json!({"kind": "receipt", "receipt": tampered_receipt}),
            "bad-signature",
        ),
        (
            "receipt-message-key",
            "Receipt signed with a key without use receipt",
            json!({"kind": "receipt", "receipt": wrong_use}),
            "wrong-key-use",
        ),
        (
            "policy-tampered",
            "Stage lowered after signing",
            json!({"kind": "policy", "domain": "a.test", "document": pa_tampered.to_string()}),
            "policy-invalid",
        ),
        (
            "policy-wrong-domain",
            "b.test document fetched for c.test",
            json!({"kind": "policy", "domain": "c.test", "document": String::from_utf8(serde_json::to_vec(&pb).expect("ser")).expect("utf-8")}),
            "policy-invalid",
        ),
        (
            "continuity-unendorsed-key",
            "Fresh b.test policy signed by cached key adds an unendorsed key",
            json!({"kind": "continuity", "cached": "b.test", "fresh": serde_json::to_value(&fresh).expect("ser")}),
            "key-change",
        ),
        (
            "continuity-older-policy",
            "Fresh b.test policy signed by the cached key but issued before the cached one",
            json!({"kind": "continuity", "cached": "b.test", "fresh": serde_json::to_value(&older).expect("ser")}),
            "key-change",
        ),
        (
            "tunnel-wrong-recipient",
            "Binding for bob, SMTP RCPT TO carol",
            json!({"kind": "tunnel", "eml": eml_s(eml.clone()), "rcptTo": ["carol@b.test"], "now": NOW}),
            "tunnel-recipient",
        ),
        (
            "tunnel-third-party-binding",
            "Binding signed by c.test",
            json!({"kind": "tunnel", "eml": eml_s(tunnel::build_mime(&mb, &m, &third_binding, std::slice::from_ref(&blob))?), "rcptTo": ["bob@b.test"], "now": NOW}),
            "unauthorized",
        ),
        (
            "tunnel-tampered-binding",
            "Binding rcpt rewritten to carol",
            json!({"kind": "tunnel", "eml": eml_s(tunnel::build_mime(&mb, &m, &tb, std::slice::from_ref(&blob))?), "rcptTo": ["carol@b.test"], "now": NOW}),
            "bad-signature",
        ),
        (
            "pq-tampered-ml-dsa",
            "pq.test message: Ed25519 valid, one bit of the ML-DSA-65 signature flipped",
            json!({"kind": "message-signature", "message": pms, "signature": pq_tampered}),
            "bad-signature",
        ),
        (
            "pq-stripped-message",
            "pq.test lists pq-sig as critical; message carries only the Ed25519 signature",
            json!({"kind": "message-signature", "message": pms, "signature": msgsig::sign(&pmb, &[&pq_ed])}),
            "missing-signature",
        ),
        (
            "pq-stripped-hop",
            "pq.test lists pq-sig as critical; hop request carries only the Ed25519 signature",
            json!({"kind": "hop", "request": hop_request(url, &penv_bytes, &pq_ed, NOW), "now": NOW}),
            "missing-signature",
        ),
        (
            "pq-stripped-policy",
            "pq.test policy (pq-sig critical) with its ML-DSA-65 signature removed",
            json!({"kind": "policy", "domain": "pq.test", "document": ppq_stripped.to_string()}),
            "policy-invalid",
        ),
        (
            "direct-path-wrong-session",
            "Candidate list signed for another TLS session (exporter value)",
            dp(&other_session, NOW),
            "direct-path:session",
        ),
        (
            "direct-path-expired",
            "Candidate list that expired 900 s before now (beyond the 300 s skew)",
            dp(&expired, NOW),
            "hop-clock-skew",
        ),
        (
            "direct-path-tampered",
            "Candidate list with a reflexive address rewritten after signing",
            dp(&dl_tampered, NOW),
            "bad-signature",
        ),
    ];
    negatives.extend(tneg);
    negatives.extend(eneg);
    for (name, description, mut v, expect) in negatives {
        v["description"] = description.into();
        v["expect"] = expect.into();
        match run_negative(&v, &pol) {
            Err(e) if e.code.as_str() == expect => {}
            other => {
                return Err(Error::new(
                    Code::Schema,
                    format!("vector {name}: expected {expect}, got {other:?}"),
                ));
            }
        }
        put(&format!("negative/{name}.json"), pretty(&v));
    }
    out.sort();
    Ok(out)
}

type Files = Vec<(String, Vec<u8>)>;
type Negative = (&'static str, &'static str, Value, &'static str);

/// Three TEST ONLY logs (log1 and log3 share an operator), each with
/// `a.test`'s key set at index 5 of 7 leaves (12 §3, §4).
fn test_logs(entry: &KeySet) -> Result<(LogList, Vec<MemoryLog>)> {
    let mut logs = Vec::new();
    let mut list = LogList::default();
    for (i, op) in [
        (1, "Log Operator One"),
        (2, "Log Operator Two"),
        (3, "Log Operator One"),
    ] {
        let mut l = MemoryLog::new(KeyPair::insecure_test_key(&format!("log{i}.test"), "log"));
        for j in 0..5 {
            l.append(format!("filler {i}/{j}").as_bytes());
        }
        l.add(entry)?;
        l.append(format!("filler {i}/6").as_bytes());
        list.logs
            .push(l.info(op, &format!("https://log{i}.test/omxp-log/v1")));
        logs.push(l);
    }
    Ok((list, logs))
}

/// Transparency vectors (12): files and negative vectors.
fn transparency_vectors(k: &Keys, pa: &Policy) -> Result<(Files, Vec<Negative>)> {
    let ts = NOW - 3600;
    let entry = key_set(pa, "2026-12-01T00:00:00Z");
    let (list, logs) = test_logs(&entry)?;
    let proof = |i: usize| logs[i].prove(&entry, 5, ts);
    let signed = |proofs: Vec<LogProof>| -> Result<Policy> {
        let mut p = pa.clone();
        p.raw = Value::Null;
        p.transparency = proofs;
        sign_policy(&mut p, &[&k.a1])?;
        Ok(p)
    };
    let doc = |p: Policy| String::from_utf8(serde_json::to_vec(&p).expect("ser")).expect("utf-8");
    let good = signed(vec![proof(0)?, proof(1)?])?;
    let old = logs[0].tree_head(6, ts - 3600)?;
    let new = logs[0].tree_head(7, ts)?;
    let files = vec![
        (
            "transparency/log-list.json".to_string(),
            pretty(&serde_json::to_value(&list).expect("ser")),
        ),
        (
            "transparency/entry.json".to_string(),
            entry_bytes(&entry)?.into_bytes(),
        ),
        (
            "transparency/entry.leaf-hash.txt".to_string(),
            crate::b64u(&leaf_hash(entry_bytes(&entry)?.as_bytes())).into_bytes(),
        ),
        (
            "transparency/a.test.policy.json".to_string(),
            doc(good).into_bytes(),
        ),
        (
            "transparency/tree-head.payload.json".to_string(),
            tree_head_payload(&new)?.into_bytes(),
        ),
        (
            "transparency/consistency.json".to_string(),
            pretty(&json!({ "first": old, "second": new, "path": logs[0].consistency(6) })),
        ),
    ];

    let mut bad_path = proof(0)?;
    bad_path.path[0] = crate::b64u(&[7; 32]);
    let mut bad_head = proof(0)?;
    bad_head.tree_head.root_hash = crate::b64u(&[7; 32]);
    let mut without_k2 = pa.clone();
    without_k2.keys.retain(|k| k.kid != "k2");
    let short = key_set(&without_k2, "2026-11-01T00:00:00Z");
    let (_, short_logs) = test_logs(&short)?;
    let uncovered = vec![
        short_logs[0].prove(&short, 5, ts)?,
        short_logs[1].prove(&short, 5, ts)?,
    ];
    // A forked log1: same key and size, another last leaf.
    let mut fork = MemoryLog::new(KeyPair::insecure_test_key("log1.test", "log"));
    for j in 0..5 {
        fork.append(format!("filler 1/{j}").as_bytes());
    }
    fork.add(&entry)?;
    fork.append(b"hidden entry");
    let lv = serde_json::to_value(&list).expect("ser");
    let t = |proofs: Vec<LogProof>| -> Result<Value> {
        Ok(
            json!({"kind": "transparency", "document": doc(signed(proofs)?), "logs": lv, "now": NOW}),
        )
    };
    // More 12 §4.2 / §7 cases: list states, clock, entry fields, sizes.
    let with_state = |i: usize, state: &str| {
        let mut l = lv.clone();
        l["logs"][i]["state"] = state.into();
        l
    };
    let tl = |proofs: Vec<LogProof>, logs: Value| -> Result<Value> {
        Ok(
            json!({"kind": "transparency", "document": doc(signed(proofs)?), "logs": logs, "now": NOW}),
        )
    };
    let mut unlisted = MemoryLog::new(KeyPair::insecure_test_key("log4.test", "log"));
    let ui = unlisted.add(&entry)?;
    let mut broken_unlisted = unlisted.prove(&entry, ui, ts)?;
    broken_unlisted.path = vec![crate::b64u(&[7; 32])];
    let other = |f: &dyn Fn(&mut KeySet)| -> Result<LogProof> {
        let mut e = entry.clone();
        f(&mut e);
        let (_, l) = test_logs(&e)?;
        l[0].prove(&e, 5, ts)
    };
    let wrong_domain = other(&|e| e.domain = "b.test".into())?;
    let wrong_type = other(&|e| e.type_ = "x-other".into())?;
    // A policy that lists the retired a.test#k0 as active again, with
    // proofs of the current key set (k0 logged as retired).
    let mut revived = pa.clone();
    let k0 = revived.retired.remove(0);
    revived.keys.push(crate::model::Key {
        valid_from: None,
        valid_until: None,
        ..k0
    });
    revived.raw = Value::Null;
    revived.transparency = vec![proof(0)?, proof(1)?];
    sign_policy(&mut revived, &[&k.a1])?;
    let small = logs[0].tree_head(4, ts - 7200)?;
    let mut bad_consistency = logs[0].consistency(4);
    bad_consistency[0] = crate::b64u(&[7; 32]);
    let checks = vec![
        (
            "transparency/check-unlisted-log-ignored.json",
            "Valid proofs from log1 and log2 plus a broken proof from log4, which is not in the log list: ignored",
            tl(vec![proof(0)?, proof(1)?, broken_unlisted], lv.clone())?,
        ),
        (
            "transparency/check-readonly-log.json",
            "log2 is readonly (frozen): its proof still counts",
            tl(vec![proof(0)?, proof(1)?], with_state(1, "readonly"))?,
        ),
        (
            "transparency/check-consistency-4-7.json",
            "log1 tree heads of sizes 4 and 7 with their RFC 9162 consistency proof (first size a power of two)",
            json!({"kind": "consistency", "first": small, "second": new, "path": logs[0].consistency(4), "logs": lv, "now": NOW}),
        ),
    ];
    let mut files = files;
    for (path, description, mut v) in checks {
        v["description"] = description.into();
        v["expect"] = "ok".into();
        run_negative(&v, &HashMap::new())?;
        files.push((path.to_string(), pretty(&v)));
    }
    let more = vec![
        (
            "transparency-retired-log",
            "log2 is retired in the verifier's log list: only log1 counts",
            tl(vec![proof(0)?, proof(1)?], with_state(1, "retired"))?,
            "transparency-missing",
        ),
        (
            "transparency-expired-proof",
            "The log2 proof's tree head is 91 days old (beyond 90 days): only log1 counts",
            t(vec![
                proof(0)?,
                logs[1].prove(&entry, 5, NOW - 91 * 86_400)?,
            ])?,
            "transparency-missing",
        ),
        (
            "transparency-future-tree-head",
            "The log2 tree head is 600 s ahead of the verifier's clock",
            t(vec![proof(0)?, logs[1].prove(&entry, 5, NOW + 600)?])?,
            "transparency-invalid",
        ),
        (
            "transparency-wrong-domain",
            "The log1 proof includes a key-set entry for b.test with a.test's keys",
            t(vec![wrong_domain, proof(1)?])?,
            "transparency-invalid",
        ),
        (
            "transparency-wrong-type",
            "The log1 proof includes an entry of type x-other",
            t(vec![wrong_type, proof(1)?])?,
            "transparency-invalid",
        ),
        (
            "transparency-retired-key-as-active",
            "Policy lists the retired a.test#k0 as active; the logged key set has it retired",
            json!({"kind": "transparency", "document": doc(revived), "logs": lv, "now": NOW}),
            "transparency-invalid",
        ),
        (
            "transparency-inconsistent-sizes",
            "log1 tree heads of sizes 4 and 7 with a changed consistency proof",
            json!({"kind": "consistency", "first": small, "second": new, "path": bad_consistency, "logs": lv, "now": NOW}),
            "transparency-invalid",
        ),
    ];
    let mut negatives = vec![
        (
            "transparency-one-log",
            "a.test policy with a valid proof from log1 only",
            t(vec![proof(0)?])?,
            "transparency-missing",
        ),
        (
            "transparency-same-operator",
            "Valid proofs from log1 and log3, both run by the same operator",
            t(vec![proof(0)?, proof(2)?])?,
            "transparency-missing",
        ),
        (
            "transparency-wrong-proof",
            "First inclusion path hash of the log1 proof replaced; log2 proof valid",
            t(vec![bad_path, proof(1)?])?,
            "transparency-invalid",
        ),
        (
            "transparency-wrong-tree-head",
            "rootHash of the log1 tree head changed after signing; log2 proof valid",
            t(vec![bad_head, proof(1)?])?,
            "transparency-invalid",
        ),
        (
            "transparency-uncovered-key",
            "Both logs hold a key set without k2, which the policy publishes",
            t(uncovered)?,
            "transparency-invalid",
        ),
        (
            "transparency-log-fork",
            "Two log1 tree heads of size 7 with different roots (split view)",
            json!({"kind": "consistency", "first": new, "second": fork.tree_head(7, ts)?, "path": [], "logs": lv, "now": NOW}),
            "transparency-invalid",
        ),
    ];
    negatives.extend(more);
    Ok((files, negatives))
}

type EvidenceCase = (&'static str, &'static str, (Value, String), &'static str);

/// Evidence bundle vectors: (name, description, (bundle, message), expect).
fn evidence_cases(k: &Keys, m: &Message, mb: &[u8], sig: &str) -> Result<Vec<EvidenceCase>> {
    use crate::model::ReceiptStatus::{Delivered, Rejected};
    let dated = |date: &str| {
        let mut m = m.clone();
        m.date = date.into();
        m.to_bytes()
    };
    // Retired a.test#k0 (2026-01-01..2026-06-30), revoked a.test#kx (since 2026-05-01).
    let old = dated("2026-03-01T10:00:00Z");
    let rev = dated("2026-04-01T10:00:00Z");
    let (old_sig, rev_sig) = (msgsig::sign(&old, &[&k.a0]), msgsig::sign(&rev, &[&k.ax]));
    let rc = |bytes: &[u8], at: &str, status, key: &KeyPair| -> Result<Value> {
        let reason = (status == Rejected).then_some(crate::model::Reason::Blocked);
        let r = sign_receipt(
            &sha256_id(bytes),
            "bob@b.test",
            status,
            reason,
            None,
            parse_time(at)?,
            key,
        )?;
        Ok(serde_json::to_value(&r).expect("serializable"))
    };
    let bundle = |bytes: &[u8], sig: &str, receipts: Vec<Value>| {
        let mut b = Bundle::new(bytes, sig);
        b.receipts = receipts;
        let text = String::from_utf8(bytes.to_vec()).expect("utf-8");
        (serde_json::to_value(&b).expect("serializable"), text)
    };
    let mut tampered = rc(&old, "2026-07-15T08:00:00Z", Delivered, &k.brc)?;
    tampered["at"] = "2026-03-01T10:00:05Z".into();
    Ok(vec![
        (
            "active-key",
            "Original signed with active a.test#k1: no dating needed",
            bundle(mb, sig, vec![]),
            "valid",
        ),
        (
            "retired-dated-by-receipt",
            "Retired a.test#k0, b.test receipt before validUntil",
            bundle(
                &old,
                &old_sig,
                vec![rc(&old, "2026-03-01T10:00:05Z", Delivered, &k.brc)?],
            ),
            "dated-by-receipt",
        ),
        (
            "retired-no-evidence",
            "Retired a.test#k0, no evidence",
            bundle(&old, &old_sig, vec![]),
            "undated",
        ),
        (
            "retired-receipt-after-retirement",
            "b.test receipt dated after validUntil of a.test#k0",
            bundle(
                &old,
                &old_sig,
                vec![rc(&old, "2026-07-15T08:00:00Z", Delivered, &k.brc)?],
            ),
            "undated",
        ),
        (
            "retired-receipt-by-author",
            "Receipt by the author domain itself (a.test#rcpt1) does not count",
            bundle(
                &old,
                &old_sig,
                vec![rc(&old, "2026-03-01T10:00:05Z", Delivered, &k.arc)?],
            ),
            "undated",
        ),
        (
            "retired-receipt-other-message",
            "b.test receipt for another message ID",
            bundle(
                &old,
                &old_sig,
                vec![rc(mb, "2026-03-01T10:00:05Z", Delivered, &k.brc)?],
            ),
            "undated",
        ),
        (
            "retired-receipt-tampered",
            "b.test receipt with `at` moved before validUntil after signing",
            bundle(&old, &old_sig, vec![tampered]),
            "undated",
        ),
        (
            "retired-receipt-rejected",
            "A rejected receipt attests no valid signature",
            bundle(
                &old,
                &old_sig,
                vec![rc(&old, "2026-03-01T10:00:05Z", Rejected, &k.brc)?],
            ),
            "undated",
        ),
        (
            "revoked-dated-by-receipt",
            "Revoked a.test#kx, b.test receipt before compromisedSince",
            bundle(
                &rev,
                &rev_sig,
                vec![rc(&rev, "2026-04-01T10:00:05Z", Delivered, &k.brc)?],
            ),
            "dated-by-receipt",
        ),
        (
            "revoked-receipt-after-compromise",
            "Revoked a.test#kx, b.test receipt after compromisedSince",
            bundle(
                &rev,
                &rev_sig,
                vec![rc(&rev, "2026-05-02T10:00:00Z", Delivered, &k.brc)?],
            ),
            "revoked",
        ),
        (
            "retired-date-outside-window",
            "a.test#k0 signature on a message dated after validUntil",
            bundle(mb, &msgsig::sign(mb, &[&k.a0]), vec![]),
            "invalid",
        ),
    ])
}

/// Grades an evidence vector (`evidence/*.json`) without a TSA; `invalid` on error.
pub fn run_evidence(v: &Value, pol: &Policies) -> String {
    let get = |d: &str| pol.get(d).cloned();
    typed::<Bundle>(v["bundle"].clone())
        .and_then(|b| evidence::verify(s(&v["message"]).as_bytes(), &b, &get, &|_, _| None))
        .map_or_else(|_| "invalid".into(), |l| l.as_str().into())
}

pub fn policy_map(ps: &[Policy]) -> Policies {
    ps.iter()
        .map(|p| (p.domain.clone(), Arc::new(p.clone())))
        .collect()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

/// Runs one negative vector and returns its result (expected: an error with
/// the vector's `expect` code).
pub fn run_negative(v: &Value, pol: &Policies) -> Result<()> {
    let get = |d: &str| pol.get(d).cloned();
    match s(&v["kind"]) {
        "ijson" => ijson::check(s(&v["input"]).as_bytes(), crate::MAX_MESSAGE_SIZE),
        "message" => Message::parse(s(&v["input"]).as_bytes()).map(|_| ()),
        "address" => check_address(s(&v["input"])),
        "freshness" => check_fresh(s(&v["date"]), v["now"].as_i64().unwrap_or_default()),
        "message-signature" => {
            let bytes = s(&v["message"]).as_bytes();
            let m = Message::parse(bytes)?;
            msgsig::verify_message(bytes, s(&v["signature"]), &m, NOW, Purpose::Current, &get)
                .map(|_| ())
        }
        "hop" => verify_hop(&v["request"], v["now"].as_i64().unwrap_or_default(), pol).map(|_| ()),
        "receipt" => {
            let by = s(&v["receipt"]["by"]).split('#').next().unwrap_or_default();
            let p = get(by).ok_or_else(|| Error::new(Code::UnknownKey, by.to_string()))?;
            verify_receipt(&v["receipt"], &p, Purpose::Current).map(|_| ())
        }
        "policy" => Policy::parse(s(&v["document"]).as_bytes(), s(&v["domain"])).map(|_| ()),
        "continuity" => {
            let cached =
                get(s(&v["cached"])).ok_or_else(|| Error::new(Code::UnknownKey, "cached"))?;
            let fresh = Policy::parse(v["fresh"].to_string().as_bytes(), &cached.domain)?;
            continuity(&cached, &fresh)
        }
        "transparency" => {
            let logs: LogList = typed(v["logs"].clone())?;
            let p = Policy::parse(s(&v["document"]).as_bytes(), "a.test")?;
            check_policy(&p, &logs, v["now"].as_i64().unwrap_or_default())
        }
        "consistency" => {
            let logs: LogList = typed(v["logs"].clone())?;
            let path: Vec<String> = typed(v["path"].clone())?;
            check_consistency(
                &typed(v["first"].clone())?,
                &typed(v["second"].clone())?,
                &path,
                &logs,
                v["now"].as_i64().unwrap_or_default(),
            )
        }
        "tunnel" => {
            let rcpt: Vec<String> = serde_json::from_value(v["rcptTo"].clone()).unwrap_or_default();
            let t = tunnel::parse(s(&v["eml"]).as_bytes())?;
            tunnel::verify(&t, &rcpt, v["now"].as_i64().unwrap_or_default(), &get).map(|_| ())
        }
        "direct-path" => {
            let from = get(s(&v["from"])).ok_or_else(|| Error::new(Code::UnknownKey, "from"))?;
            let session: [u8; 32] = crate::b64u_decode(s(&v["session"]))?
                .try_into()
                .map_err(|_| Error::new(Code::Schema, "session"))?;
            let now = v["now"].as_i64().unwrap_or_default();
            direct::verify(&v["list"], &from, s(&v["to"]), &session, now).map(|_| ())
        }
        k if k.starts_with("e2ee-") => crate::e2ee::vectors::run_negative(v, &pol["a.test"]),
        k => Err(Error::new(Code::Schema, format!("unknown vector kind {k}"))),
    }
}

/// Verifies the wrapper of a `wrapped/` vector and returns the result per
/// layer (01 §5.5.1) in the vector's `expect` form.
pub fn run_wrapped(v: &Value, pol: &Policies) -> Result<Value> {
    let bytes = s(&v["message"]).as_bytes();
    let m = Message::parse(bytes)?;
    msgsig::verify_message(bytes, s(&v["signature"]), &m, NOW, Purpose::Current, &|d| {
        pol.get(d).cloned()
    })?;
    let mut limits = LayerLimits::default();
    if let Some(n) = v["limits"]["layers"].as_u64() {
        limits.layers = n as usize;
    }
    let layers = wrapped::ready(wrapped::verify_layers(
        &m,
        limits,
        |id| v["blobs"][id].as_str().map(|b| b.as_bytes().to_vec()),
        |d, _| {
            let confirmed = !v["notLogConfirmed"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(&d)));
            std::future::ready(pol.get(&d).cloned().map(|p| (p, confirmed)))
        },
    ));
    Ok(layers
        .iter()
        .map(|l| {
            json!({
                "id": l.id,
                "from": l.from,
                "result": l.result.map_or_else(|r| r, |p| p.as_str()),
                "logConfirmed": l.log_confirmed,
            })
        })
        .collect())
}

/// Runs a read-receipt vector: the author-side outcome of each answer
/// (`accepted` or why it is ignored, 01 §4.6.1).
pub fn run_read_receipt(v: &Value, pol: &Policies) -> Result<Value> {
    if v.get("me").is_some() {
        return run_mutual(v, pol);
    }
    let bytes = s(&v["message"]).as_bytes();
    let m = Message::parse(bytes)?;
    let verify = |r: &Value| verify_receipt(r, &pol["b.test"], Purpose::Current);
    let delivered = verify(&v["delivered"])?;
    if delivered.message != sha256_id(bytes) {
        return Err(Error::new(Code::Mismatch, "receipt for another message"));
    }
    let mut out = crate::read_receipt::Outbox::default();
    if m.read_receipt.is_some() {
        out.on_delivered(&delivered)?;
    }
    let mut got = Vec::new();
    for a in v["answers"].as_array().into_iter().flatten() {
        got.push(
            out.on_update(&verify(a)?)
                .map_or_else(|e| e, |()| "accepted"),
        );
    }
    Ok(json!(got))
}

/// Runs a mutual read-receipt vector (01 §4.6.2) from the view of `me`:
/// messages of the thread in order (their `readConsents` included), where
/// `me` agrees by hand to each message whose index is in `joins` right after
/// taking it, then each statement in `consents`, as from a receipts body of
/// the participant's own domain (`accepted`, `invalid` or
/// why it does not count), the audience of `me` for each message, and each
/// answer.
pub fn run_mutual(v: &Value, pol: &Policies) -> Result<Value> {
    use crate::read_receipt::{Mutual, verify_consent};
    let policy = |addr: &str| {
        pol.get(crate::model::domain_of(addr))
            .ok_or_else(|| Error::new(Code::NotFound, "no policy"))
    };
    let consent_policy = |c: &Value| policy(s(&c["participant"]));
    let msgs: Vec<(String, Message)> = v["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|b| Ok((sha256_id(s(b).as_bytes()), Message::parse(s(b).as_bytes())?)))
        .collect::<Result<_>>()?;
    let first = msgs
        .first()
        .ok_or_else(|| Error::new(Code::Schema, "no messages"))?;
    let mut view = Mutual::new(&first.1.thread, s(&v["me"]));
    let joins: Vec<u64> = v["joins"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .collect();
    for (i, (id, m)) in msgs.iter().enumerate() {
        view.on_message(id, m);
        for c in m.read_consents.iter().flatten() {
            let _ = view.on_consent(&verify_consent(c, consent_policy(c)?)?);
        }
        if joins.contains(&(i as u64)) {
            view.agree(id);
        }
    }
    let mut consents = Vec::new();
    for c in v["consents"].as_array().into_iter().flatten() {
        consents.push(match verify_consent(c, consent_policy(c)?) {
            Err(_) => "invalid",
            Ok(c) => view.on_body_consent(&c).map_or_else(|e| e, |()| "accepted"),
        });
    }
    let audience: Vec<Vec<String>> = msgs.iter().map(|(id, m)| view.audience(id, m)).collect();
    let mut answers = Vec::new();
    for a in v["answers"].as_array().into_iter().flatten() {
        let r = verify_receipt(a, policy(s(&a["rcpt"]))?, Purpose::Current)?;
        let (id, m) = msgs
            .iter()
            .find(|(id, _)| *id == r.message)
            .ok_or_else(|| Error::new(Code::NotFound, "answer for an unknown message"))?;
        answers.push(
            view.on_answer(id, m, &r)
                .map_or_else(|e| e, |()| "accepted"),
        );
    }
    Ok(json!({ "consents": consents, "audience": audience, "answers": answers }))
}

/// Verifies a hop request vector (`hop/request.json` form): signature, then digest.
pub fn verify_hop(req: &Value, now: i64, pol: &Policies) -> Result<String> {
    let mut headers = HeaderMap::new();
    for (k, val) in req["headers"].as_object().into_iter().flatten() {
        let name: axum::http::HeaderName = k
            .parse()
            .map_err(|_| Error::new(Code::Schema, "header name"))?;
        headers.insert(
            name,
            s(val)
                .parse()
                .map_err(|_| Error::new(Code::Schema, "header value"))?,
        );
    }
    let h = |n: &str| {
        headers
            .get(n)
            .and_then(|x| x.to_str().ok())
            .unwrap_or_default()
    };
    let sigs = hopsig::parse(h("signature-input"), h("signature"))?;
    let body = s(&req["body"]).as_bytes();
    let domain = hopsig::verify_request(
        s(&req["method"]),
        s(&req["targetUri"]),
        &headers,
        !body.is_empty(),
        &sigs,
        now,
        &|d| {
            pol.get(d)
                .cloned()
                .ok_or_else(|| Error::new(Code::UnknownKey, d.to_string()))
        },
        false,
    )?;
    hopsig::check_digest(Some(h("content-digest")), body)?;
    Ok(domain)
}

/// Checks the positive vectors in `files` (path → bytes).
pub fn check_positive(files: &HashMap<String, Vec<u8>>) -> Result<()> {
    let f = |p: &str| {
        files
            .get(p)
            .ok_or_else(|| Error::new(Code::NotFound, p.to_string()))
    };
    let txt = |p: &str| f(p).map(|b| String::from_utf8_lossy(b).into_owned());
    let mut ps = Vec::new();
    for d in ["a.test", "b.test", "c.test", "pq.test"] {
        let p = Policy::parse(f(&format!("policy/{d}.json"))?, d)?;
        if crate::keys::policy_payload(&p)? != txt(&format!("policy/{d}.payload.json"))? {
            return Err(Error::new(Code::Mismatch, format!("policy payload {d}")));
        }
        ps.push(p);
    }
    crate::keys::verify_endorsement(&ps[0].keys[1], &ps[0])?;
    let pol = policy_map(&ps);
    let get = |d: &str| pol.get(d).cloned();
    for (name, want) in [
        ("sorting", "sorting"),
        ("strings", "strings"),
        ("nested", "nested"),
    ] {
        let v: Value = serde_json::from_slice(f(&format!("jcs/{name}.input.json"))?)
            .map_err(|e| Error::new(Code::InvalidJson, e.to_string()))?;
        if jcs::canonicalize(&v)? != txt(&format!("jcs/{want}.output.json"))? {
            return Err(Error::new(Code::Mismatch, format!("jcs {name}")));
        }
    }
    let mb = f("message/message.json")?;
    let m = Message::parse(mb)?;
    if sha256_id(mb) != txt("message/message-id.txt")? {
        return Err(Error::new(Code::Mismatch, "message id"));
    }
    msgsig::verify_message(
        mb,
        &txt("message/omxp-signature.txt")?,
        &m,
        NOW,
        Purpose::Current,
        &get,
    )?;
    let hop: Value = serde_json::from_slice(f("hop/request.json")?)
        .map_err(|e| Error::new(Code::InvalidJson, e.to_string()))?;
    if verify_hop(&hop, NOW, &pol)? != "a.test" {
        return Err(Error::new(Code::Mismatch, "hop domain"));
    }
    let pmb = f("message/pq-message.json")?;
    let pm = Message::parse(pmb)?;
    let signers = msgsig::verify_message(
        pmb,
        &txt("message/pq-omxp-signature.txt")?,
        &pm,
        NOW,
        Purpose::Current,
        &get,
    )?;
    let phop: Value = serde_json::from_slice(f("hop/pq-request.json")?)
        .map_err(|e| Error::new(Code::InvalidJson, e.to_string()))?;
    if signers != ["pq.test"] || verify_hop(&phop, NOW, &pol)? != "pq.test" {
        return Err(Error::new(Code::Mismatch, "pq.test signer"));
    }
    let r: Value = serde_json::from_slice(f("receipt/receipt.json")?)
        .map_err(|e| Error::new(Code::InvalidJson, e.to_string()))?;
    verify_receipt(
        &r,
        &pol["b.test"],
        Purpose::Stored {
            at: parse_time(s(&r["at"]))?,
        },
    )?;
    let t = tunnel::parse(f("tunnel/message.eml")?)?;
    tunnel::verify(&t, &["bob@b.test".into()], NOW, &get)?;
    let addrs: Vec<String> = serde_json::from_slice(f("address/valid.json")?)
        .map_err(|e| Error::new(Code::InvalidJson, e.to_string()))?;
    addrs.iter().try_for_each(|a| check_address(a))?;
    for (path, bytes) in files.iter().filter(|(p, _)| p.starts_with("wrapped/")) {
        let v: Value = serde_json::from_slice(bytes)
            .map_err(|e| Error::new(Code::InvalidJson, e.to_string()))?;
        if run_wrapped(&v, &pol)? != v["expect"] {
            return Err(Error::new(Code::Mismatch, path.clone()));
        }
    }
    for (path, bytes) in files.iter().filter(|(p, _)| p.starts_with("read-receipt/")) {
        let v: Value = serde_json::from_slice(bytes)
            .map_err(|e| Error::new(Code::InvalidJson, e.to_string()))?;
        if run_read_receipt(&v, &pol)? != v["expect"] {
            return Err(Error::new(Code::Mismatch, path.clone()));
        }
    }
    let dl: Value = serde_json::from_slice(f("direct-path/candidates.json")?)
        .map_err(|e| Error::new(Code::InvalidJson, e.to_string()))?;
    if jcs::without(&dl, &["sig", "altSigs"])? != txt("direct-path/candidates.payload.json")?
        || direct::verify(&dl, &pol["a.test"], "b.test", &test_session(), NOW)? != test_candidates()
    {
        return Err(Error::new(Code::Mismatch, "direct-path candidates"));
    }

    let json = |p: &str| -> Result<Value> {
        serde_json::from_slice(f(p)?).map_err(|e| Error::new(Code::InvalidJson, e.to_string()))
    };
    let logs: LogList = typed(json("transparency/log-list.json")?)?;
    let tp = Policy::parse(f("transparency/a.test.policy.json")?, "a.test")?;
    check_policy(&tp, &logs, NOW)?;
    let entry = &tp.transparency[0].entry;
    if entry_bytes(entry)? != txt("transparency/entry.json")?
        || crate::b64u(&leaf_hash(entry_bytes(entry)?.as_bytes()))
            != txt("transparency/entry.leaf-hash.txt")?
    {
        return Err(Error::new(Code::Mismatch, "transparency entry"));
    }
    let c = json("transparency/consistency.json")?;
    let path: Vec<String> = typed(c["path"].clone())?;
    let second: TreeHead = typed(c["second"].clone())?;
    check_consistency(&typed(c["first"].clone())?, &second, &path, &logs, NOW)?;
    if tree_head_payload(&second)? != txt("transparency/tree-head.payload.json")? {
        return Err(Error::new(Code::Mismatch, "tree head payload"));
    }
    for (path, bytes) in files
        .iter()
        .filter(|(p, _)| p.starts_with("transparency/check-"))
    {
        let v: Value = serde_json::from_slice(bytes)
            .map_err(|e| Error::new(Code::InvalidJson, e.to_string()))?;
        run_negative(&v, &pol).map_err(|e| Error::new(Code::Mismatch, format!("{path}: {e:?}")))?;
    }
    crate::e2ee::vectors::check_positive(&|p| f(p).cloned(), &pol["a.test"])
}
