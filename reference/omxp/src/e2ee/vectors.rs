//! Deterministic E2EE test vectors (13 §15; TEST ONLY keys and a seeded
//! random generator) and their runner. Part of `gen-vectors`.

use super::record::{self, BackupRef, Mode, Pin, Seen, UserKeys, Verdict};
use super::server::{open_wraps, vrf_policy_key};
use super::{E2EE, Outer, Rand, RecoveryKey, TestRng, XWingKey};
use crate::keys::{KeyPair, Purpose, sign_policy};
use crate::model::{Envelope, KeyUse, Policy, SealedEnvelope, typed};
use crate::{Code, Context, Error, Result, b64u, b64u_decode, hex, msgsig, sha256_id};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Fixed clock of the vectors (as `crate::vectors::NOW`).
const NOW: i64 = crate::vectors::NOW;

type Files = Vec<(String, Vec<u8>)>;
pub(crate) type Negative = (&'static str, &'static str, Value, &'static str);

fn pretty(v: &Value) -> Vec<u8> {
    let mut s = serde_json::to_vec_pretty(v).expect("serializable");
    s.push(b'\n');
    s
}

fn seed(label: &str) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(format!("omxp-test-e2ee:{label}")).into()
}

fn hex_decode(h: &str) -> Result<Vec<u8>> {
    let bad = || Error::new(Code::Schema, "hex");
    if !h.len().is_multiple_of(2) {
        return Err(bad());
    }
    (0..h.len() / 2)
        .map(|i| {
            u8::from_str_radix(h.get(2 * i..2 * i + 2).ok_or_else(bad)?, 16).map_err(|_| bad())
        })
        .collect()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

/// `b.test` with a `vrf` key and `e2ee` (13 §4.1).
fn b_policy(b1: &KeyPair) -> Result<Policy> {
    let mut p: Policy = typed(json!({
        "omxp": 1, "domain": "b.test", "endpoint": "https://mx.b.test/omxp/v1", "stage": "coexist",
        "maxAge": 604800, "issued": "2026-12-01T00:00:00Z", "keys": [], "signatures": [],
        "extensions": [E2EE],
    }))?;
    p.keys = b1.policy_keys(&[KeyUse::Message, KeyUse::Hop]);
    p.keys.push(vrf_policy_key("vrf1", &seed("vrf")));
    sign_policy(&mut p, &[b1])?;
    Ok(p)
}

fn bob_key() -> XWingKey {
    XWingKey::from_seed("x1", seed("bob x1"))
}

fn account() -> KeyPair {
    KeyPair::from_seed("b.test", "account", seed("bob account"))
}

fn record(b1: &KeyPair, mode: Mode, epoch: u64, issued: i64, signed_by_account: bool) -> UserKeys {
    let k = bob_key();
    let mut r = UserKeys::new("bob@b.test", epoch, mode, issued, 30 * 86_400, &[&k]);
    if mode == Mode::Device {
        r.backup = Some(BackupRef {
            version: 1,
            hash: sha256_id(b"backup"),
        });
    }
    if signed_by_account {
        r.sign_account(&account());
    }
    r.sign_domain(&[b1]);
    r
}

/// Seals `inner` from alice@a.test to bob@b.test as an `e2ee-open` case.
fn sealed_case(a1: &KeyPair, inner: &crate::model::Message, label: &[u8]) -> Result<Value> {
    let mut rng = TestRng::new(label);
    let ib = inner.to_bytes();
    let from = inner.from.address.as_str();
    let isig = msgsig::sign_in(
        Context::SealedInner,
        &super::inner_payload(from, &sha256_id(&ib)),
        &[a1],
    );
    let (o, cek) = super::seal(
        &ib,
        &isig,
        from,
        inner.from.epoch,
        &inner.date,
        &mut Rand::Test(&mut rng),
    );
    let ob = o.to_bytes();
    let oid = sha256_id(&ob);
    let w = super::wrap_cek(
        "x1",
        &bob_key().public(),
        &cek,
        &oid,
        "bob@b.test",
        &mut Rand::Test(&mut rng),
    )?;
    let env = json!({
        "message": oid, "from": from, "rcpt": ["bob@b.test"], "messageSize": ob.len(), "blobs": [],
        "sealed": { "kind": "hpke", "wraps": { "bob@b.test": [w] } },
    });
    Ok(json!({
        "kind": "e2ee-open", "outer": String::from_utf8_lossy(&ob), "signature": msgsig::sign_in(Context::Sealed, &ob, &[a1]),
        "envelope": env, "rcpt": "bob@b.test", "keySeedHex_TEST_ONLY": hex(&bob_key().seed()), "kid": "x1",
    }))
}

/// Files under `e2ee/` and negative vectors.
pub(crate) fn generate(a1: &KeyPair, b1: &KeyPair) -> Result<(Files, Vec<Negative>)> {
    let mut out: Files = vec![];
    let mut put = |p: &str, b: Vec<u8>| out.push((format!("e2ee/{p}"), b));
    let mut rng = TestRng::new(b"omxp-test-e2ee");
    let pb = b_policy(b1)?;
    put(
        "b.test.policy.json",
        serde_json::to_vec(&pb).expect("serializable"),
    );
    let bob = bob_key();
    put(
        "keys.json",
        pretty(&json!({
            "warning": "TEST ONLY private keys. Never use them for real mail.",
            "xwing": { "address": "bob@b.test", "kid": bob.kid, "seedHex_TEST_ONLY": hex(&bob.seed()), "pub": bob.pub_b64() },
            "vrf": { "keyId": "b.test#vrf1", "seedHex_TEST_ONLY": hex(&seed("vrf")), "pub": b64u(&record::vrf_public(&seed("vrf"))) },
            "account": { "address": "bob@b.test", "seedHex_TEST_ONLY": hex(&seed("bob account")), "pub": account().pub_b64() },
        })),
    );

    // A device-mode record, its VRF label and log entry (13 §4.3, §4.4).
    let rec = record(b1, Mode::Device, 1, NOW - 3600, true);
    rec.verify(&pb, NOW)?;
    put(
        "user-keys.json",
        pretty(&serde_json::to_value(&rec).expect("serializable")),
    );
    put("user-keys.payload.json", rec.payload());
    let alpha = record::vrf_alpha("bob@b.test", 1);
    let (pi, beta) = record::vrf_prove_raw(&seed("vrf"), &alpha)?;
    put(
        "vrf.json",
        pretty(&json!({
            "alphaHex": hex(&alpha), "pi": b64u(&pi), "betaHex": hex(&beta),
            "label": b64u(&beta[..32]), "entry": rec.log_entry("vrf1", &beta[..32].try_into().expect("32")),
        })),
    );

    // A sealed message from alice@a.test to bob@b.test (13 §5).
    let inner: crate::model::Message = typed(json!({
        "omxp": 1, "class": "personal",
        "from": { "address": "alice@a.test", "epoch": 1 },
        "to": [{ "address": "bob@b.test" }],
        "subject": "Sealed", "date": crate::format_time(NOW - 60),
        "nonce": "sealedvector0001", "thread": "t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a5e",
        "body": [{ "type": "text/plain", "content": "Only Bob can read this." }],
    }))?;
    let ib = inner.to_bytes();
    let isig = msgsig::sign_in(
        Context::SealedInner,
        &super::inner_payload("alice@a.test", &sha256_id(&ib)),
        &[a1],
    );
    let (o, cek) = super::seal(
        &ib,
        &isig,
        "alice@a.test",
        Some(1),
        &inner.date,
        &mut Rand::Test(&mut rng),
    );
    let ob = o.to_bytes();
    let oid = sha256_id(&ob);
    let osig = msgsig::sign_in(Context::Sealed, &ob, &[a1]);
    let w = super::wrap_cek(
        "x1",
        &bob.public(),
        &cek,
        &oid,
        "bob@b.test",
        &mut Rand::Test(&mut rng),
    )?;
    let env = Envelope {
        message: oid.clone(),
        from: "alice@a.test".into(),
        rcpt: vec!["bob@b.test".into()],
        class: None,
        message_size: ob.len() as u64,
        blobs: vec![],
        evidence: None,
        tunnels: None,
        sealed: Some(SealedEnvelope {
            kind: "hpke".into(),
            wraps: Some(BTreeMap::from([("bob@b.test".into(), vec![w.clone()])])),
        }),
    };
    put("inner.json", ib.clone());
    put("inner-signature.txt", isig.clone().into_bytes());
    put("outer.json", ob.clone());
    put("outer-signature.txt", osig.clone().into_bytes());
    put(
        "envelope.json",
        pretty(&serde_json::to_value(&env).expect("serializable")),
    );
    put(
        "sealed.json",
        pretty(&json!({
            "outerId": oid, "cekHex_TEST_ONLY": hex(&cek),
            "wrapInfoHex": hex(&super::wrap_info(&oid, "bob@b.test")),
            "aadHex": hex(&o.aad()),
            "plaintextLength": super::frame(&isig, &ib).len(),
        })),
    );

    // A blob (RFC 8188 aes128gcm, 13 §5.4) and a key backup (13 §9.2).
    let ikm: [u8; 16] = rng.bytes();
    let salt: [u8; 16] = rng.bytes();
    let data = b"Holiday photo, encrypted.".to_vec();
    let enc = super::blob_encrypt(&data, &ikm, &salt);
    put(
        "blob.json",
        pretty(&json!({
            "plaintext": String::from_utf8_lossy(&data), "key": b64u(&ikm), "saltHex": hex(&salt),
            "encoded": b64u(&enc), "id": sha256_id(&enc),
        })),
    );
    let rk = RecoveryKey(rng.bytes());
    let backup = super::seal_backup(
        &rk,
        "bob@b.test",
        1,
        1,
        &crate::format_time(NOW),
        &json!({ "keys": [{ "kid": "x1", "seed": b64u(&bob.seed()) }] }),
        &mut Rand::Test(&mut rng),
    )?;
    put("recovery-key.txt", rk.display().into_bytes());
    put(
        "key-backup.json",
        serde_json::to_vec(&backup).expect("serializable"),
    );

    // Negatives.
    let open_case = |outer: &[u8], env: &Envelope, rcpt: &str| {
        json!({
            "kind": "e2ee-open", "outer": String::from_utf8_lossy(outer), "signature": osig,
            "envelope": env, "rcpt": rcpt, "keySeedHex_TEST_ONLY": hex(&bob.seed()), "kid": "x1",
        })
    };
    let mut moved = env.clone();
    let wraps = moved
        .sealed
        .as_mut()
        .and_then(|s| s.wraps.as_mut())
        .expect("wraps");
    wraps.insert("carol@b.test".into(), wraps["bob@b.test"].clone());
    let mut short = env.clone();
    let mut tampered_w = w.clone();
    tampered_w.enc = b64u(&b64u_decode(&w.enc)?[1088..]);
    short
        .sealed
        .as_mut()
        .and_then(|s| s.wraps.as_mut())
        .expect("wraps")
        .insert("bob@b.test".into(), vec![tampered_w]);
    let mut t = o.clone();
    let mut ct = b64u_decode(&t.ct)?;
    ct[100] ^= 1;
    t.ct = b64u(&ct);
    let tb = t.to_bytes();
    let mut tenv = env.clone();
    tenv.message = sha256_id(&tb);
    tenv.message_size = tb.len() as u64;
    let tsig = msgsig::sign_in(Context::Sealed, &tb, &[a1]);
    let mut tampered = open_case(&tb, &tenv, "bob@b.test");
    tampered["signature"] = tsig.into();
    let continuity_case = |pin: &UserKeys, fresh: &UserKeys| {
        json!({
            "kind": "e2ee-continuity", "policy": String::from_utf8_lossy(&serde_json::to_vec(&pb).expect("ser")),
            "pinned": pin, "fresh": fresh, "pinnedLogConfirmed": true, "freshLogConfirmed": true,
        })
    };
    let account2 = KeyPair::from_seed("b.test", "account", seed("bob account 2"));
    let rotated = |mode: Mode| {
        let mut r = record(b1, mode, 1, NOW - 60, false);
        r.rotate_account(&account(), &account2);
        r.sign_domain(&[b1]);
        r
    };
    let own_downgrade = record(b1, Mode::Server, 1, NOW - 60, true);
    for (name, description, fresh) in [
        (
            "reissue",
            "The same keys reissued with a later issued",
            record(b1, Mode::Device, 1, NOW - 60, true),
        ),
        (
            "account-rotation",
            "A new account key endorsed by the pinned one",
            rotated(Mode::Device),
        ),
        (
            "owner-downgrade",
            "A server-mode record signed by the pinned account key (the owner's own switch)",
            own_downgrade.clone(),
        ),
    ] {
        let mut v = continuity_case(&rec, &fresh);
        v["description"] = description.into();
        v["expect"] = "ok".into();
        run_negative(&v, &pb)?;
        put(&format!("check-continuity-{name}.json"), pretty(&v));
    }
    // The devices did not re-sign: `404` one day after the pinned record
    // expired is inside the 30-day grace period (13 §4.6).
    let expired_at = |days: i64| {
        crate::format_time(crate::parse_time(&rec.expires).expect("time") + days * 86_400)
    };
    let mut grace = continuity_case(&rec, &rec);
    grace["fresh"] = Value::Null;
    grace["at"] = expired_at(1).into();
    grace["description"] = "Pinned device-mode record expired a day ago and the directory answers 404: seal to it in the grace period".into();
    grace["expect"] = "seal-pinned".into();
    run_negative(&grace, &pb)?;
    put("check-continuity-grace.json", pretty(&grace));
    let mut grace_ended = grace.clone();
    grace_ended["at"] = expired_at(31).into();
    // After the owner's downgrade the server reissues alone (13 §4.6).
    let mut v = continuity_case(
        &own_downgrade,
        &record(b1, Mode::Server, 1, NOW - 30, false),
    );
    v["description"] = "Pin from the owner's server-mode record (no account key kept), server reissue without accountSig".into();
    v["expect"] = "ok".into();
    run_negative(&v, &pb)?;
    put("check-continuity-server-reissue.json", pretty(&v));
    let downgrade = record(b1, Mode::Server, 1, NOW - 60, false);
    let next_epoch = record(b1, Mode::Device, 2, NOW - 60, true);
    let older = record(b1, Mode::Device, 1, NOW - 7200, true);
    let verification: crate::model::Message = typed(json!({
        "omxp": 1, "class": "verification", "auto": "generated",
        "from": { "address": "alice@a.test", "epoch": 1 },
        "to": [{ "address": "bob@b.test" }],
        "subject": "Your sign-in code", "date": crate::format_time(NOW - 60),
        "nonce": "sealedvector0002", "thread": "t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a5f",
        "body": [{ "type": "text/plain", "content": "Your code: 482913" }],
        "verification": { "kind": "otp", "origin": "login.a.test", "code": "482913", "purpose": "login",
                          "expiresAt": crate::format_time(NOW + 240) },
    }))?;
    let negatives: Vec<Negative> = vec![
        (
            "e2ee-sealed-verification",
            "A sealed inner message of class verification: the domain signed it without seeing the class",
            sealed_case(a1, &verification, b"omxp-test-e2ee-verification")?,
            "sealed-mismatch",
        ),
        (
            "e2ee-wrong-recipient",
            "Bob's wrap copied to carol@b.test: HPKE info binds the recipient",
            open_case(&ob, &moved, "carol@b.test"),
            "sealed-mismatch",
        ),
        (
            "e2ee-pq-part-removed",
            "X-Wing enc cut to its X25519 part (32 bytes)",
            open_case(&ob, &short, "bob@b.test"),
            "sealed-invalid",
        ),
        (
            "e2ee-tampered-ciphertext",
            "One bit of ct flipped (outer re-signed): AES-GCM fails",
            tampered,
            "sealed-mismatch",
        ),
        (
            "e2ee-mode-downgrade",
            "Pinned device-mode record, fresh server-mode record without accountSig",
            continuity_case(&rec, &downgrade),
            "key-change",
        ),
        (
            "e2ee-mode-downgrade-endorsed",
            "Pinned device-mode record, fresh server-mode record under a new account key endorsed by the pinned one (rule 2)",
            continuity_case(&rec, &rotated(Mode::Server)),
            "key-change",
        ),
        (
            "e2ee-epoch-change",
            "Pinned record at epoch 1, fresh record at epoch 2",
            continuity_case(&rec, &next_epoch),
            "key-change",
        ),
        (
            "e2ee-grace-ended",
            "Pinned device-mode record expired 31 days ago and the directory answers 404: the grace period is over",
            grace_ended,
            "key-change",
        ),
        (
            "e2ee-older-record",
            "Fresh record issued before the pinned one (replay)",
            continuity_case(&rec, &older),
            "key-change",
        ),
    ];
    Ok((out, negatives))
}

/// Runs an `e2ee-*` negative vector; `a.test` is the author's policy.
pub fn run_negative(v: &Value, author: &Policy) -> Result<()> {
    match s(&v["kind"]) {
        "e2ee-open" => {
            let ob = s(&v["outer"]).as_bytes();
            let o = Outer::parse(ob)?;
            msgsig::verify_domain(
                Context::Sealed,
                ob,
                s(&v["signature"]),
                author,
                Purpose::Current,
            )?;
            let env: Envelope = typed(v["envelope"].clone())?;
            if env.message != sha256_id(ob) {
                return Err(Error::new(Code::MessageIdMismatch, "envelope message"));
            }
            let seed: [u8; 32] = hex_decode(s(&v["keySeedHex_TEST_ONLY"]))?
                .try_into()
                .map_err(|_| Error::new(Code::Schema, "seed"))?;
            let key = XWingKey::from_seed(s(&v["kid"]), seed);
            let rcpt = s(&v["rcpt"]);
            let wraps = env
                .sealed
                .as_ref()
                .and_then(|x| x.wraps.as_ref())
                .and_then(|w| w.get(rcpt))
                .ok_or_else(|| Error::new(Code::SealedMismatch, "no wrap"))?;
            let cek = open_wraps(wraps, &[key], &env.message, rcpt)?;
            let (sig, inner) = super::open(&o, &cek)?;
            super::verify_inner(&o, &sig, &inner, author, &env.blobs, Purpose::Current).map(|_| ())
        }
        "e2ee-continuity" => {
            let p = Policy::parse(s(&v["policy"]).as_bytes(), "b.test")?;
            let pinned = UserKeys::parse(&v["pinned"])?;
            pinned.verify(&p, NOW)?;
            let flag = |k: &str| v[k].as_bool().unwrap_or(false);
            let pin = Pin::of(&pinned, flag("pinnedLogConfirmed"), NOW)?;
            // `fresh: null` is a `404` from the directory at `at` (13 §4.6).
            let at = match v["at"].as_str() {
                Some(t) => crate::parse_time(t)?,
                None => NOW,
            };
            let fresh = match &v["fresh"] {
                Value::Null => None,
                f => Some(UserKeys::parse(f)?),
            };
            let seen = match &fresh {
                Some(f) => {
                    f.verify(&p, at)?;
                    Seen::Record(f, flag("freshLogConfirmed"))
                }
                None => Seen::NoKeys,
            };
            // `expect` names the verdict: `ok` seals to the fresh record,
            // `seal-pinned` to the pinned one (grace); plaintext never passes.
            let got = match record::check(Some(&pin), seen, at) {
                Verdict::Unconfirmed(m) => return Err(Error::new(Code::KeyChange, m)),
                Verdict::Seal { .. } => "ok",
                Verdict::Grace => "seal-pinned",
                Verdict::Plain => "plain",
            };
            if got == s(&v["expect"]) {
                Ok(())
            } else {
                Err(Error::new(Code::Mismatch, format!("verdict {got}")))
            }
        }
        k => Err(Error::new(Code::Schema, format!("unknown vector kind {k}"))),
    }
}

/// Verifies the positive `e2ee/` vectors.
pub fn check_positive(f: &dyn Fn(&str) -> Result<Vec<u8>>, author: &Policy) -> Result<()> {
    let json = |p: &str| -> Result<Value> {
        serde_json::from_slice(&f(p)?).map_err(|e| Error::new(Code::InvalidJson, e.to_string()))
    };
    let txt = |p: &str| f(p).map(|b| String::from_utf8_lossy(&b).into_owned());
    let pb = Policy::parse(&f("e2ee/b.test.policy.json")?, "b.test")?;
    let rec = UserKeys::parse(&json("e2ee/user-keys.json")?)?;
    rec.verify(&pb, NOW)?;
    if rec.payload() != f("e2ee/user-keys.payload.json")? {
        return Err(Error::new(Code::Mismatch, "user-keys payload"));
    }
    let vrf = json("e2ee/vrf.json")?;
    let label = record::verify_label(&pb, "vrf1", &b64u_decode(s(&vrf["pi"]))?, "bob@b.test", 1)?;
    if vrf["entry"] != rec.log_entry("vrf1", &label) {
        return Err(Error::new(Code::Mismatch, "vrf label"));
    }
    let keys = json("e2ee/keys.json")?;
    let seed: [u8; 32] = hex_decode(s(&keys["xwing"]["seedHex_TEST_ONLY"]))?
        .try_into()
        .map_err(|_| Error::new(Code::Schema, "seed"))?;
    let case = json!({
        "kind": "e2ee-open", "outer": txt("e2ee/outer.json")?, "signature": txt("e2ee/outer-signature.txt")?,
        "envelope": json("e2ee/envelope.json")?, "rcpt": "bob@b.test",
        "keySeedHex_TEST_ONLY": hex(&seed), "kid": "x1",
    });
    run_negative(&case, author)?;
    let blob = json("e2ee/blob.json")?;
    let ikm: [u8; 16] = b64u_decode(s(&blob["key"]))?
        .try_into()
        .map_err(|_| Error::new(Code::Schema, "key"))?;
    if super::blob_decrypt(&b64u_decode(s(&blob["encoded"]))?, &ikm)?
        != s(&blob["plaintext"]).as_bytes()
    {
        return Err(Error::new(Code::Mismatch, "blob"));
    }
    for name in [
        "reissue",
        "account-rotation",
        "owner-downgrade",
        "server-reissue",
        "grace",
    ] {
        let v = json(&format!("e2ee/check-continuity-{name}.json"))?;
        run_negative(&v, author)
            .map_err(|e| Error::new(Code::Mismatch, format!("{name}: {e:?}")))?;
    }
    let rk = RecoveryKey::parse(&txt("e2ee/recovery-key.txt")?)?;
    super::open_backup(&rk, &f("e2ee/key-backup.json")?, None, None)?;
    Ok(())
}
