//! End-to-end encryption (13): primitives against RFC vectors, sealing and
//! its negatives, backups, continuity, the directory gate, server mode,
//! device mode and the receiving rules.

use crate::transparency::{prove, two_logs};
use omxp::client::Outgoing;
use omxp::e2ee::device::Device;
use omxp::e2ee::record::{self, Mode, Pin, Seen, UserKeys, Verdict};
use omxp::e2ee::{self, Rand, RecoveryKey, TestRng, XWingKey};
use omxp::model::SealedEnvelope;
use omxp::testing::{Net, Node, message};
use omxp::transparency::MemoryLog;
use omxp::{Code, b64u, b64u_decode, hex, msgsig, now, sha256_id};
use std::collections::BTreeMap;
use std::sync::Arc;

#[test]
fn vrf_matches_rfc9381_example_16() {
    let sk: [u8; 32] =
        hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk = record::vrf_public(&sk);
    assert_eq!(
        hex(&pk),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    let (pi, beta) = record::vrf_prove_raw(&sk, b"").unwrap();
    assert_eq!(
        hex(&pi),
        "8657106690b5526245a92b003bb079ccd1a92130477671f6fc01ad16f26f723f26f8a57ccaed74ee1b190bed1f479d9727d2d0f9b005a6e456a35d4fb0daab1268a1b0db10836d9826a528ca76567805"
    );
    assert_eq!(
        hex(&beta),
        "90cf1df3b703cce59e2a35b925d411164068269d7b2d29f3301c03dd757876ff66b71dda49d2de59d03450451af026798e8f81cd2e333de5cdf4f3e140fdd8ae"
    );
    assert_eq!(record::vrf_verify_raw(&pk, b"", &pi).unwrap(), beta);
    let mut bad = pi.clone();
    bad[40] ^= 1;
    assert!(record::vrf_verify_raw(&pk, b"", &bad).is_err());
}

#[test]
fn blobs_match_rfc8188_example() {
    let ikm: [u8; 16] = b64u_decode("yqdlZ-tYemfogSmv7Ws5PQ")
        .unwrap()
        .try_into()
        .unwrap();
    let enc =
        b64u_decode("I1BsxtFttlv3u_Oo94xnmwAAEAAA-NAVub2qFgBEuQKRapoZu-IxkIva3MEB1PD-ly8Thjg")
            .unwrap();
    assert_eq!(e2ee::blob_decrypt(&enc, &ikm).unwrap(), b"I am the walrus");
    let mut t = enc.clone();
    *t.last_mut().unwrap() ^= 1;
    assert!(e2ee::blob_decrypt(&t, &ikm).is_err());

    // Own blobs: round trip over several records, keyed IDs differ.
    let data = vec![7u8; 200_000];
    let a = e2ee::seal_blob(&data, &mut Rand::Os);
    let b = e2ee::seal_blob(&data, &mut Rand::Os);
    assert_ne!(sha256_id(&a.bytes), sha256_id(&b.bytes));
    assert_eq!(e2ee::open_blob(&a.bytes, &a.key).unwrap(), data);
    assert!(e2ee::open_blob(&a.bytes, &b.key).is_err());
}

fn hex_decode<const N: usize>(s: &str) -> [u8; N] {
    (0..N)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

#[test]
fn seal_and_open_with_negatives() {
    let mut rng = TestRng::new(b"seal");
    let bob = XWingKey::from_seed("x1", [1; 32]);
    let eve = XWingKey::from_seed("x1", [2; 32]);
    let inner = message("alice@a.test", "bob@b.test", now()).to_bytes();
    let (o, cek) = e2ee::seal(
        &inner,
        "s1=:AA:;kid=\"a.test#k1\"",
        "alice@a.test",
        Some(1),
        "2026-12-19T10:00:00Z",
        &mut Rand::Test(&mut rng),
    );
    let id = sha256_id(&o.to_bytes());
    let w = e2ee::wrap_cek(
        "x1",
        &bob.public(),
        &cek,
        &id,
        "bob@b.test",
        &mut Rand::Test(&mut rng),
    )
    .unwrap();
    assert_eq!(b64u_decode(&w.enc).unwrap().len(), e2ee::XWING_ENC_LEN);
    let k = e2ee::unwrap_cek(&bob, &w, &id, "bob@b.test").unwrap();
    let (_, msg) = e2ee::open(&o, &k).unwrap();
    assert_eq!(msg, inner);

    // Wrong recipient key, another recipient, another message.
    assert!(e2ee::unwrap_cek(&eve, &w, &id, "bob@b.test").is_err());
    assert!(e2ee::unwrap_cek(&bob, &w, &id, "carol@b.test").is_err());
    assert!(e2ee::unwrap_cek(&bob, &w, &sha256_id(b"x"), "bob@b.test").is_err());
    // PQ part removed: an X25519-only encapsulation is no X-Wing ciphertext.
    let mut short = w.clone();
    short.enc = b64u(&b64u_decode(&w.enc).unwrap()[1088..]);
    assert!(e2ee::unwrap_cek(&bob, &short, &id, "bob@b.test").is_err());
    // ML-KEM part altered: decapsulation yields another key.
    let mut flipped = w.clone();
    let mut enc = b64u_decode(&w.enc).unwrap();
    enc[5] ^= 1;
    flipped.enc = b64u(&enc);
    assert!(e2ee::unwrap_cek(&bob, &flipped, &id, "bob@b.test").is_err());
    // Tampered ciphertext and outer fields (aad).
    let mut t = o.clone();
    let mut ct = b64u_decode(&t.ct).unwrap();
    ct[0] ^= 1;
    t.ct = b64u(&ct);
    assert!(e2ee::open(&t, &k).is_err());
    let mut t = o.clone();
    t.from_epoch = Some(2);
    assert!(e2ee::open(&t, &k).is_err());
    // Padding: at least 1024 bytes, Padmé sizes.
    assert_eq!(e2ee::padme(1000), 1024);
    assert!(b64u_decode(&o.ct).unwrap().len() >= e2ee::MIN_PADDED + 16);
    let mut framed = e2ee::frame("sig", b"msg");
    *framed.last_mut().unwrap() = 1;
    assert!(e2ee::unframe(&framed).is_err());
}

#[test]
fn recovery_key_and_backup() {
    let rk = RecoveryKey::generate();
    let shown = rk.display();
    assert_eq!(RecoveryKey::parse(&shown.to_lowercase()).unwrap().0, rk.0);
    // O, I and L typed for 0 and 1, also in the check characters.
    let sloppy = shown.replace('0', "O").replace('1', "l").to_lowercase();
    assert_eq!(RecoveryKey::parse(&sloppy).unwrap().0, rk.0);
    let mut typo = shown.clone().into_bytes();
    typo[0] = if typo[0] == b'A' { b'B' } else { b'A' };
    assert!(RecoveryKey::parse(std::str::from_utf8(&typo).unwrap()).is_err());

    let mut d = Device::new("bob@b.test", 1);
    d.contacts.insert("alice@a.test".into());
    let (v1, r1) = d.backup(&rk, now()).unwrap();
    let (v2, r2) = d.backup(&rk, now()).unwrap();
    let restored = Device::restore(&rk, &v2, &r2).unwrap();
    assert_eq!(restored.keys[0].public(), d.keys[0].public());
    assert_eq!(restored.account().pub_b64(), d.account().pub_b64());
    assert!(restored.contacts.contains("alice@a.test"));
    // A server serving the older backup than the record names is caught.
    assert_eq!(
        Device::restore(&rk, &v1, &r2).unwrap_err().code,
        Code::KeyChange
    );
    assert!(Device::restore(&rk, &v1, &r1).is_ok());
    assert!(e2ee::open_backup(&rk, &v1, Some(2), None).is_err());
    assert!(Device::restore(&RecoveryKey::generate(), &v2, &r2).is_err());
}

fn signed_record(
    mode: Mode,
    account: Option<&omxp::keys::KeyPair>,
    issued: i64,
    epoch: u64,
) -> UserKeys {
    let k = XWingKey::from_seed("x1", [3; 32]);
    let mut r = UserKeys::new("bob@b.test", epoch, mode, issued, 86_400, &[&k]);
    if mode == Mode::Device {
        r.backup = Some(record::BackupRef {
            version: 1,
            hash: sha256_id(b"b"),
        });
    }
    if let Some(a) = account {
        r.sign_account(a);
    }
    r.sign_domain(&[&omxp::keys::KeyPair::insecure_test_key("b.test", "k1")]);
    r
}

#[test]
fn continuity_rules() {
    let t = now();
    let acc = omxp::keys::KeyPair::insecure_test_key("b.test", "acc");
    let dev = signed_record(Mode::Device, Some(&acc), t - 10, 1);
    let pin = Pin::of(&dev, true, t).unwrap();
    // Unconfirmed records set no pin; confirmed ones do.
    assert!(matches!(
        record::check(None, Seen::Record(&dev, false), t),
        Verdict::Seal {
            pin: None,
            strict: false
        }
    ));
    assert!(matches!(
        record::check(None, Seen::Record(&dev, true), t),
        Verdict::Seal {
            pin: Some(_),
            strict: true
        }
    ));
    // Mode downgrade by the server (no account signature).
    let srv = signed_record(Mode::Server, None, t, 1);
    assert!(matches!(
        record::check(Some(&pin), Seen::Record(&srv, true), t),
        Verdict::Unconfirmed(_)
    ));
    // The owner's own switch to server mode passes.
    let own = signed_record(Mode::Server, Some(&acc), t, 1);
    assert!(matches!(
        record::check(Some(&pin), Seen::Record(&own, true), t),
        Verdict::Seal { .. }
    ));
    // Keys must stay; no silent downgrade to plaintext.
    for seen in [Seen::NoKeys, Seen::Dropped] {
        assert!(matches!(
            record::check(Some(&pin), seen, t),
            Verdict::Unconfirmed(_)
        ));
    }
    // Epoch change and replay of an older record.
    let next = signed_record(Mode::Device, Some(&acc), t, 2);
    assert!(matches!(
        record::check(Some(&pin), Seen::Record(&next, true), t),
        Verdict::Unconfirmed(_)
    ));
    let older = signed_record(Mode::Device, Some(&acc), t - 20, 1);
    assert!(matches!(
        record::check(Some(&pin), Seen::Record(&older, true), t),
        Verdict::Unconfirmed(_)
    ));
    // Log confirmation cannot be dropped.
    let later = signed_record(Mode::Device, Some(&acc), t, 1);
    assert!(matches!(
        record::check(Some(&pin), Seen::Record(&later, false), t),
        Verdict::Unconfirmed(_)
    ));
    // A pin that expired lets the address start over.
    assert_eq!(
        record::check(Some(&pin), Seen::NoKeys, t + record::PIN_LIFETIME + 1),
        Verdict::Plain
    );
    // Same `issued`, other content: a replaced record.
    let mut swapped = signed_record(Mode::Device, Some(&acc), t - 10, 1);
    swapped.keys[0].kid = "x2".into();
    swapped.sign_account(&acc);
    swapped.sign_domain(&[&omxp::keys::KeyPair::insecure_test_key("b.test", "k1")]);
    assert!(matches!(
        record::check(Some(&pin), Seen::Record(&swapped, true), t),
        Verdict::Unconfirmed(_)
    ));
}

#[test]
fn grace_period_and_new_owner() {
    let t = now();
    let acc = omxp::keys::KeyPair::insecure_test_key("b.test", "acc");
    let dev = signed_record(Mode::Device, Some(&acc), t - 10, 1);
    let pin = Pin::of(&dev, true, t).unwrap();
    let exp = pin.expires;
    // `404` before `expires`: withheld, no grace.
    assert!(matches!(
        record::check(Some(&pin), Seen::NoKeys, exp - 1),
        Verdict::Unconfirmed(_)
    ));
    // After `expires`: 30 days of sealing to the pinned record.
    for at in [exp + 1, exp + record::GRACE] {
        assert_eq!(record::check(Some(&pin), Seen::NoKeys, at), Verdict::Grace);
    }
    assert!(matches!(
        record::check(Some(&pin), Seen::NoKeys, exp + record::GRACE + 1),
        Verdict::Unconfirmed(_)
    ));
    // No grace for a dropped `e2ee`, nor for a pin without a record.
    assert!(matches!(
        record::check(Some(&pin), Seen::Dropped, exp + 1),
        Verdict::Unconfirmed(_)
    ));
    let from_msg = Pin::from_account(1, &dev.account.as_ref().unwrap().pub_, t - 86_400);
    assert!(matches!(
        record::check(Some(&from_msg), Seen::NoKeys, t),
        Verdict::Unconfirmed(_)
    ));
    // A higher epoch is never taken silently, however old the pin, in both
    // modes; without any pin it is a new correspondent.
    let next = signed_record(Mode::Server, None, t, 2);
    let srv_pin = Pin::of(&signed_record(Mode::Server, None, t - 10, 1), true, t).unwrap();
    let years = t + 3 * record::PIN_LIFETIME;
    let next_later = signed_record(Mode::Server, None, years, 2);
    for p in [&pin, &srv_pin] {
        assert!(matches!(
            record::check(Some(p), Seen::Record(&next, true), t),
            Verdict::Unconfirmed(_)
        ));
        assert!(matches!(
            record::check(Some(p), Seen::Record(&next_later, true), years),
            Verdict::Unconfirmed(_)
        ));
    }
    assert!(matches!(
        record::check(None, Seen::Record(&next, true), t),
        Verdict::Seal { pin: Some(_), .. }
    ));
    // An expired pin still remembers its epoch: a lower one is never used.
    let mut old_pin = Pin::of(&next, true, t).unwrap();
    old_pin.seen = t - 2 * record::PIN_LIFETIME;
    assert!(matches!(
        record::check(Some(&old_pin), Seen::Record(&dev, true), t),
        Verdict::Unconfirmed(_)
    ));
    // After confirming epoch 2, epochs 1 and 3 stay unconfirmed and epoch 2
    // starts with trust on first use; a `404` for it is plaintext.
    let confirmed = Pin::confirmed_epoch(2, t);
    let third = signed_record(Mode::Server, None, t, 3);
    for r in [&dev, &third] {
        assert!(matches!(
            record::check(Some(&confirmed), Seen::Record(r, true), t),
            Verdict::Unconfirmed(_)
        ));
    }
    assert!(matches!(
        record::check(Some(&confirmed), Seen::Record(&next, false), t),
        Verdict::Seal { pin: None, .. }
    ));
    assert!(matches!(
        record::check(Some(&confirmed), Seen::Record(&next, true), t),
        Verdict::Seal { pin: Some(_), .. }
    ));
    assert_eq!(
        record::check(Some(&confirmed), Seen::NoKeys, t),
        Verdict::Plain
    );
}

#[test]
fn records_list_one_mls_client() {
    let t = now();
    let mut r = signed_record(Mode::Server, None, t, 1);
    let c = |id: &str| record::MlsClient {
        id: id.into(),
        alg: omxp::model::Alg::Ed25519,
        pub_: omxp::keys::KeyPair::insecure_test_key("b.test", id).pub_b64(),
    };
    r.clients = Some(vec![c("c1")]);
    r.validate().unwrap();
    for bad in [vec![], vec![c("c1"), c("c2")]] {
        r.clients = Some(bad);
        assert!(r.validate().is_err(), "devices are not listed one by one");
    }
    // A device-mode mailbox or list: managers, but no client of its own.
    let acc = omxp::keys::KeyPair::insecure_test_key("b.test", "acc");
    let mut mb = signed_record(Mode::Device, Some(&acc), t, 1);
    mb.managers = Some(vec![record::Manager {
        address: "mod@b.test".into(),
        client: "c1".into(),
        pub_: c("m").pub_,
    }]);
    mb.validate().unwrap();
    mb.clients = Some(vec![c("c1")]);
    assert!(mb.validate().is_err(), "no emulated client for a mailbox");
    r.clients = None;
    r.managers = mb.managers.clone();
    assert!(r.validate().is_err(), "managers only in device mode");
}

#[test]
fn continuity_account_rotation_and_downgrade() {
    let t = now();
    let k1 = omxp::keys::KeyPair::insecure_test_key("b.test", "k1");
    let acc = omxp::keys::KeyPair::insecure_test_key("b.test", "acc");
    let acc2 = omxp::keys::KeyPair::insecure_test_key("b.test", "acc2");
    let evil = omxp::keys::KeyPair::insecure_test_key("b.test", "evil");
    let pin = Pin::of(&signed_record(Mode::Device, Some(&acc), t - 10, 1), true, t).unwrap();
    let rotated = |old: &omxp::keys::KeyPair, mode: Mode| {
        let mut r = signed_record(mode, None, t, 1);
        r.rotate_account(old, &acc2);
        r.sign_domain(&[&k1]);
        r
    };
    // Endorsed by the pinned account key: accepted, the pin moves on.
    let r = rotated(&acc, Mode::Device);
    let Verdict::Seal { pin: Some(p2), .. } = record::check(Some(&pin), Seen::Record(&r, true), t)
    else {
        panic!("endorsed rotation")
    };
    assert_eq!(p2.account, Some(acc2.pub_b64()));
    // Endorsed by another key: refused.
    let r = rotated(&evil, Mode::Device);
    assert!(matches!(
        record::check(Some(&pin), Seen::Record(&r, true), t),
        Verdict::Unconfirmed(_)
    ));
    // A new endorsed account key cannot switch strictly private off (rule 2).
    let r = rotated(&acc, Mode::Server);
    assert!(matches!(
        record::check(Some(&pin), Seen::Record(&r, true), t),
        Verdict::Unconfirmed(_)
    ));
    // The owner's downgrade clears the account key from the pin, so the
    // server's own reissue later passes, and a `device` record is a higher
    // mode again.
    let own = signed_record(Mode::Server, Some(&acc), t, 1);
    let Verdict::Seal { pin: Some(sp), .. } =
        record::check(Some(&pin), Seen::Record(&own, true), t)
    else {
        panic!("downgrade")
    };
    assert_eq!(sp.account, None);
    let reissue = signed_record(Mode::Server, None, t + 1, 1);
    assert!(matches!(
        record::check(Some(&sp), Seen::Record(&reissue, true), t + 1),
        Verdict::Seal { .. }
    ));
    let up = signed_record(Mode::Device, Some(&acc2), t + 2, 1);
    assert!(matches!(
        record::check(Some(&sp), Seen::Record(&up, true), t + 2),
        Verdict::Seal { strict: true, .. }
    ));
    // A server-mode pin holds 35 days past the record's `expires`.
    let edge = sp.expires + record::MAX_LIFETIME;
    assert!(matches!(
        record::check(Some(&sp), Seen::NoKeys, edge),
        Verdict::Unconfirmed(_)
    ));
    assert_eq!(
        record::check(Some(&sp), Seen::NoKeys, edge + 1),
        Verdict::Plain
    );
}

fn stored_inner(n: &Node, user: &str) -> Vec<omxp::model::Message> {
    n.server
        .mailbox(user)
        .iter()
        .filter_map(|s| s.sealed.as_ref()?.inner.as_ref())
        .map(|(b, _)| omxp::model::Message::parse(b).unwrap())
        .collect()
}

#[tokio::test]
async fn first_contact_then_sealed_in_server_mode() {
    let net = Net::new();
    let a = net.e2ee_node("a.test").await;
    let b = net.e2ee_node("b.test").await;

    // Bob does not know Alice: no keys, so plaintext (into his request box).
    let (_, ds) = a
        .server
        .send(message("alice@a.test", "bob@b.test", now()))
        .await
        .unwrap();
    assert_eq!(ds.len(), 1);
    let s = &b.server.mailbox("bob@b.test")[0];
    assert!(s.sealed.is_none());
    assert_eq!(
        omxp::model::Message::parse(&s.bytes).unwrap().from.epoch,
        Some(1)
    );

    // Bob answers: Alice wrote to him, so her domain gives his server her keys.
    b.server
        .send(message("bob@b.test", "alice@a.test", now()))
        .await
        .unwrap();
    let s = &a.server.mailbox("alice@a.test")[0];
    assert!(s.sealed.is_some(), "reply is sealed");
    let inner = stored_inner(&a, "alice@a.test");
    assert_eq!(inner[0].from.address, "bob@b.test");

    // And now Alice's mail to Bob is sealed too, with an attachment blob.
    let mut m = message("alice@a.test", "bob@b.test", now());
    let blob = b"attachment".to_vec();
    m.attachments = Some(vec![omxp::model::Attachment {
        blob: sha256_id(&blob),
        size: blob.len() as u64,
        type_: "text/plain".into(),
        name: Some("a.txt".into()),
        disposition: None,
        key: None,
    }]);
    a.server
        .send_with_blobs(m, std::slice::from_ref(&blob))
        .await
        .unwrap();
    let inner = stored_inner(&b, "bob@b.test");
    let att = &inner[0].attachments.as_ref().unwrap()[0];
    assert_ne!(att.blob, sha256_id(&blob), "blob IDs are keyed");
    let enc = b.server.blob(&att.blob).unwrap();
    assert_eq!(
        e2ee::open_blob(&enc, att.key.as_ref().unwrap()).unwrap(),
        blob
    );

    // 13 §10.2: a sealed delivery without a request still gets one
    // `declined`, drawn at delivery inside the answer window.
    use omxp::read_receipt::{DECISION_WINDOW, DECLINE_END};
    let t1 = now();
    let stored = b.server.mailbox("bob@b.test");
    let id = &stored.last().unwrap().id;
    let at = b
        .server
        .decline_at(id, "bob@b.test")
        .expect("declined drawn");
    assert!(
        at >= t1 - 60 + DECISION_WINDOW && at <= t1 + DECLINE_END,
        "{at}"
    );
    b.server.tick(t1 + DECLINE_END + 1).await.unwrap();
    assert_eq!(b.server.decline_at(id, "bob@b.test"), None, "sent");
}

#[tokio::test]
async fn directory_gate_and_door_checks() {
    let net = Net::new();
    let a = net.e2ee_node("a.test").await;
    let b = net.e2ee_node("b.test").await;
    let t = now();
    // A stranger gets `no-keys`, like a non-existent address.
    let f = a
        .server
        .fetch_keys("alice@a.test", "bob@b.test", t)
        .await
        .unwrap();
    assert!(matches!(f, e2ee::server::Fetched::NoKeys));
    let f = a
        .server
        .fetch_keys("alice@a.test", "nobody@b.test", t)
        .await
        .unwrap();
    assert!(matches!(f, e2ee::server::Fetched::NoKeys));
    b.server
        .accept_contact("bob@b.test", "alice@a.test", Some(1));
    let f = a
        .server
        .fetch_keys("alice@a.test", "bob@b.test", t)
        .await
        .unwrap();
    let e2ee::server::Fetched::Record(rec, confirmed) = f else {
        panic!("record")
    };
    assert_eq!(rec.address, "bob@b.test");
    assert!(!confirmed, "no logs: not log-confirmed");
    // Another epoch of the asking address is a stranger again.
    a.server.set_epoch("alice@a.test", 2);
    let f = a
        .server
        .fetch_keys("alice@a.test", "bob@b.test", t)
        .await
        .unwrap();
    assert!(matches!(f, e2ee::server::Fetched::NoKeys));
    a.server.set_epoch("alice@a.test", 1);
    // No `forEpoch` is epoch 1: a relationship with epoch 2 does not count.
    b.server
        .accept_contact("bob@b.test", "erin@a.test", Some(2));
    let f = a
        .server
        .fetch_keys("erin@a.test", "bob@b.test", t)
        .await
        .unwrap();
    assert!(matches!(f, e2ee::server::Fetched::NoKeys));
    b.server
        .accept_contact("bob@b.test", "erin@a.test", Some(1));
    let f = a
        .server
        .fetch_keys("erin@a.test", "bob@b.test", t)
        .await
        .unwrap();
    assert!(matches!(f, e2ee::server::Fetched::Record(..)));
    // A blocked contact gets nothing either.
    b.server.block("bob@b.test", "erin@a.test");
    let f = a
        .server
        .fetch_keys("erin@a.test", "bob@b.test", t)
        .await
        .unwrap();
    assert!(matches!(f, e2ee::server::Fetched::NoKeys));

    // Sealed mail from a stranger is rejected with `e2ee`.
    let (outer, sig, sealed) = seal_by(
        &a,
        "alice@a.test",
        "carol@b.test",
        &rec_of(&b, "carol@b.test"),
    );
    let rcpt = vec!["carol@b.test".to_string()];
    let e = a
        .client
        .deliver_sealed(&outer, &sig, &rcpt, &[], sealed, &BTreeMap::new())
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::AllRejected);

    // A wrong epoch in the create response stops before upload (rule 7).
    b.server
        .accept_contact("carol@b.test", "alice@a.test", None);
    b.server.set_epoch("carol@b.test", 2);
    let (outer, sig, sealed) = seal_by(
        &a,
        "alice@a.test",
        "carol@b.test",
        &rec_of(&b, "carol@b.test"),
    );
    let epochs = BTreeMap::from([("carol@b.test".to_string(), 1)]);
    let e = a
        .client
        .deliver_sealed(&outer, &sig, &rcpt, &[], sealed.clone(), &epochs)
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::KeyChange);
    // Right epoch: delivered and decrypted by carol's server.
    let epochs = BTreeMap::from([("carol@b.test".to_string(), 2)]);
    a.client
        .deliver_sealed(&outer, &sig, &rcpt, &[], sealed, &epochs)
        .await
        .unwrap();
    assert_eq!(stored_inner(&b, "carol@b.test").len(), 1);

    // A wrap moved to another recipient does not open: whole delivery fails.
    let (outer, sig, mut sealed) = seal_by(
        &a,
        "alice@a.test",
        "carol@b.test",
        &rec_of(&b, "carol@b.test"),
    );
    let w = sealed
        .wraps
        .as_mut()
        .unwrap()
        .remove("carol@b.test")
        .unwrap();
    b.server.accept_contact("dave@b.test", "alice@a.test", None);
    let mut w2 = w.clone();
    w2[0].kid = rec_of(&b, "dave@b.test").first_key().kid.clone();
    sealed
        .wraps
        .as_mut()
        .unwrap()
        .insert("dave@b.test".into(), w2);
    let e = a
        .client
        .deliver_sealed(
            &outer,
            &sig,
            &["dave@b.test".to_string()],
            &[],
            sealed,
            &BTreeMap::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::SealedMismatch);

    // Require sealed: plaintext from a known e2ee author is rejected.
    b.server.require_sealed("dave@b.test");
    let m = message("alice@a.test", "dave@b.test", now());
    let bytes = m.to_bytes();
    let sig = msgsig::sign(&bytes, &[&a.key]);
    let e = a
        .client
        .deliver(&Outgoing {
            message: &bytes,
            signature: &sig,
            rcpt: &["dave@b.test".to_string()],
            blobs: &[],
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::AllRejected);
}

fn rec_of(n: &Node, addr: &str) -> UserKeys {
    n.server.user_keys(addr).unwrap()
}

/// Seals a fresh message from `from` to `to` as `n`'s server would.
fn seal_by(n: &Node, from: &str, to: &str, rec: &UserKeys) -> (Vec<u8>, String, SealedEnvelope) {
    let mut m = message(from, to, now());
    m.from.epoch = n.server.epoch_of(from);
    let inner = m.to_bytes();
    let isig = msgsig::sign_in(
        omxp::Context::SealedInner,
        &e2ee::inner_payload(from, &sha256_id(&inner)),
        &[&n.key],
    );
    let (o, cek) = e2ee::seal(&inner, &isig, from, m.from.epoch, &m.date, &mut Rand::Os);
    let outer = o.to_bytes();
    let sig = msgsig::sign_in(omxp::Context::Sealed, &outer, &[&n.key]);
    let k = rec.first_key();
    let w = e2ee::wrap_cek(
        &k.kid,
        &b64u_decode(&k.pub_).unwrap(),
        &cek,
        &sha256_id(&outer),
        to,
        &mut Rand::Os,
    )
    .unwrap();
    let sealed = SealedEnvelope {
        kind: "hpke".into(),
        wraps: Some(BTreeMap::from([(to.to_string(), vec![w])])),
    };
    (outer, sig, sealed)
}

/// Logs `addr`'s record and `n`'s key set in two memory logs.
fn log_user(n: &Node, l1: &mut MemoryLog, l2: &mut MemoryLog, addr: &str) {
    let e = n.server.user_log_entry(addr).unwrap();
    let (i1, i2) = (l1.add_value(&e).unwrap(), l2.add_value(&e).unwrap());
    n.server.set_user_proofs(
        addr,
        vec![
            l1.prove_value(&e, i1, now()).unwrap(),
            l2.prove_value(&e, i2, now()).unwrap(),
        ],
    );
}

#[tokio::test]
async fn device_mode_with_pins() {
    let net = Net::new();
    let a = net.e2ee_node("a.test").await;
    let b = net.e2ee_node("b.test").await;
    let (mut l1, mut l2, list) = two_logs();
    a.server.discovery.set_logs(list.clone());
    b.server.discovery.set_logs(list.clone());
    let proofs = prove(&mut l1, &mut l2, &b.server.policy());
    b.publish(|p| p.transparency = proofs);

    // Bob turns on "strictly private": his device makes and signs the record.
    let rk = RecoveryKey::generate();
    let mut dev = Device::new("bob@b.test", 1);
    let (_, bref) = dev.backup(&rk, now()).unwrap();
    let rec = dev.record(now(), bref);
    b.server.publish_device_record(rec).unwrap();
    log_user(&b, &mut l1, &mut l2, "bob@b.test");
    b.server.accept_contact("bob@b.test", "alice@a.test", None);

    a.server
        .send(message("alice@a.test", "bob@b.test", now()))
        .await
        .unwrap();
    let pin = a.server.pin("alice@a.test", "bob@b.test").unwrap();
    assert_eq!(pin.mode, Mode::Device);
    assert!(pin.log_confirmed);
    // The server holds only ciphertext; the device opens and checks it.
    let stored = b.server.mailbox("bob@b.test").pop().unwrap();
    let s = stored.sealed.as_ref().unwrap();
    assert!(s.inner.is_none());
    let pa = a.server.policy();
    let pol = |d: &str| -> omxp::Result<Arc<omxp::model::Policy>> {
        assert_eq!(d, "a.test");
        Ok(Arc::new(pa.clone()))
    };
    let opened = dev.open(&stored, &pa, &pol).unwrap();
    assert_eq!(opened.message.from.address, "alice@a.test");
    // A policy of another domain than the outer `from` is refused.
    assert!(dev.open(&stored, &b.server.policy(), &pol).is_err());

    // The server swaps the envelope's recipient list: the hop signature fails.
    let mut forged = stored.clone();
    let sealed = forged.sealed.as_mut().unwrap();
    let body = String::from_utf8(sealed.raw.body.clone()).unwrap();
    sealed.raw.body = body
        .replace("bob@b.test", "bob@b.test\",\"x@b.test")
        .into_bytes();
    assert!(dev.open(&forged, &pa, &pol).is_err());
    // A wrap to a key the devices never signed raises the owner alarm.
    let mut other = Device::new("bob@b.test", 1);
    other.keys = dev.keys.clone();
    assert!(dev.open(&stored, &pa, &pol).is_ok());
    let e = other.open(&stored, &pa, &pol).unwrap_err();
    assert!(e.detail.contains("owner-monitor-alert"));

    // Bob's server switches him to server mode behind his back: key change.
    b.server
        .create_server_keys("bob@b.test", now() + 1)
        .unwrap();
    log_user(&b, &mut l1, &mut l2, "bob@b.test");
    let e = a
        .server
        .send(message("alice@a.test", "bob@b.test", now()))
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::KeyChange);
    // Or stops publishing keys and waits: still no plaintext.
    b.server.delete_user_keys("bob@b.test");
    let e = a
        .server
        .send(message("alice@a.test", "bob@b.test", now()))
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::KeyChange);
    assert_eq!(b.server.mailbox("bob@b.test").len(), 1);
}

#[test]
fn commit_order_at_the_home_domain() {
    use e2ee::home::{Home, commit_auth_key, sign_request, verify_acceptance};
    use serde_json::json;
    let rk = omxp::keys::KeyPair::insecure_test_key("b.test", "rcpt1");
    let mut h = Home::default();
    let group = b64u(&[9u8; 32]);
    let (k0, k1) = (commit_auth_key([1; 32]), commit_auth_key([2; 32]));
    let mut r = json!({ "group": group, "epoch": 0, "commit": b64u(b"c0"), "next": k1.pub_b64(), "pub": k0.pub_b64() });
    sign_request(&mut r, &k0);
    let acc = h.submit(&r, &rk, "2026-12-19T10:00:00Z").ok().unwrap();
    let mut p = omxp::model::Policy::new(
        "b.test",
        "https://mx.b.test/omxp/v1",
        omxp::model::Stage::Coexist,
        rk.policy_keys(&[omxp::model::KeyUse::Receipt]),
    );
    p.issued = omxp::format_time(now());
    verify_acceptance(&acc, &p, &[9u8; 32], 0, b"c0").unwrap();
    assert!(verify_acceptance(&acc, &p, &[9u8; 32], 0, b"other").is_err());
    // A second commit for epoch 0 loses; a wrong key is refused.
    let mut r2 =
        json!({ "group": group, "epoch": 0, "commit": b64u(b"c0b"), "next": k1.pub_b64() });
    sign_request(&mut r2, &k0);
    assert_eq!(
        h.submit(&r2, &rk, "x").err().unwrap().0.code,
        Code::MlsEpoch
    );
    let mut r3 = json!({ "group": group, "epoch": 1, "commit": b64u(b"c1"), "next": k0.pub_b64() });
    sign_request(&mut r3, &k0);
    assert_eq!(h.submit(&r3, &rk, "x").err().unwrap().0.code, Code::MlsAuth);
    sign_request(&mut r3, &k1);
    assert!(h.submit(&r3, &rk, "x").is_ok());
    let mut f = json!({ "group": group, "epoch": 1 });
    sign_request(&mut f, &k1);
    assert_eq!(h.fetch(&f).unwrap().1, b"c1");
}

#[test]
fn padme_sizes() {
    assert_eq!(e2ee::padme(1024), 1024);
    for n in [1025usize, 5000, 70_000, 1_000_000] {
        let p = e2ee::padme(n);
        assert!(p >= n && p - n <= n / 8 + 1, "{n} -> {p}");
    }
}

/// Sends a sealed MLS outer object from `n` to `rcpt`.
#[cfg(feature = "mls")]
async fn send_mls(n: &Node, o: &e2ee::Outer, rcpt: &str) -> omxp::Result<omxp::client::Delivered> {
    let bytes = o.to_bytes();
    let sig = msgsig::sign_in(omxp::Context::Sealed, &bytes, &[&n.key]);
    let sealed = SealedEnvelope {
        kind: o.sealed.clone(),
        wraps: None,
    };
    n.client
        .deliver_sealed(
            &bytes,
            &sig,
            &[rcpt.to_string()],
            &[],
            sealed,
            &BTreeMap::new(),
        )
        .await
}

#[cfg(feature = "mls")]
#[tokio::test]
async fn mls_group_over_omxp() {
    use e2ee::mls::{Binding, Member, Received, binding_of, ct_of, outer};
    let net = Net::new();
    let a = net.e2ee_node("a.test").await;
    let b = net.e2ee_node("b.test").await;
    b.server.accept_contact("bob@b.test", "alice@a.test", None);
    let alice = Member::new("alice@a.test", 1, "c1").unwrap();
    let bob = Member::new("bob@b.test", 1, "c1").unwrap();
    let carol = Member::new("carol@b.test", 1, "c1").unwrap();
    let date = omxp::format_time(now());

    // Alice creates a thread group homed at a.test and adds Bob; the home
    // domain orders the commit.
    let binding = Binding {
        kind: "thread".into(),
        address: String::new(),
        home: "a.test".into(),
    };
    let mut g = alice.create_group(&binding).unwrap();
    let p = alice.add(&mut g, &[bob.key_package().unwrap()]).unwrap();
    let url = format!("{}/mls/commits", a.server.endpoint);
    let post = |body: &serde_json::Value| {
        a.client.send_signed(
            reqwest::Method::POST,
            &url,
            serde_json::to_vec(body).unwrap(),
            &[("content-type", "application/json")],
            &a.key,
            now(),
        )
    };
    let acc = post(&p.request).await.unwrap().ok().unwrap().json();
    alice.merge(&mut g).unwrap();
    // A second commit for the same epoch loses (409 mls-epoch).
    let r = post(&p.request.clone()).await.unwrap();
    assert_eq!(r.status, 200, "same commit again gets the same acceptance");
    assert_eq!(r.json(), acc);

    // The Welcome travels as `mls-welcome` to Bob, who knows Alice.
    let w = outer(
        "mls-welcome",
        "alice@a.test",
        Some(1),
        &date,
        &p.welcome.unwrap(),
        None,
        None,
    );
    send_mls(&a, &w, "bob@b.test").await.unwrap();
    let stored = b.server.mailbox("bob@b.test").pop().unwrap();
    let (mut gb, bb) = bob
        .join(&ct_of(&e2ee::Outer::parse(&stored.bytes).unwrap()).unwrap())
        .unwrap();
    assert_eq!(bb, binding);
    b.server.join_group("bob@b.test", gb.group_id().as_slice());
    // Carol, a stranger, gets no Welcome.
    let w2 = outer(
        "mls-welcome",
        "alice@a.test",
        Some(1),
        &date,
        b"\0",
        None,
        None,
    );
    assert_eq!(
        send_mls(&a, &w2, "carol@b.test").await.unwrap_err().code,
        Code::AllRejected
    );

    // An application message with the plaintext of 13 §5.1.
    let mut m = message("alice@a.test", "bob@b.test", now());
    m.from.epoch = Some(1);
    m.date = date.clone();
    let inner = m.to_bytes();
    let isig = msgsig::sign_in(
        omxp::Context::SealedInner,
        &e2ee::inner_payload("alice@a.test", &sha256_id(&inner)),
        &[&a.key],
    );
    let ct = alice.send(&mut g, &isig, &inner).unwrap();
    let o = outer(
        "mls",
        "alice@a.test",
        Some(1),
        &date,
        &ct,
        Some(&inner),
        None,
    );
    send_mls(&a, &o, "bob@b.test").await.unwrap();
    // Not a member of that group: rejected at the door.
    b.server
        .accept_contact("carol@b.test", "alice@a.test", None);
    assert_eq!(
        send_mls(&a, &o, "carol@b.test").await.unwrap_err().code,
        Code::SealedMismatch
    );
    let stored = b.server.mailbox("bob@b.test").pop().unwrap();
    let o2 = e2ee::Outer::parse(&stored.bytes).unwrap();
    let Received::Application(sig, got) = bob.receive(&mut gb, &ct_of(&o2).unwrap(), None).unwrap()
    else {
        panic!("application message")
    };
    let pa = a.server.policy();
    let msg = e2ee::verify_inner(&o2, &sig, &got, &pa, &[], omxp::keys::Purpose::Current).unwrap();
    assert_eq!(msg.from.address, "alice@a.test");

    // Alice adds Carol: Bob applies the Commit only with the acceptance.
    let p2 = alice.add(&mut g, &[carol.key_package().unwrap()]).unwrap();
    let acc2 = post(&p2.request).await.unwrap().ok().unwrap().json();
    alice.merge(&mut g).unwrap();
    let c = outer(
        "mls",
        "alice@a.test",
        Some(1),
        &date,
        &p2.commit,
        None,
        Some(acc2.clone()),
    );
    send_mls(&a, &c, "bob@b.test").await.unwrap();
    let stored = b.server.mailbox("bob@b.test").pop().unwrap();
    let o3 = e2ee::Outer::parse(&stored.bytes).unwrap();
    // An acceptance checked against another domain than the home: refused.
    let e = bob
        .receive(
            &mut gb,
            &ct_of(&o3).unwrap(),
            Some((o3.commit.as_ref().unwrap(), &b.server.policy())),
        )
        .unwrap_err();
    assert_eq!(e.code, Code::MlsAuth);
    let got = bob
        .receive(
            &mut gb,
            &ct_of(&o3).unwrap(),
            Some((o3.commit.as_ref().unwrap(), &pa)),
        )
        .unwrap();
    assert_eq!(got, Received::Commit);
    assert_eq!(gb.epoch(), g.epoch());
    assert_eq!(binding_of(&gb).unwrap(), binding);
    // The home domain refuses a commit signed with a stale key.
    let r = post(&p.request).await.unwrap();
    assert_eq!(r.status, 200);
    let mut stale = p2.request.clone();
    stale["commit"] = serde_json::json!(b64u(b"other"));
    let r = post(&stale).await.unwrap();
    assert_eq!(r.status, 409);
}

#[test]
fn mls_group_id_parsing() {
    let mut m = vec![0, 1, 0, 2, 0x20];
    m.extend([7u8; 32]);
    assert_eq!(e2ee::home::group_id(&m).unwrap(), vec![7u8; 32]);
    assert!(e2ee::home::group_id(&[0, 1, 0, 3, 0]).is_err());
    // two-byte varint length
    let mut m = vec![0, 1, 0, 2, 0x40, 0x20];
    m.extend([9u8; 32]);
    assert_eq!(e2ee::home::group_id(&m).unwrap(), vec![9u8; 32]);
}

#[cfg(feature = "mls")]
#[test]
fn mls_binding_long_addresses_round_trip() {
    use e2ee::mls::Binding;
    let b = Binding {
        kind: "list".into(),
        address: format!("{}@{}.test", "l".repeat(64), "d".repeat(100)),
        home: format!("{}.test", "d".repeat(100)),
    };
    assert_eq!(Binding::decode(&b.encode()).unwrap(), b);
}

#[cfg(feature = "mls")]
#[test]
fn mls_commit_changing_the_binding_is_rejected() {
    use e2ee::mls::{Binding, Member, binding_of};
    let alice = Member::new("alice@a.test", 1, "c1").unwrap();
    let bob = Member::new("bob@b.test", 1, "c1").unwrap();
    let thread = Binding {
        kind: "thread".into(),
        address: String::new(),
        home: "a.test".into(),
    };
    let mut g = alice.create_group(&thread).unwrap();
    let p = alice.add(&mut g, &[bob.key_package().unwrap()]).unwrap();
    alice.merge(&mut g).unwrap();
    let (mut gb, _) = bob.join(&p.welcome.unwrap()).unwrap();
    // Alice moves the group's home to another domain.
    let other = Binding {
        home: "b.test".into(),
        ..thread
    };
    let msg = alice.commit_binding_change(&mut g, &other).unwrap();
    let epoch = gb.epoch();
    let e = bob.receive(&mut gb, &msg, None).unwrap_err();
    assert_eq!(e.code, Code::SealedInvalid);
    assert_eq!(gb.epoch(), epoch, "not merged");
    assert_eq!(binding_of(&gb).unwrap().home, "a.test");
}
