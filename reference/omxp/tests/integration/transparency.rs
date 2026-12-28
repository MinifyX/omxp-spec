//! Key transparency (12): Merkle proofs and the policy check on fetch.

use omxp::client::Outgoing;
use omxp::discovery::{DnsAnswer, Route, Svcb, UNCONFIRMED_PIN};
use omxp::keys::{KeyPair, endorse};
use omxp::model::{KeyUse, Policy};
use omxp::testing::{Net, message};
use omxp::transparency::{
    Hash, LogList, LogProof, MemoryLog, consistency_path, inclusion_path, key_set, leaf_hash, root,
    verify_consistency, verify_inclusion,
};
use omxp::{Code, msgsig, now};

#[test]
fn merkle_proofs_verify_for_every_size_and_reject_tampering() {
    let leaves: Vec<Hash> = (0..17u8).map(|i| leaf_hash(&[i])).collect();
    for n in 1..=leaves.len() {
        let t = &leaves[..n];
        let r = root(t);
        for m in 0..n {
            let p = inclusion_path(t, m);
            assert!(verify_inclusion(&t[m], m as u64, n as u64, &p, &r));
            assert!(!verify_inclusion(&t[m], m as u64 + 1, n as u64, &p, &r));
            if let Some(h) = p.first() {
                let mut bad = p.clone();
                bad[0] = leaf_hash(h);
                assert!(!verify_inclusion(&t[m], m as u64, n as u64, &bad, &r));
            }
        }
        for m in 1..=n {
            let p = consistency_path(t, m);
            let rm = root(&t[..m]);
            assert!(
                verify_consistency(m as u64, n as u64, &rm, &r, &p),
                "{m}->{n}"
            );
            if m < n {
                assert!(!verify_consistency(
                    m as u64,
                    n as u64,
                    &leaf_hash(b"x"),
                    &r,
                    &p
                ));
            }
        }
    }
}

pub(crate) fn two_logs() -> (MemoryLog, MemoryLog, LogList) {
    let l1 = MemoryLog::new(KeyPair::insecure_test_key("log1.test", "log"));
    let l2 = MemoryLog::new(KeyPair::insecure_test_key("log2.test", "log"));
    let list = LogList {
        updated: None,
        logs: vec![
            l1.info("One", "https://log1.test/v1"),
            l2.info("Two", "https://log2.test/v1"),
        ],
    };
    (l1, l2, list)
}

pub(crate) fn prove(l1: &mut MemoryLog, l2: &mut MemoryLog, p: &Policy) -> Vec<LogProof> {
    let entry = key_set(p, &omxp::format_time(now()));
    let (i1, i2) = (l1.add(&entry).unwrap(), l2.add(&entry).unwrap());
    vec![
        l1.prove(&entry, i1, now()).unwrap(),
        l2.prove(&entry, i2, now()).unwrap(),
    ]
}

#[tokio::test]
async fn unlogged_policy_is_used_over_omxp_with_short_pin_and_warning() {
    let net = Net::new();
    let (mut l1, mut l2, list) = two_logs();
    let a = net.node_with("a.test", |p| p.max_age = 30 * 86_400).await;
    let b = net.node_with("b.test", |p| p.max_age = 30 * 86_400).await;
    let d = &a.client.discovery;
    d.set_logs(list.clone());
    b.server.discovery.set_logs(list);

    // First contact without proofs: OMXP, not SMTP, but pinned for at most a
    // day and marked not log-confirmed, in both directions (12 §5).
    let t = now();
    assert!(matches!(d.route("b.test", t).await, Route::Omxp(_)));
    let c = d.cached("b.test").unwrap();
    assert!(!c.log_confirmed);
    assert_eq!(c.expires(), c.fetched + UNCONFIRMED_PIN);
    let m = message("alice@a.test", "bob@b.test", now());
    let bytes = m.to_bytes();
    let sig = msgsig::sign(&bytes, &[&a.key]);
    let rcpt = vec!["bob@b.test".to_string()];
    a.client
        .deliver(&Outgoing {
            message: &bytes,
            signature: &sig,
            rcpt: &rcpt,
            blobs: &[],
        })
        .await
        .unwrap();
    assert!(!b.server.mailbox("bob@b.test")[0].log_confirmed);

    // Proofs published: normal pin.
    let proofs = prove(&mut l1, &mut l2, &b.server.policy());
    b.publish(|p| p.transparency = proofs);
    d.refresh("b.test", t + 1).await.unwrap();
    let c = d.cached("b.test").unwrap();
    assert!(c.log_confirmed);
    assert_eq!(c.expires(), c.fetched + 30 * 86_400);

    // No downgrade: a policy without proofs never replaces a logged pin.
    b.publish(|p| p.transparency.clear());
    assert_eq!(
        d.refresh("b.test", t + 2).await.unwrap_err().code,
        Code::TransparencyMissing
    );
    assert!(d.cached("b.test").unwrap().log_confirmed);
    assert!(matches!(d.route("b.test", t + 3).await, Route::Omxp(_)));
}

#[tokio::test]
async fn new_keys_must_be_logged_once_pinned_with_proofs() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let d = &a.client.discovery;
    let (mut l1, mut l2, list) = two_logs();
    d.set_logs(list);

    let t = now();
    let proofs = prove(&mut l1, &mut l2, &b.server.policy());
    b.publish(|p| p.transparency = proofs);
    assert!(d.cached("b.test").is_none());
    d.refresh("b.test", t).await.unwrap();
    assert!(d.cached("b.test").unwrap().log_confirmed);

    // Rotation to an endorsed but unlogged key: the cached policy stays, and
    // the failure is backed off like a failed fetch (01 §2.5).
    let k2 = KeyPair::insecure_test_key("b.test", "k2");
    let mut key = k2.policy_key(&[KeyUse::Message, KeyUse::Hop]);
    endorse(&mut key, &b.key).unwrap();
    let rotated = b.publish(|p| p.keys.push(key));
    assert_eq!(
        d.refresh("b.test", t + 1).await.unwrap_err().code,
        Code::TransparencyInvalid
    );
    let again = d.refresh("b.test", t + 2).await.unwrap_err();
    assert!(again.detail.contains("negative-cached"));
    assert_eq!(d.cached("b.test").unwrap().policy.keys.len(), 2);

    // Logged in both logs: accepted.
    let proofs = prove(&mut l1, &mut l2, &rotated);
    b.publish(|p| p.transparency = proofs);
    assert_eq!(
        d.refresh("b.test", t + 301)
            .await
            .unwrap()
            .policy
            .keys
            .len(),
        3
    );
}

/// 12 §5: the warning also follows a signing delegate whose policy is not
/// log-confirmed, even when the author's policy is.
#[tokio::test]
async fn unlogged_delegate_policy_marks_message() {
    let net = Net::new();
    let (mut l1, mut l2, list) = two_logs();
    let esp = net.node("esp.test").await;
    let a = net
        .node_with("a.test", |p| {
            p.delegates = vec![omxp::model::Delegate {
                domain: "esp.test".into(),
                local_parts: Some(vec!["news*".into()]),
                classes: None,
                expires: None,
            }]
        })
        .await;
    let b = net.node("b.test").await;
    b.server.discovery.set_logs(list);
    let proofs = prove(&mut l1, &mut l2, &a.server.policy());
    a.publish(|p| p.transparency = proofs);

    deliver("alice@a.test", &a).await;
    deliver("news@a.test", &esp).await;
    let got: Vec<bool> = b
        .server
        .mailbox("bob@b.test")
        .iter()
        .map(|s| s.log_confirmed)
        .collect();
    assert_eq!(got, [true, false]);
}

async fn deliver(from: &str, node: &omxp::testing::Node) {
    let bytes = message(from, "bob@b.test", now()).to_bytes();
    let sig = msgsig::sign(&bytes, &[&node.key]);
    let rcpt = vec!["bob@b.test".to_string()];
    node.client
        .deliver(&Outgoing {
            message: &bytes,
            signature: &sig,
            rcpt: &rcpt,
            blobs: &[],
        })
        .await
        .unwrap();
}

/// 12 §5 exception: with `_omxp` DNSSEC-validated and no DANE, a policy
/// without proofs is a failed fetch in both directions (retry, never SMTP).
/// With DANE it is used as not log-confirmed.
#[tokio::test]
async fn dnssec_without_dane_refuses_unlogged_policy() {
    let net = Net::new();
    let (_, _, list) = two_logs();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    a.server.discovery.set_logs(list.clone());
    b.server.discovery.set_logs(list);
    for d in ["a.test", "b.test"] {
        net.dns.set_svcb(
            &format!("_omxp.{d}"),
            DnsAnswer::secure(vec![Svcb {
                priority: 1,
                target: format!("mx.{d}"),
                port: None,
            }]),
        );
        net.dns
            .set_chain(&format!("omxp.{d}"), DnsAnswer::secure(vec![]));
    }
    let d = &a.client.discovery;
    let t = now();
    match d.route("b.test", t).await {
        Route::Retry(e) => assert_eq!(e.code, Code::TransparencyMissing),
        r => panic!("expected a retry, got {r:?}"),
    }
    assert!(d.cached("b.test").is_none());
    // Inbound: b.test's own policy is refused by a.test (b.test holds a
    // pinned copy of a.test's policy, so it gets that far).
    b.client.discovery.insert(a.server.policy(), now());
    let m = message("bob@b.test", "alice@a.test", now());
    let bytes = m.to_bytes();
    let sig = msgsig::sign(&bytes, &[&b.key]);
    let rcpt = vec!["alice@a.test".to_string()];
    let err = b
        .client
        .deliver(&Outgoing {
            message: &bytes,
            signature: &sig,
            rcpt: &rcpt,
            blobs: &[],
        })
        .await
        .unwrap_err();
    assert_eq!(
        (err.code, err.status),
        (Code::TransparencyMissing, Some(503))
    );

    // DANE authenticated the fetch: not log-confirmed, over OMXP. The
    // refused policy was negative-cached, so retry after the back-off.
    net.dns.set_tlsa(
        "_443._tcp.omxp.b.test",
        DnsAnswer::secure(vec![crate::discovery::tlsa_311(&b.cert)]),
    );
    assert!(matches!(d.route("b.test", t + 3600).await, Route::Omxp(_)));
    assert!(!d.cached("b.test").unwrap().log_confirmed);
}
