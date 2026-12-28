//! The whole protocol between two reference servers and two transparency
//! logs over HTTPS on 127.0.0.1, with the in-memory test DNS and no SMTP:
//! logging, first contact, a message with a blob, receipts, read receipts,
//! a reply with mutual read receipts, a forward over two layers and a key
//! rotation by the running server that is logged again, and end-to-end
//! encrypted mail once first contact was accepted (13).

use omxp::keys::KeyPair;
use omxp::log::Logger;
use omxp::model::{
    Attachment, Disposition, ForwardKind, Forwarded, Message, Provenance, ReadReceipt,
    ReceiptStatus,
};
use omxp::read_receipt::ReadState;
use omxp::testing::{Net, Node, message};
use omxp::transparency::LogList;
use omxp::{now, sha256_id};

const ALICE: &str = "alice@a.example";
const BOB: &str = "bob@b.example";
const CAROL: &str = "carol@a.example";
const DAVE: &str = "dave@b.example";

/// Runs the loggers, lets the logs publish a head (at most one per second),
/// runs them again: each policy then carries a proof from each log.
async fn log_keys(nodes: &[(&Node, &Logger)], logs: &[&omxp::testing::LogNode], t: i64) {
    for (node, logger) in nodes {
        logger.run(&node.server, t).await.unwrap();
    }
    for l in logs {
        l.server.log.publish(t).unwrap().expect("new head");
    }
    for (node, logger) in nodes {
        assert!(logger.run(&node.server, t).await.unwrap());
        assert_eq!(node.server.policy().transparency.len(), logs.len());
    }
}

fn kids_of_signatures(p: &omxp::model::Policy) -> Vec<String> {
    p.signatures.iter().map(|s| s.kid.clone()).collect()
}

/// `stored` (bytes and signature) wrapped in a forward from `from` to `to`
/// in a thread of its own; `below` is the chain of `stored`.
fn forward(from: &str, to: &str, inner: &[u8], sig: &str, below: &[String], n: u8) -> Message {
    let mut chain = below.to_vec();
    chain.push(sha256_id(inner));
    let mut m = message(from, to, now());
    m.thread = format!("t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a{n:02x}");
    m.forwarded = Some(Forwarded {
        kind: ForwardKind::Omxp,
        original: sha256_id(inner),
        signature: Some(sig.into()),
        smtp_auth: None,
        chain,
        evidence: None,
    });
    m
}

#[tokio::test]
async fn full_flow() {
    let started = std::time::Instant::now();
    let net = Net::new();
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (d1, d2) = (dir.path().join("log1"), dir.path().join("log2"));
    let l1 = net.log("log1.example", &d1).await;
    let l2 = net.log("log2.example", &d2).await;
    let logs = [&l1, &l2];
    let list = LogList {
        updated: None,
        logs: vec![l1.info("One"), l2.info("Two")],
    };
    let a = net.node("a.example").await;
    let b = net.node("b.example").await;
    let t = now();

    // 1. Each server logs its own key set and puts the proofs in its policy.
    let logger_a = Logger::new(list.clone(), vec![a.key.clone()]);
    let logger_b = Logger::new(list.clone(), vec![b.key.clone()]);
    log_keys(&[(&a, &logger_a), (&b, &logger_b)], &logs, t).await;
    // Both enforce transparency from now on (12 §5).
    a.server.discovery.set_logs(list.clone());
    b.server.discovery.set_logs(list.clone());

    // 2. First contact with a blob and a read-receipt request.
    let blob = vec![7u8; 100_000];
    let mut m = message(ALICE, BOB, now());
    m.attachments = Some(vec![Attachment {
        blob: sha256_id(&blob),
        size: blob.len() as u64,
        type_: "image/jpeg".into(),
        name: Some("beach.jpg".into()),
        disposition: Some(Disposition::Attachment),
        key: None,
    }]);
    m.read_receipt = Some(ReadReceipt::Requested);
    let thread = m.thread.clone();
    let (id, delivered) = a
        .server
        .send_with_blobs(m, std::slice::from_ref(&blob))
        .await
        .unwrap();
    let r = &delivered[0].receipts[0];
    assert_eq!(
        (r.status, r.rcpt.as_str(), r.by.as_str()),
        (ReceiptStatus::Delivered, BOB, "b.example#rcpt1")
    );
    let stored = b.server.mailbox(BOB).pop().unwrap();
    assert_eq!(stored.id, id);
    assert!(stored.log_confirmed, "first contact is log-confirmed");
    assert_eq!(b.server.blob(&sha256_id(&blob)).unwrap().len(), blob.len());

    // 3. Bob agrees: `displayed` reaches Alice; both join a mutual round.
    let t = now();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Requested)
    );
    let r = b.server.agree_read_receipt(&id, BOB, t).await.unwrap();
    assert_eq!(r.status, ReceiptStatus::Displayed);
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Displayed(t))
    );
    let both = vec![ALICE.to_string(), BOB.to_string()];
    assert_eq!(a.server.mutual_members(ALICE, &thread), both);
    assert_eq!(b.server.mutual_members(BOB, &thread), both);

    // 4. Bob replies in the thread; Alice's first display answers him, and
    // her next message is answered by his display.
    let mut reply = message(BOB, ALICE, now());
    reply.in_reply_to = Some(vec![id.clone()]);
    let (reply_id, _) = b.server.send(reply).await.unwrap();
    let t = now();
    let r = a
        .server
        .display(&reply_id, ALICE, t)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.status, ReceiptStatus::Displayed);
    assert_eq!(
        b.server.read_by(BOB, &reply_id),
        vec![(ALICE.to_string(), t)]
    );
    let (next_id, _) = a.server.send(message(ALICE, BOB, now())).await.unwrap();
    let t = now();
    assert!(b.server.display(&next_id, BOB, t).await.unwrap().is_some());
    assert_eq!(
        a.server.read_by(ALICE, &next_id),
        vec![(BOB.to_string(), t)]
    );

    // 5. Bob forwards Alice's message to Carol, Carol forwards that to
    // Dave: Dave's server checks every layer on its own.
    let orig = b.server.mailbox(BOB).swap_remove(0);
    assert_eq!(orig.id, id);
    let fw1 = forward(BOB, CAROL, &orig.bytes, &orig.signature, &[], 1);
    b.server
        .send_with_blobs(fw1, std::slice::from_ref(&orig.bytes))
        .await
        .unwrap();
    let got = a.server.mailbox(CAROL).pop().unwrap();
    assert_eq!(got.layers.len(), 1);
    assert_eq!(
        (got.layers[0].result, got.layers[0].log_confirmed),
        (Ok(Provenance::Omxp), true)
    );
    let fw2 = forward(
        CAROL,
        DAVE,
        &got.bytes,
        &got.signature,
        std::slice::from_ref(&id),
        2,
    );
    a.server
        .send_with_blobs(fw2, &[orig.bytes.clone(), got.bytes.clone()])
        .await
        .unwrap();
    let at_dave = b.server.mailbox(DAVE).pop().unwrap();
    let layers: Vec<_> = at_dave
        .layers
        .iter()
        .map(|l| (l.id.as_str(), l.from.as_deref(), l.result, l.log_confirmed))
        .collect();
    assert_eq!(
        layers,
        [
            (got.id.as_str(), Some(BOB), Ok(Provenance::Omxp), true),
            (id.as_str(), Some(ALICE), Ok(Provenance::Omxp), true),
        ]
    );

    // 6. Key rotation by the running server: a.example stages k2, which is
    // published and signs only once both logs hold the new key set (12
    // §3.1, §5 rule 2); then k1 retires.
    let t0 = now();
    let t = t0 + 1;
    let before = a.server.policy();
    a.server
        .rotate_key(KeyPair::insecure_test_key("a.example", "k2"), t)
        .unwrap();
    assert!(a.server.pending().is_some());
    assert_eq!(
        a.server.policy(),
        before,
        "nothing published without proofs"
    );
    assert!(
        a.server
            .rotate_key(KeyPair::insecure_test_key("a.example", "k3"), t)
            .is_err(),
        "one key change at a time"
    );
    // log1 merges first: one proof is not enough.
    assert!(!logger_a.run(&a.server, t).await.unwrap());
    logs[0].server.log.publish(t).unwrap().expect("new head");
    assert!(!logger_a.run(&a.server, t).await.unwrap());
    assert_eq!(a.server.policy(), before, "old policy and proofs stay");
    assert_eq!(a.server.hop_key().kid, "k1", "k2 waits for both proofs");
    logs[1].server.log.publish(t).unwrap().expect("new head");
    assert!(logger_a.run(&a.server, t).await.unwrap());
    assert!(a.server.pending().is_none());
    assert_eq!(a.server.policy().transparency.len(), 2);
    assert_eq!(a.server.hop_key().kid, "k2");
    let mut m = message(ALICE, BOB, now());
    m.thread = "t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a03".into();
    let (k2_id, d) = a.server.send(m).await.unwrap();
    assert_eq!(d[0].receipts[0].status, ReceiptStatus::Delivered);
    let last = b.server.mailbox(BOB).pop().unwrap();
    assert_eq!(last.id, k2_id);
    assert!(last.log_confirmed);
    assert!(b.server.discovery.check_logs(t).await.is_empty(), "no fork");
    assert!(logger_a.monitor(&a.server, t).await.is_empty());

    // k1 retires; the logger signs with k2 alone and b.example accepts the
    // policy log-confirmed.
    let t = t0 + 2;
    a.server.retire_key("k1", t0 - 60, t).unwrap();
    assert_eq!(a.server.policy().keys.len(), 3, "k1 stays until logged");
    log_keys(&[(&a, &logger_a)], &logs, t).await;
    let p = a.server.policy();
    let kids = |v: &[omxp::model::Key]| v.iter().map(|k| k.kid.clone()).collect::<Vec<_>>();
    assert_eq!(
        (kids(&p.keys), kids(&p.retired)),
        (vec!["rcpt1".into(), "k2".into()], vec!["k1".to_string()])
    );
    assert_eq!(kids_of_signatures(&p), ["k2"]);
    let fresh = b.server.discovery.refresh("a.example", t).await.unwrap();
    assert_eq!(fresh.policy.issued, p.issued);
    assert!(fresh.passed, "log-confirmed");
    assert!(
        a.server.retire_key("k2", t0, t).is_err(),
        "the key in use stays"
    );

    // 7. End-to-end encryption (13) between two more domains: the first
    // message goes in plaintext to the request box; once Erin accepted
    // Frank, his mail is sealed to her log-confirmed record and pinned.
    let c = net.e2ee_node("c.example").await;
    let d = net.e2ee_node("d.example").await;
    let (frank, erin) = ("alice@c.example", "erin@d.example");
    let logger_c = Logger::new(list.clone(), vec![c.key.clone()]);
    let logger_d = Logger::new(list.clone(), vec![d.key.clone()]);
    let t = t0 + 3;
    log_keys(&[(&c, &logger_c), (&d, &logger_d)], &logs, t).await;
    c.server.discovery.set_logs(list.clone());
    d.server.discovery.set_logs(list.clone());
    assert_eq!(d.server.log_user_keys(erin).await.unwrap(), 0);
    for l in logs {
        l.server.log.publish(t + 1).unwrap().expect("new head");
    }
    assert_eq!(d.server.log_user_keys(erin).await.unwrap(), 2);

    c.server.send(message(frank, erin, now())).await.unwrap();
    assert!(d.server.mailbox(erin)[0].sealed.is_none(), "first contact");
    d.server.accept_contact(erin, frank, Some(1));
    c.server.send(message(frank, erin, now())).await.unwrap();
    let stored = d.server.mailbox(erin).pop().unwrap();
    let (inner, _) = stored.sealed.as_ref().unwrap().inner.clone().unwrap();
    assert_eq!(Message::parse(&inner).unwrap().from.address, frank);
    assert!(stored.log_confirmed);
    let pin = c
        .server
        .pin(frank, erin)
        .expect("log-confirmed record pinned");
    assert!(pin.log_confirmed);

    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}
