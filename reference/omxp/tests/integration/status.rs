//! Later status between two or three reference servers over HTTP (01 §4.6):
//! `POST .../receipts`, the outgoing queue, read receipts on request and
//! mutual read receipts, and requests surviving a restart.

use omxp::discovery::{DnsAnswer, Svcb};
use omxp::model::{ConsentState, Mailbox, Message, ReadReceipt, Receipt, ReceiptStatus};
use omxp::read_receipt::{DECISION_WINDOW, DECLINE_END, ReadState, sign_consent};
use omxp::receipt::sign_receipt;
use omxp::status::{
    MAX_BODY, MAX_BODY_CONSENTS, MAX_BODY_DOMAINS, MAX_BODY_RECEIPTS, MAX_BUNDLE, chunks, retry_at,
};
use omxp::testing::{Net, Node, message};
use omxp::{now, sha256_id};

const ALICE: &str = "alice@a.test";
const BOB: &str = "bob@b.test";
const CAROL: &str = "carol@c.test";

fn request(to: &[&str], t: i64) -> Message {
    let mut m = message(ALICE, to[0], t);
    m.to = Some(
        to.iter()
            .map(|a| Mailbox {
                address: a.to_string(),
                name: None,
            })
            .collect(),
    );
    m.read_receipt = Some(ReadReceipt::Requested);
    m
}

#[tokio::test]
async fn agreement_sends_displayed_to_the_author() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let (id, _) = a.server.send(request(&[BOB], now())).await.unwrap();
    let t = now();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Requested)
    );
    let r = b.server.agree_read_receipt(&id, BOB, t).await.unwrap();
    assert_eq!(r.status, ReceiptStatus::Displayed);
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Displayed(t)),
        "sent at once, accepted by the author"
    );
    assert_eq!(a.server.read_by(ALICE, &id), vec![(BOB.to_string(), t)]);
    // Agreeing by hand to a request that starts a round makes both members.
    assert_eq!(
        a.server
            .mutual_members(ALICE, &message(ALICE, BOB, t).thread),
        vec![ALICE.to_string(), BOB.to_string()]
    );
    assert!(
        b.server.agree_read_receipt(&id, BOB, t).await.is_err(),
        "exactly one answer"
    );
    // Nothing more is due: no `declined` after `displayed`.
    b.server.tick(t + DECLINE_END + 1).await.unwrap();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Displayed(t))
    );
}

#[tokio::test]
async fn no_reaction_ends_in_declined_inside_its_window() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let (id, _) = a.server.send(request(&[BOB], now())).await.unwrap();
    let t = now();
    // Display alone never answers a one-way request.
    assert_eq!(b.server.display(&id, BOB, t).await.unwrap(), None);
    b.server.tick(t + DECISION_WINDOW - 1).await.unwrap();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Requested),
        "nothing before the answer window"
    );
    assert!(
        b.server
            .agree_read_receipt(&id, BOB, t + DECISION_WINDOW)
            .await
            .is_err(),
        "no agreement after the decision window"
    );
    b.server.tick(t + DECLINE_END + 1).await.unwrap();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t + DECLINE_END + 1),
        Some(ReadState::Declined)
    );
}

#[tokio::test]
async fn server_setting_declines_and_auto_agreement_answers_on_display() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    b.server.set_server_declines(true).unwrap();
    let (id, _) = a.server.send(request(&[BOB], now())).await.unwrap();
    assert!(
        b.server.agree_read_receipt(&id, BOB, now()).await.is_err(),
        "administrator declines all"
    );
    b.server.set_server_declines(false).unwrap();

    let mut s = b.server.read_settings(BOB);
    s.agree.push(("a.test".into(), 0));
    b.server.set_read_settings(BOB, s, now()).unwrap();
    let (id, _) = a.server.send(request(&[BOB], now())).await.unwrap();
    let t = now();
    let r = b.server.display(&id, BOB, t).await.unwrap().unwrap();
    assert_eq!(r.status, ReceiptStatus::Displayed);
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Displayed(t))
    );
    // Automatic agreement issues no `on`: no round on either side.
    assert!(
        b.server
            .mutual_members(BOB, &message(ALICE, BOB, t).thread)
            .is_empty()
    );
}

#[tokio::test]
async fn group_of_three_sees_read_by_and_ends() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let c = net.node("c.test").await;
    let thread = message(ALICE, BOB, 0).thread;
    let (id, _) = a.server.send(request(&[BOB, CAROL], now())).await.unwrap();
    let t = now();
    b.server.agree_read_receipt(&id, BOB, t).await.unwrap();
    c.server.agree_read_receipt(&id, CAROL, t).await.unwrap();
    assert_eq!(
        a.server.read_by(ALICE, &id),
        vec![(BOB.to_string(), t), (CAROL.to_string(), t)]
    );
    let all = vec![ALICE.to_string(), BOB.to_string(), CAROL.to_string()];
    assert_eq!(a.server.mutual_members(ALICE, &thread), all);

    // The next message carries the consent set to everyone; no new request.
    let mut next = request(&[BOB, CAROL], now());
    next.read_receipt = None;
    let (m2, _) = a.server.send(next).await.unwrap();
    assert_eq!(b.server.mutual_members(BOB, &thread), all);
    assert_eq!(c.server.mutual_members(CAROL, &thread), all);

    // Bob reads: his `displayed` goes to Alice and Carol.
    let t2 = now();
    let r = b.server.display(&m2, BOB, t2).await.unwrap().unwrap();
    assert_eq!(r.status, ReceiptStatus::Displayed);
    assert_eq!(a.server.read_by(ALICE, &m2), vec![(BOB.to_string(), t2)]);
    assert_eq!(c.server.read_by(CAROL, &m2), vec![(BOB.to_string(), t2)]);
    assert_eq!(
        b.server.display(&m2, BOB, t2 + 1).await.unwrap(),
        None,
        "first display only"
    );

    // Carol ends: her `off` reaches both, no more `displayed` in the round.
    c.server.end_mutual(CAROL, &thread, now()).await.unwrap();
    assert!(c.server.end_mutual(CAROL, &thread, now()).await.is_err());
    let mut m3 = request(&[BOB, CAROL], now());
    m3.read_receipt = None;
    let (m3, _) = a.server.send(m3).await.unwrap();
    assert_eq!(b.server.display(&m3, BOB, now()).await.unwrap(), None);
    assert!(a.server.read_by(ALICE, &m3).is_empty());
}

async fn post(node: &Node, url: &str, body: serde_json::Value) -> u16 {
    post_raw(node, url, body).await.0
}

/// Status and problem code (`omxp`) of a signed POST.
async fn post_raw(node: &Node, url: &str, body: serde_json::Value) -> (u16, String) {
    let raw = node
        .client
        .send_signed(
            axum::http::Method::POST,
            url,
            body.to_string().into_bytes(),
            &[("content-type", "application/json")],
            &node.key,
            now(),
        )
        .await
        .unwrap();
    let p: serde_json::Value = serde_json::from_slice(&raw.body).unwrap_or_default();
    (
        raw.status,
        p["omxp"].as_str().unwrap_or_default().to_string(),
    )
}

#[tokio::test]
async fn receipts_route_checks_the_signer() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let c = net.node("c.test").await;
    let (id, _) = a.server.send(request(&[BOB], now())).await.unwrap();
    let t = now();
    let url = format!("{}/receipts", a.server.policy().endpoint);
    let displayed = |at: i64| -> Receipt {
        let k = &b.receipt_key;
        sign_receipt(&id, BOB, ReceiptStatus::Displayed, None, None, at, k).unwrap()
    };
    // c.test may not deliver b.test's statements.
    let raw = post(&c, &url, serde_json::json!({ "receipts": [displayed(t)] })).await;
    assert_eq!(raw, 403);
    // Out of window: ignored without failing the request.
    let raw = post(
        &b,
        &url,
        serde_json::json!({ "receipts": [displayed(t + DECISION_WINDOW)] }),
    )
    .await;
    assert_eq!(raw, 204);
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Requested)
    );
    let raw = post(&b, &url, serde_json::json!({ "receipts": [displayed(t)] })).await;
    assert_eq!(raw, 204);
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Displayed(t))
    );
    let raw = post(&b, &url, serde_json::json!({ "receipts": [], "extra": 1 })).await;
    assert_eq!(raw, 400, "unknown member");
}

#[tokio::test]
async fn unreachable_author_gets_the_update_by_retry() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let (id, _) = a.server.send(request(&[BOB], now())).await.unwrap();
    let t = now();
    let owner = "_omxp.a.test";
    net.dns.set_svcb(owner, DnsAnswer::Indeterminate);
    let due = t + DECLINE_END + 1;
    b.server.tick(due).await.unwrap();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, due),
        Some(ReadState::Requested),
        "not delivered yet"
    );
    let target = a.server.policy().endpoint;
    let target = target
        .trim_start_matches("https://")
        .trim_end_matches("/omxp/v1");
    net.dns.set_svcb(
        owner,
        DnsAnswer::insecure(vec![Svcb {
            priority: 1,
            target: target.into(),
            port: None,
        }]),
    );
    b.server.tick(due + 30).await.unwrap();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, due),
        Some(ReadState::Requested),
        "backoff: not retried before 1 min"
    );
    b.server.tick(due + 60).await.unwrap();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, due),
        Some(ReadState::Declined),
        "the same signed answer, retried"
    );
}

#[tokio::test]
async fn open_requests_survive_a_restart() {
    let net = Net::new();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("b.sqlite");
    let a = net.node("a.test").await;
    let b = net.node_with_store("b.test", &db).await;
    let (id, _) = a.server.send(request(&[BOB], now())).await.unwrap();
    let t = now();
    drop(b);
    // Same keys and the same file: the drawn `declined` time is still there.
    let b = net.node_with_store("b.test", &db).await;
    b.server.tick(t + DECISION_WINDOW - 1).await.unwrap();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Requested)
    );
    b.server.tick(t + DECLINE_END + 1).await.unwrap();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t + DECLINE_END + 1),
        Some(ReadState::Declined)
    );
    // Answered and pruned: nothing goes out twice after another restart.
    drop(b);
    let b = net.node_with_store("b.test", &db).await;
    b.server.tick(t + DECLINE_END + 2).await.unwrap();
    assert!(b.server.agree_read_receipt(&id, BOB, t).await.is_err());
}

#[tokio::test]
async fn a_refused_bundle_is_retried_item_by_item() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let c = net.node("c.test").await;
    let (id, _) = a.server.send(request(&[BOB], now())).await.unwrap();
    let t = now();
    // c.test's receipt makes a.test refuse the whole bundle (403).
    let foreign = sign_receipt(
        &id,
        CAROL,
        ReceiptStatus::Displayed,
        None,
        None,
        t,
        &c.receipt_key,
    );
    let ok = sign_receipt(
        &id,
        BOB,
        ReceiptStatus::Displayed,
        None,
        None,
        t,
        &b.receipt_key,
    );
    b.server
        .queue_update("a.test", &foreign.unwrap(), t)
        .unwrap();
    b.server.queue_update("a.test", &ok.unwrap(), t).unwrap();
    b.server.tick(t).await.unwrap();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Displayed(t))
    );
}

#[tokio::test]
async fn receipts_route_rejects_bodies_over_the_limits() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let url = format!("{}/receipts", a.server.policy().endpoint);
    let x = serde_json::json!({});
    let receipts = vec![x.clone(); MAX_BODY_RECEIPTS + 1];
    let too_large = (413, "too-large".to_string());
    let raw = post_raw(&b, &url, serde_json::json!({ "receipts": receipts })).await;
    assert_eq!(raw, too_large, "receipts");
    let consents = vec![x; MAX_BODY_CONSENTS + 1];
    let body = serde_json::json!({ "receipts": [], "readConsents": consents });
    assert_eq!(post_raw(&b, &url, body).await, too_large, "statements");
    let big = "x".repeat(MAX_BODY);
    let raw = post_raw(&b, &url, serde_json::json!({ "receipts": [], "x": big })).await;
    assert_eq!(raw, too_large, "bytes");
}

#[tokio::test]
async fn a_retry_after_the_end_carries_no_on() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let thread = message(ALICE, BOB, 0).thread;
    let (id, _) = a.server.send(request(&[BOB], now())).await.unwrap();
    let owner = "_omxp.a.test";
    let target = a.server.policy().endpoint;
    let target = target
        .trim_start_matches("https://")
        .trim_end_matches("/omxp/v1")
        .to_string();
    net.dns.set_svcb(owner, DnsAnswer::Indeterminate);
    // Bob agrees and ends while a.test is unreachable: his `displayed`
    // (with his `on`) and his `off` wait in the queue.
    let t = now();
    b.server.agree_read_receipt(&id, BOB, t).await.unwrap();
    b.server.end_mutual(BOB, &thread, t).await.unwrap();
    net.dns.set_svcb(
        owner,
        DnsAnswer::insecure(vec![Svcb {
            priority: 1,
            target,
            port: None,
        }]),
    );
    b.server.tick(t + 60).await.unwrap();
    assert_eq!(
        a.server.read_state(ALICE, &id, BOB, t),
        Some(ReadState::Displayed(t))
    );
    assert_eq!(
        a.server.mutual_members(ALICE, &thread),
        vec![ALICE.to_string()],
        "the retried body dropped the `on` of the ended round"
    );
}

#[tokio::test]
async fn receipts_route_limits_signing_domains_before_fetching() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let url = format!("{}/receipts", a.server.policy().endpoint);
    let receipts: Vec<_> = (0..=MAX_BODY_DOMAINS)
        .map(|n| serde_json::json!({ "by": format!("d{n}.b.test#k") }))
        .collect();
    // No policy of the d*.b.test domains exists: a fetch would fail otherwise.
    let raw = post_raw(&b, &url, serde_json::json!({ "receipts": receipts })).await;
    assert_eq!(raw, (413, "too-large".to_string()));
}

#[tokio::test]
async fn declining_the_author_also_declines_mutual_answers() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let (id, _) = a.server.send(request(&[BOB], now())).await.unwrap();
    b.server.agree_read_receipt(&id, BOB, now()).await.unwrap();
    let mut s = b.server.read_settings(BOB);
    s.decline.push(ALICE.into());
    b.server.set_read_settings(BOB, s, now()).unwrap();
    let mut next = request(&[BOB], now());
    next.read_receipt = None;
    let (m2, _) = a.server.send(next).await.unwrap();
    assert_eq!(b.server.display(&m2, BOB, now()).await.unwrap(), None);
    assert!(a.server.read_by(ALICE, &m2).is_empty());
}

/// Rows of one kind (`Stmts`, `Inbox`, ...) in a server's SQLite store.
fn stored(db: &std::path::Path, kind: &str) -> i64 {
    let c = rusqlite::Connection::open(db).unwrap();
    let like = format!("{{\"{kind}\"%");
    c.query_row("SELECT count(*) FROM kv WHERE k LIKE ?1", [like], |r| {
        r.get(0)
    })
    .unwrap()
}

#[tokio::test]
async fn statements_no_view_can_count_are_not_stored() {
    let net = Net::new();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("a.sqlite");
    let a = net.node_with_store("a.test", &db).await;
    let b = net.node("b.test").await;
    let url = format!("{}/receipts", a.server.policy().endpoint);
    let st = |thread: &str, round: &str| {
        sign_consent(thread, round, BOB, ConsentState::On, &b.receipt_key).unwrap()
    };
    let round = format!("sha256:{}", "0".repeat(64));
    let unknown: Vec<_> = (0..40)
        .map(|n| st(&format!("t_unknown-thread-{n:08}"), &round))
        .collect();
    let body = serde_json::json!({ "receipts": [], "readConsents": unknown });
    assert_eq!(post(&b, &url, body).await, 204);
    // A thread alice has, but a round she never saw.
    let (id, _) = a.server.send(request(&[BOB], now())).await.unwrap();
    let thread = message(ALICE, BOB, 0).thread;
    let body = serde_json::json!({ "receipts": [], "readConsents": [st(&thread, &round)] });
    assert_eq!(post(&b, &url, body).await, 204);
    assert_eq!(stored(&db, "Stmts"), 0);
    // The round of her request counts.
    let body = serde_json::json!({ "receipts": [], "readConsents": [st(&thread, &id)] });
    assert_eq!(post(&b, &url, body).await, 204);
    assert_eq!(stored(&db, "Stmts"), 1);
    // Malformed thread or round: refused at the trust boundary.
    let body = serde_json::json!({ "receipts": [], "readConsents": [st("t_short", &id)] });
    assert_eq!(post(&b, &url, body).await, 400);
}

#[tokio::test]
async fn a_failed_write_goes_with_the_next() {
    let net = Net::new();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("b.sqlite");
    let a = net.node("a.test").await;
    let b = net.node_with_store("b.test", &db).await;
    let lock = rusqlite::Connection::open(&db).unwrap();
    lock.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let m = request(&[BOB], now());
    let id = sha256_id(&m.to_bytes());
    assert!(
        a.server.send(m).await.is_err(),
        "b cannot store the request"
    );
    lock.execute_batch("ROLLBACK").unwrap();
    drop(lock);
    // Any later write of b takes the request along.
    b.server.set_server_declines(false).unwrap();
    drop(b);
    let b = net.node_with_store("b.test", &db).await;
    assert!(b.server.agree_read_receipt(&id, BOB, now()).await.is_ok());
}

#[test]
fn retry_after_stays_inside_the_retry_window() {
    let window = 5 * 86_400;
    assert_eq!(retry_at(0, 0, 10, i64::MAX), None, "no overflow, given up");
    assert_eq!(retry_at(0, 0, 10, 3600), Some(3610));
    assert_eq!(retry_at(0, 0, 10, -5), Some(70), "backoff stays");
    assert_eq!(retry_at(0, 0, window - 30, 3600), None);
}

#[test]
fn bundles_stay_under_the_size_limit() {
    // Hybrid (ML-DSA) receipt plus the user's `on`: about 9.6 KB per answer.
    let items = vec![(1, 1, 9_600); 300];
    let parts = chunks(&items);
    assert_eq!(parts.iter().map(|r| r.len()).sum::<usize>(), 300);
    assert!(parts.len() > 1);
    for r in parts {
        assert!(items[r].iter().map(|i| i.2).sum::<usize>() <= MAX_BUNDLE);
    }
    // Small answers in many threads: the statements split them.
    let items = vec![(1, 1, 100); 100];
    let parts = chunks(&items);
    assert_eq!(parts.len(), 100usize.div_ceil(MAX_BODY_CONSENTS));
    assert!(parts.iter().all(|r| r.len() <= MAX_BODY_CONSENTS));
    assert_eq!(
        chunks(&[(1, 0, MAX_BUNDLE * 2), (1, 0, 10)]),
        [0..1, 1..2],
        "too large goes alone"
    );
    assert!(chunks(&[]).is_empty());
}
