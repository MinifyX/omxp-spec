//! Two in-process servers a.test and b.test exchanging messages over TLS.

use omxp::client::Outgoing;
use omxp::keys::KeyPair;
use omxp::model::{Attachment, Disposition, Message, ReceiptStatus};
use omxp::testing::{Net, Node, message};
use omxp::{Code, Error, hex, msgsig, now, random_bytes, sha256_id};
use reqwest::Method;

async fn pair() -> (Net, Node, Node) {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    (net, a, b)
}

fn signed(m: &Message, key: &KeyPair) -> (Vec<u8>, String) {
    let bytes = m.to_bytes();
    let sig = msgsig::sign(&bytes, &[key]);
    (bytes, sig)
}

async fn send(
    a: &Node,
    bytes: &[u8],
    sig: &str,
    rcpt: &[&str],
    blobs: &[Vec<u8>],
) -> omxp::Result<omxp::client::Delivered> {
    let rcpt: Vec<String> = rcpt.iter().map(|s| s.to_string()).collect();
    a.client
        .deliver(&Outgoing {
            message: bytes,
            signature: sig,
            rcpt: &rcpt,
            blobs,
        })
        .await
}

fn with_attachment(m: &mut Message, blob: &[u8]) {
    m.attachments = Some(vec![Attachment {
        blob: sha256_id(blob),
        size: blob.len() as u64,
        type_: "image/jpeg".into(),
        name: Some("beach.jpg".into()),
        disposition: Some(Disposition::Attachment),
        key: None,
    }]);
}

fn code(r: omxp::Result<impl std::fmt::Debug>) -> Code {
    r.expect_err("expected an error").code
}

#[tokio::test]
async fn message_with_blob_gets_signed_receipt() {
    let (_net, a, b) = pair().await;
    let blob = vec![7u8; 200_000];
    let mut m = message("alice@a.test", "bob@b.test", now());
    with_attachment(&mut m, &blob);
    let (bytes, sig) = signed(&m, &a.key);
    let d = send(
        &a,
        &bytes,
        &sig,
        &["bob@b.test", "nobody@b.test"],
        std::slice::from_ref(&blob),
    )
    .await
    .unwrap();
    assert_eq!(d.recipients["bob@b.test"]["status"], "ok");
    assert_eq!(d.recipients["nobody@b.test"]["reason"], "unknown-recipient");
    assert_eq!(d.receipts.len(), 1);
    let r = &d.receipts[0];
    assert_eq!(
        (r.status, r.rcpt.as_str(), r.by.as_str()),
        (ReceiptStatus::Delivered, "bob@b.test", "b.test#rcpt1")
    );
    assert_eq!(r.message, sha256_id(&bytes));
    let stored = b.server.mailbox("bob@b.test");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].bytes, bytes);
    assert_eq!(stored[0].delivering, "a.test");
    assert_eq!(b.server.blob(&sha256_id(&blob)).unwrap().len(), blob.len());
    // Learning from inbound: b now holds a's policy in its shared cache.
    assert!(b.server.discovery.cached("a.test").is_some());
}

#[tokio::test]
async fn fast_path_dedup_and_idempotent_commit() {
    let (_net, a, b) = pair().await;
    let (bytes, sig) = signed(&message("alice@a.test", "bob@b.test", now()), &a.key);
    let first = send(&a, &bytes, &sig, &["bob@b.test"], &[]).await.unwrap();
    // Rule 4: the same message again gets an identical receipt, stored once.
    let again = send(&a, &bytes, &sig, &["bob@b.test"], &[]).await.unwrap();
    assert_eq!(first.receipts, again.receipts);
    assert_eq!(b.server.mailbox("bob@b.test").len(), 1);
}

#[tokio::test]
async fn resumable_blob_upload_and_commit_is_idempotent() {
    let (_net, a, b) = pair().await;
    let blob: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
    let mut m = message("alice@a.test", "carol@b.test", now());
    with_attachment(&mut m, &blob);
    let (bytes, sig) = signed(&m, &a.key);
    let env = omxp::client::Client::envelope(
        &m,
        &bytes,
        &["carol@b.test".into()],
        std::slice::from_ref(&blob),
    );
    let base = b.server.endpoint.clone();
    let call =
        |method: Method, url: String, body: Vec<u8>, headers: Vec<(&'static str, String)>| {
            let a = &a;
            async move {
                let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
                a.client
                    .send_signed(method, &url, body, &h, &a.key, now())
                    .await
                    .unwrap()
                    .ok()
            }
        };
    let created = call(
        Method::POST,
        format!("{base}/deliveries"),
        serde_json::to_vec(&env).unwrap(),
        vec![
            ("content-type", "application/json".into()),
            ("idempotency-key", "\"r1\"".into()),
        ],
    )
    .await
    .unwrap()
    .json();
    let url = format!(
        "{base}/deliveries/{}",
        created["delivery"].as_str().unwrap()
    );
    let blob_url = format!("{url}/blobs/{}", sha256_id(&blob));
    call(
        Method::PUT,
        format!("{url}/message"),
        bytes.clone(),
        vec![
            ("content-type", "application/omxp-message+json".into()),
            ("omxp-signature", sig.clone()),
        ],
    )
    .await
    .unwrap();
    let oct = || vec![("content-type", "application/octet-stream".to_string())];
    // A short PUT starts a chunked upload.
    call(
        Method::PUT,
        blob_url.clone(),
        blob[..40_000].to_vec(),
        oct(),
    )
    .await
    .unwrap();
    let head = call(Method::HEAD, blob_url.clone(), vec![], vec![])
        .await
        .unwrap();
    assert_eq!(head.headers["upload-offset"], "40000");
    // Wrong offset is refused.
    let mut h = oct();
    h.push(("upload-offset", "1".into()));
    assert_eq!(
        code(call(Method::PATCH, blob_url.clone(), blob[1..10].to_vec(), h).await),
        Code::Conflict
    );
    let mut h = oct();
    h.push(("upload-offset", "40000".into()));
    call(Method::PATCH, blob_url.clone(), blob[40_000..].to_vec(), h)
        .await
        .unwrap();
    let c1 = call(Method::POST, format!("{url}/commit"), vec![], vec![])
        .await
        .unwrap()
        .json();
    let c2 = call(Method::POST, format!("{url}/commit"), vec![], vec![])
        .await
        .unwrap()
        .json();
    assert_eq!(c1, c2);
    assert_eq!(b.server.mailbox("carol@b.test").len(), 1);
}

#[tokio::test]
async fn tampered_message_is_rejected() {
    let (_net, a, b) = pair().await;
    let (bytes, sig) = signed(&message("alice@a.test", "bob@b.test", now()), &a.key);
    let tampered = String::from_utf8(bytes)
        .unwrap()
        .replace("Holiday", "Holidaz")
        .into_bytes();
    assert_eq!(
        code(send(&a, &tampered, &sig, &["bob@b.test"], &[]).await),
        Code::BadSignature
    );
    assert!(b.server.mailbox("bob@b.test").is_empty());
}

#[tokio::test]
async fn wrong_hop_key_is_rejected() {
    let (_net, a, b) = pair().await;
    let rogue = KeyPair::insecure_test_key("a.test", "k1-rogue");
    let fake_k1 = KeyPair::from_seed("a.test", "k1", random_bytes());
    let url = format!("{}/deliveries", b.server.endpoint);
    let h = [
        ("content-type", "application/json"),
        ("idempotency-key", "\"x\""),
    ];
    for key in [&rogue, &fake_k1] {
        let r = a
            .client
            .send_signed(Method::POST, &url, b"{}".to_vec(), &h, key, now())
            .await
            .unwrap()
            .ok();
        assert!(
            matches!(code(r), Code::BadSignature | Code::UnknownKey),
            "{}",
            key.key_id()
        );
    }
    // Clock skew beyond 300 s.
    let r = a
        .client
        .send_signed(Method::POST, &url, b"{}".to_vec(), &h, &a.key, now() - 1000)
        .await
        .unwrap()
        .ok();
    assert_eq!(code(r), Code::HopClockSkew);
    let _ = b;
}

#[tokio::test]
async fn replay_to_other_recipient_is_rejected() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let c = net.node("c.test").await;
    let (bytes, sig) = signed(&message("alice@a.test", "bob@b.test", now()), &a.key);
    send(&a, &bytes, &sig, &["bob@b.test"], &[]).await.unwrap();
    // c.test holds a copy and tries to deliver it to carol: not authorised (rule 1).
    let err = send(&c, &bytes, &sig, &["carol@b.test"], &[])
        .await
        .unwrap_err();
    assert_eq!((err.code, err.status), (Code::Unauthorized, Some(403)));
    assert!(b.server.mailbox("carol@b.test").is_empty());

    // Replaying a's exact hop-signed request is refused by the replay cache.
    let m2 = message("alice@a.test", "carol@b.test", now());
    let (bytes2, _) = signed(&m2, &a.key);
    let env = omxp::client::Client::envelope(&m2, &bytes2, &["carol@b.test".into()], &[]);
    let body = serde_json::to_vec(&env).unwrap();
    let url = format!("{}/deliveries", b.server.endpoint);
    let s = omxp::hopsig::sign(
        "POST",
        &url,
        omxp::hopsig::Request {
            body: &body,
            content_type: Some("application/json"),
            idempotency_key: Some("\"rp\""),
            nonce: None,
        },
        &a.key,
        now(),
    );
    let req = || {
        a.client
            .discovery
            .http()
            .post(&url)
            .header("content-type", "application/json")
            .header("idempotency-key", "\"rp\"")
            .header("content-digest", &s.content_digest)
            .header("signature-input", &s.signature_input)
            .header("signature", &s.signature)
            .body(body.clone())
    };
    a.client.send(req()).await.unwrap().ok().unwrap();
    assert_eq!(
        code(a.client.send(req()).await.unwrap().ok()),
        Code::HopReplay
    );
}

#[tokio::test]
async fn message_must_match_envelope_message_id() {
    let (_net, a, b) = pair().await;
    let m = message("alice@a.test", "bob@b.test", now());
    let (bytes, sig) = signed(&m, &a.key);
    let other = message("alice@a.test", "bob@b.test", now());
    let mut env = omxp::client::Client::envelope(&m, &bytes, &["bob@b.test".into()], &[]);
    env.message = sha256_id(&other.to_bytes());
    let base = b.server.endpoint.clone();
    let created = a
        .client
        .send_signed(
            Method::POST,
            &format!("{base}/deliveries"),
            serde_json::to_vec(&env).unwrap(),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "\"m\""),
            ],
            &a.key,
            now(),
        )
        .await
        .unwrap()
        .ok()
        .unwrap()
        .json();
    let url = format!(
        "{base}/deliveries/{}/message",
        created["delivery"].as_str().unwrap()
    );
    let r = a
        .client
        .send_signed(
            Method::PUT,
            &url,
            bytes,
            &[
                ("content-type", "application/omxp-message+json"),
                ("omxp-signature", &sig),
            ],
            &a.key,
            now(),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 422);
    assert_eq!(code(r.ok()), Code::MessageIdMismatch);
}

#[tokio::test]
async fn stale_and_future_dates_are_rejected() {
    let (_net, a, _b) = pair().await;
    for (date, want) in [
        (now() - 8 * 86400, Code::Stale),
        (now() + 2 * 86400, Code::Future),
    ] {
        let (bytes, sig) = signed(&message("alice@a.test", "bob@b.test", date), &a.key);
        assert_eq!(
            code(send(&a, &bytes, &sig, &["bob@b.test"], &[]).await),
            want
        );
    }
}

#[tokio::test]
async fn oversize_is_rejected_before_content() {
    let (_net, a, b) = pair().await;
    // Declared total above b's maxMessageSize (4 MiB): rejected at create.
    let blob = vec![1u8; 1024];
    let mut m = message("alice@a.test", "bob@b.test", now());
    with_attachment(&mut m, &blob);
    let (bytes, sig) = signed(&m, &a.key);
    let mut env = omxp::client::Client::envelope(
        &m,
        &bytes,
        &["bob@b.test".into()],
        std::slice::from_ref(&blob),
    );
    env.blobs[0].size = 5 * 1024 * 1024;
    let r = a
        .client
        .send_signed(
            Method::POST,
            &format!("{}/deliveries", b.server.endpoint),
            serde_json::to_vec(&env).unwrap(),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "\"o\""),
            ],
            &a.key,
            now(),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 422);
    assert_eq!(r.json()["recipients"]["bob@b.test"]["reason"], "size");
    let _ = sig;

    // A message above 1 MiB is refused by the parser before signatures.
    let mut big = message("alice@a.test", "bob@b.test", now());
    big.body[0].content = Some("x".repeat(1024 * 1024 + 1));
    let err: Error = Message::parse(&big.to_bytes()).unwrap_err();
    assert_eq!(err.code, Code::TooLarge);

    // A blob upload larger than declared is cut off.
    let mut m = message("alice@a.test", "bob@b.test", now());
    with_attachment(&mut m, &blob);
    let (bytes, sig) = signed(&m, &a.key);
    let env = omxp::client::Client::envelope(
        &m,
        &bytes,
        &["bob@b.test".into()],
        std::slice::from_ref(&blob),
    );
    let base = b.server.endpoint.clone();
    let created = a
        .client
        .send_signed(
            Method::POST,
            &format!("{base}/deliveries"),
            serde_json::to_vec(&env).unwrap(),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "\"o2\""),
            ],
            &a.key,
            now(),
        )
        .await
        .unwrap()
        .ok()
        .unwrap()
        .json();
    let url = format!(
        "{base}/deliveries/{}/blobs/{}",
        created["delivery"].as_str().unwrap(),
        sha256_id(&blob)
    );
    let r = a
        .client
        .send_signed(
            Method::PUT,
            &url,
            vec![1u8; 4096],
            &[("content-type", "application/octet-stream")],
            &a.key,
            now(),
        )
        .await
        .unwrap();
    assert_eq!(code(r.ok()), Code::Size);
    let _ = sig;
}

#[tokio::test]
async fn idempotency_key_with_other_body_is_422() {
    let (_net, a, b) = pair().await;
    let url = format!("{}/deliveries", b.server.endpoint);
    let mut ids = Vec::new();
    for to in ["bob@b.test", "bob@b.test", "carol@b.test"] {
        let m = message("alice@a.test", to, 1_800_000_000);
        let bytes = m.to_bytes();
        let mut env = omxp::client::Client::envelope(&m, &bytes, &[to.into()], &[]);
        env.message = sha256_id(b"fixed");
        let r = a
            .client
            .send_signed(
                Method::POST,
                &url,
                serde_json::to_vec(&env).unwrap(),
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", "\"same\""),
                ],
                &a.key,
                now(),
            )
            .await
            .unwrap();
        ids.push((r.status, r.json()["delivery"].clone()));
    }
    assert_eq!(ids[0], ids[1]);
    assert_eq!(ids[2].0, 422);
}

#[tokio::test]
async fn delegate_may_deliver_only_what_it_signed() {
    let net = Net::new();
    let esp = net.node("esp.test").await;
    let a = net
        .node_with("a.test", |p| {
            p.delegates = vec![omxp::model::Delegate {
                domain: "esp.test".into(),
                local_parts: Some(vec!["news*".into()]),
                classes: Some(vec![omxp::model::Class::Bulk]),
                expires: None,
            }]
        })
        .await;
    let b = net.node("b.test").await;
    let mut m: Message = serde_json::from_value(serde_json::json!({
        "omxp": 1, "class": "bulk", "from": { "address": "newsletter@a.test" },
        "to": [{ "address": "bob@b.test" }], "date": omxp::format_time(now()),
        "nonce": hex(&random_bytes::<12>()), "thread": "t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a5d",
        "list": { "id": "news.a.test", "kind": "newsletter", "unsubscribe": true },
        "auto": "generated", "body": [{ "type": "text/plain", "content": "News" }]
    }))
    .unwrap();
    // Signed by the delegate, delivered by the delegate: ok.
    let (bytes, sig) = signed(&m, &esp.key);
    send(&esp, &bytes, &sig, &["bob@b.test"], &[])
        .await
        .unwrap();
    // Signed by the author, delivered by the delegate: rule 1 forbids it.
    m.nonce = hex(&random_bytes::<12>());
    let (bytes, sig) = signed(&m, &a.key);
    assert_eq!(
        code(send(&esp, &bytes, &sig, &["bob@b.test"], &[]).await),
        Code::Unauthorized
    );
    // Out of scope (personal from another local-part).
    let p = message("alice@a.test", "bob@b.test", now());
    let (bytes, sig) = signed(&p, &esp.key);
    assert_eq!(
        code(send(&esp, &bytes, &sig, &["bob@b.test"], &[]).await),
        Code::Unauthorized
    );
    assert_eq!(b.server.mailbox("bob@b.test").len(), 1);
}

/// 01 §3.5: two `pq-sig` critical nodes exchange hybrid-signed mail (message,
/// hop and receipt signatures); stripped ML-DSA-65 signatures are rejected.
#[tokio::test]
async fn pq_hybrid_delivery_and_stripping() {
    let net = Net::new();
    let a = net.pq_node("a.test").await;
    let b = net.pq_node("b.test").await;
    let m = message("alice@a.test", "bob@b.test", now());
    let (bytes, sig) = signed(&m, &a.key);
    assert!(sig.contains("a.test#pq1"));
    let d = send(&a, &bytes, &sig, &["bob@b.test"], &[]).await.unwrap();
    let r = &d.receipts[0];
    assert_eq!(r.status, ReceiptStatus::Delivered);
    assert_eq!(r.alt_sigs.as_ref().unwrap()[0].by, "b.test#rcpt-pq1");
    assert_eq!(b.server.mailbox("bob@b.test").len(), 1);

    // Message signature without ML-DSA-65.
    let ed_only = KeyPair::insecure_test_key("a.test", "k1");
    let m = message("alice@a.test", "carol@b.test", now());
    let (bytes, sig) = signed(&m, &ed_only);
    assert_eq!(
        code(send(&a, &bytes, &sig, &["carol@b.test"], &[]).await),
        Code::MissingSignature
    );
    // Hop signature without ML-DSA-65.
    let url = format!("{}/deliveries", b.server.endpoint);
    let h = [
        ("content-type", "application/json"),
        ("idempotency-key", "\"x\""),
    ];
    let r = a
        .client
        .send_signed(Method::POST, &url, b"{}".to_vec(), &h, &ed_only, now())
        .await
        .unwrap()
        .ok();
    assert_eq!(code(r), Code::MissingSignature);
    // A sender without an ML-DSA-65 key does not deliver to b.test.
    let c = net.node("c.test").await;
    let (bytes, sig) = signed(&message("alice@c.test", "bob@b.test", now()), &c.key);
    assert_eq!(
        code(send(&c, &bytes, &sig, &["bob@b.test"], &[]).await),
        Code::UnsupportedExtension
    );
    assert!(b.server.mailbox("carol@b.test").is_empty());
    // The operator of a pq-sig author domain must hop-sign hybrid as well.
    a.publish(|p| p.operator = Some("c.test".into()));
    let e = net.node("e.test").await;
    let (bytes, sig) = signed(&message("alice@a.test", "bob@e.test", now()), &a.key);
    assert_eq!(
        code(send(&c, &bytes, &sig, &["bob@e.test"], &[]).await),
        Code::MissingSignature
    );
    assert!(e.server.mailbox("bob@e.test").is_empty());
}

/// Wraps `inner` (signed `inner_sig`) in a forward from `from`; `below` is
/// the inner message's own `chain`.
fn forward(from: &str, to: &str, inner: &[u8], inner_sig: &str, below: &[String]) -> Message {
    let mut chain = below.to_vec();
    chain.push(sha256_id(inner));
    let mut m = message(from, to, now());
    m.forwarded = Some(omxp::model::Forwarded {
        kind: omxp::model::ForwardKind::Omxp,
        original: sha256_id(inner),
        signature: Some(inner_sig.into()),
        smtp_auth: None,
        chain,
        evidence: None,
    });
    m
}

/// 01 §5.5.1: every wrapped layer gets its own result; a tampered inner
/// layer is quoted data without provenance and does not reject the delivery.
#[tokio::test]
async fn nested_originals_get_a_result_per_layer() {
    use omxp::model::Provenance;
    let net = Net::new();
    let (a, b, c) = (
        net.node("a.test").await,
        net.node("b.test").await,
        net.node("c.test").await,
    );
    let (orig, orig_sig) = signed(&message("alice@a.test", "bob@b.test", now()), &a.key);
    let mut altered = orig.clone();
    let at = altered.windows(7).position(|w| w == b"Holiday").unwrap();
    altered[at] = b'J';
    for (inner, want) in [
        (&orig, Ok(Provenance::Omxp)),
        (&altered, Err("bad-signature")),
    ] {
        let (l1, l1_sig) = signed(
            &forward("bob@b.test", "erin@a.test", inner, &orig_sig, &[]),
            &b.key,
        );
        let w = forward(
            "erin@a.test",
            "carol@c.test",
            &l1,
            &l1_sig,
            &[sha256_id(inner)],
        );
        let (w, w_sig) = signed(&w, &a.key);
        send(
            &a,
            &w,
            &w_sig,
            &["carol@c.test"],
            &[inner.clone(), l1.clone()],
        )
        .await
        .unwrap();
        let stored = c.server.mailbox("carol@c.test").pop().unwrap();
        let results: Vec<_> = stored.layers.iter().map(|l| l.result).collect();
        assert_eq!(results, [Ok(Provenance::Omxp), want]);
        assert_eq!(stored.layers[1].from.as_deref(), Some("alice@a.test"));
    }
}

/// 01 §5.5.1: a deeper layer must be a blob of this delivery. A blob that
/// only an earlier delivery stored is `undeclared-blob`, not verified.
#[tokio::test]
async fn deeper_layer_needs_a_blob_of_this_delivery() {
    use omxp::model::Provenance;
    let net = Net::new();
    let (a, b, c) = (
        net.node("a.test").await,
        net.node("b.test").await,
        net.node("c.test").await,
    );
    let (orig, orig_sig) = signed(&message("alice@a.test", "bob@b.test", now()), &a.key);
    // An earlier delivery leaves `orig` in c.test's blob store.
    let mut carrier = message("alice@a.test", "carol@c.test", now());
    with_attachment(&mut carrier, &orig);
    let (carrier, carrier_sig) = signed(&carrier, &a.key);
    send(
        &a,
        &carrier,
        &carrier_sig,
        &["carol@c.test"],
        std::slice::from_ref(&orig),
    )
    .await
    .unwrap();
    let (l1, l1_sig) = signed(
        &forward("bob@b.test", "erin@a.test", &orig, &orig_sig, &[]),
        &b.key,
    );
    let w = forward(
        "erin@a.test",
        "carol@c.test",
        &l1,
        &l1_sig,
        &[sha256_id(&orig)],
    );
    let (w, w_sig) = signed(&w, &a.key);
    send(&a, &w, &w_sig, &["carol@c.test"], std::slice::from_ref(&l1))
        .await
        .unwrap();
    let stored = c.server.mailbox("carol@c.test").pop().unwrap();
    let results: Vec<_> = stored.layers.iter().map(|l| l.result).collect();
    assert_eq!(results, [Ok(Provenance::Omxp), Err("undeclared-blob")]);
}

/// 12 §5 per layer (01 §5.5.1): a wrapped original whose author's policy is
/// not log-confirmed carries the warning; the logged layer above it does not.
#[tokio::test]
async fn wrapped_layer_with_unlogged_author_is_not_log_confirmed() {
    use crate::transparency::{prove, two_logs};
    use omxp::model::Provenance;
    let net = Net::new();
    let (a, b, c) = (
        net.node("a.test").await,
        net.node("b.test").await,
        net.node("c.test").await,
    );
    let (mut log1, mut log2, list) = two_logs();
    c.server.discovery.set_logs(list);
    let proofs = prove(&mut log1, &mut log2, &b.server.policy());
    b.publish(|p| p.transparency = proofs);
    let (orig, orig_sig) = signed(&message("alice@a.test", "bob@b.test", now()), &a.key);
    let (l1, l1_sig) = signed(
        &forward("bob@b.test", "erin@b.test", &orig, &orig_sig, &[]),
        &b.key,
    );
    let w = forward(
        "erin@b.test",
        "carol@c.test",
        &l1,
        &l1_sig,
        &[sha256_id(&orig)],
    );
    let (w, w_sig) = signed(&w, &b.key);
    send(
        &b,
        &w,
        &w_sig,
        &["carol@c.test"],
        &[orig.clone(), l1.clone()],
    )
    .await
    .unwrap();
    let stored = c.server.mailbox("carol@c.test").pop().unwrap();
    assert!(stored.log_confirmed);
    let got: Vec<_> = stored
        .layers
        .iter()
        .map(|l| (l.result, l.log_confirmed))
        .collect();
    assert_eq!(
        got,
        [(Ok(Provenance::Omxp), true), (Ok(Provenance::Omxp), false)]
    );
}

/// 01 §3.5: an author domain with critical `pq-sig` binds every hop request
/// of the delivery, not only the create request, also for its operator.
#[tokio::test]
async fn pq_author_binds_every_hop_request() {
    let net = Net::new();
    let a = net.pq_node("a.test").await;
    // c.test has hybrid keys but does not list pq-sig as critical itself.
    let c = net.pq_node("c.test").await;
    c.publish(|p| p.critical = None);
    a.publish(|p| p.operator = Some("c.test".into()));
    let e = net.node("e.test").await;
    let blob = b"notes".to_vec();
    let mut m = message("alice@a.test", "bob@e.test", now());
    with_attachment(&mut m, &blob);
    let (bytes, sig) = signed(&m, &a.key);
    let env = omxp::client::Client::envelope(
        &m,
        &bytes,
        &["bob@e.test".into()],
        std::slice::from_ref(&blob),
    );
    let base = e.server.endpoint.clone();
    let ed_only = KeyPair::insecure_test_key("c.test", "k1");
    let call = |method: Method, url: String, body: Vec<u8>, h: Vec<(&'static str, String)>, key| {
        let c = &c;
        async move {
            let h: Vec<(&str, &str)> = h.iter().map(|(k, v)| (*k, v.as_str())).collect();
            c.client
                .send_signed(method, &url, body, &h, key, now())
                .await
                .unwrap()
                .ok()
        }
    };
    let created = call(
        Method::POST,
        format!("{base}/deliveries"),
        serde_json::to_vec(&env).unwrap(),
        vec![
            ("content-type", "application/json".into()),
            ("idempotency-key", "\"p1\"".into()),
        ],
        &c.key,
    )
    .await
    .unwrap()
    .json();
    let url = format!(
        "{base}/deliveries/{}",
        created["delivery"].as_str().unwrap()
    );
    let msg_h = || {
        vec![
            ("content-type", "application/omxp-message+json".to_string()),
            ("omxp-signature", sig.clone()),
        ]
    };
    let blob_url = format!("{url}/blobs/{}", sha256_id(&blob));
    let oct = || vec![("content-type", "application/octet-stream".to_string())];
    // Every later request with an Ed25519-only hop signature is refused.
    for (method, u, body, h) in [
        (
            Method::PUT,
            format!("{url}/message"),
            bytes.clone(),
            msg_h(),
        ),
        (Method::PUT, blob_url.clone(), blob.clone(), oct()),
        (Method::POST, format!("{url}/commit"), vec![], vec![]),
    ] {
        assert_eq!(
            code(call(method, u, body, h, &ed_only).await),
            Code::MissingSignature
        );
    }
    // Hybrid requests complete the delivery.
    call(
        Method::PUT,
        format!("{url}/message"),
        bytes.clone(),
        msg_h(),
        &c.key,
    )
    .await
    .unwrap();
    call(Method::PUT, blob_url, blob.clone(), oct(), &c.key)
        .await
        .unwrap();
    call(
        Method::POST,
        format!("{url}/commit"),
        vec![],
        vec![],
        &c.key,
    )
    .await
    .unwrap();
    assert_eq!(e.server.mailbox("bob@e.test").len(), 1);
}

/// 12 §2 SHOULD: DANE applies to the `endpoint` host too, not only to the
/// policy host.
#[tokio::test]
async fn dane_authenticates_the_endpoint_host() {
    use omxp::dane::Tlsa;
    use omxp::discovery::DnsAnswer;
    let (net, a, b) = pair().await;
    let name = "_443._tcp.mx.b.test";
    net.dns.set_chain("mx.b.test", DnsAnswer::secure(vec![]));
    let (bytes, sig) = signed(&message("alice@a.test", "bob@b.test", now()), &a.key);
    let wrong = Tlsa {
        data: vec![0; 32],
        ..crate::discovery::tlsa_311(&b.cert)
    };
    net.dns.set_tlsa(name, DnsAnswer::secure(vec![wrong]));
    assert!(send(&a, &bytes, &sig, &["bob@b.test"], &[]).await.is_err());
    net.dns.set_tlsa(name, DnsAnswer::Bogus);
    assert_eq!(
        code(send(&a, &bytes, &sig, &["bob@b.test"], &[]).await),
        Code::Dnssec
    );
    net.dns.set_tlsa(
        name,
        DnsAnswer::secure(vec![crate::discovery::tlsa_311(&b.cert)]),
    );
    send(&a, &bytes, &sig, &["bob@b.test"], &[]).await.unwrap();
}
