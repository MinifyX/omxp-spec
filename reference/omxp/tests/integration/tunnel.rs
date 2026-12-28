//! Tunnelled OMXP (06 §5) and stage verdicts for SMTP mail (06 §8.1).

use omxp::model::{Attachment, BodyPart, Delegate, Disposition, Policy, Provenance, Stage};
use omxp::testing::{Net, Node, message};
use omxp::tunnel::{
    MAX_BINDING, SmtpVerdict, build_mime, create_binding, parse, smtp_verdict, verify,
};
use omxp::{Code, msgsig, now, sha256_id};
use std::collections::HashMap;
use std::sync::Arc;

struct Fixture {
    _net: Net,
    a: Node,
    c: Node,
    policies: HashMap<String, Arc<Policy>>,
}

async fn fixture() -> Fixture {
    let net = Net::new();
    let a = net.node("a.test").await;
    let c = net.node("c.test").await;
    let policies = [&a, &c]
        .iter()
        .map(|n| (n.domain.clone(), Arc::new(n.server.policy())))
        .collect();
    Fixture {
        _net: net,
        a,
        c,
        policies,
    }
}

fn tunnel_mail(f: &Fixture, rcpt: &[&str], signer: &Node, blob: &[u8]) -> Vec<u8> {
    let mut m = message("alice@a.test", "dave@b.test", now());
    m.attachments = Some(vec![Attachment {
        blob: sha256_id(blob),
        size: blob.len() as u64,
        type_: "text/plain".into(),
        name: Some("notes.txt".into()),
        disposition: Some(Disposition::Attachment),
        key: None,
    }]);
    let bytes = m.to_bytes();
    let sig = msgsig::sign(&bytes, &[&f.a.key]);
    let rcpt: Vec<String> = rcpt.iter().map(|s| s.to_string()).collect();
    let binding = create_binding(&bytes, &m, &sig, &rcpt, now(), &signer.key).unwrap();
    build_mime(&bytes, &m, &binding, &[blob.to_vec()]).unwrap()
}

fn check(f: &Fixture, raw: &[u8], rcpt_to: &[&str]) -> omxp::Result<omxp::tunnel::Verified> {
    let rcpt_to: Vec<String> = rcpt_to.iter().map(|s| s.to_string()).collect();
    verify(&parse(raw)?, &rcpt_to, now(), &|d| {
        f.policies.get(d).cloned()
    })
}

#[tokio::test]
async fn valid_tunnel_and_recipient_binding() {
    let f = fixture().await;
    // Latin-1 bytes in a text blob must survive unchanged (no charset decoding).
    let blob = b"caf\xe9 notes\r\n".to_vec();
    let raw = tunnel_mail(&f, &["dave@b.test"], &f.a, &blob);
    let p = parse(&raw).unwrap();
    assert_eq!(p.blobs[&sha256_id(&blob)], blob);
    let v = check(&f, &raw, &["dave@b.test"]).unwrap();
    assert_eq!(v.tunnelled, ["dave@b.test"]);

    // RCPT TO not in the binding: no omxp-tunnelled label for it.
    let v = check(&f, &raw, &["dave@b.test", "erin@b.test"]).unwrap();
    assert_eq!(
        (v.tunnelled.as_slice(), v.unbound.as_slice()),
        (
            &["dave@b.test".to_string()][..],
            &["erin@b.test".to_string()][..]
        )
    );
    assert_eq!(
        check(&f, &raw, &["erin@b.test"]).unwrap_err().code,
        Code::TunnelRecipient
    );
}

#[tokio::test]
async fn third_party_binding_and_tampering_fail() {
    let f = fixture().await;
    let blob = b"x".to_vec();
    // c.test (e.g. a bridge) may not create bindings for a.test mail.
    let raw = tunnel_mail(&f, &["dave@b.test"], &f.c, &blob);
    assert_eq!(
        check(&f, &raw, &["dave@b.test"]).unwrap_err().code,
        Code::Unauthorized
    );

    // Rewriting the binding's recipients breaks its signature.
    let raw = tunnel_mail(&f, &["dave@b.test"], &f.a, &blob);
    let mut p = parse(&raw).unwrap();
    p.binding_value["rcpt"] = serde_json::json!(["erin@b.test"]);
    p.binding.rcpt = vec!["erin@b.test".into()];
    let e = verify(&p, &["erin@b.test".into()], now(), &|d| {
        f.policies.get(d).cloned()
    })
    .unwrap_err();
    assert_eq!(e.code, Code::BadSignature);

    // A blob part whose bytes do not match its Content-ID.
    let mut p = parse(&raw).unwrap();
    p.blobs.values_mut().for_each(|b| b.push(b'!'));
    let e = verify(&p, &["dave@b.test".into()], now(), &|d| {
        f.policies.get(d).cloned()
    })
    .unwrap_err();
    assert_eq!(e.code, Code::BlobMismatch);

    // Two tunnel parts invalidate the tunnel.
    let doubled = String::from_utf8(raw).unwrap().replacen(
        "Content-Type: application/omxp-message+json",
        "Content-Type: application/omxp-tunnel+json",
        1,
    );
    assert_eq!(
        parse(doubled.as_bytes()).unwrap_err().code,
        Code::TunnelInvalid
    );
}

#[tokio::test]
async fn stale_binding_is_rejected() {
    let f = fixture().await;
    let raw = tunnel_mail(&f, &["dave@b.test"], &f.a, b"y");
    let p = parse(&raw).unwrap();
    let e = verify(&p, &["dave@b.test".into()], now() + 8 * 86400, &|d| {
        f.policies.get(d).cloned()
    })
    .unwrap_err();
    assert_eq!(e.code, Code::Stale);
}

#[test]
fn stage_verdicts() {
    use SmtpVerdict::*;
    assert_eq!(
        smtp_verdict(Some(Stage::SmtpOff), true, false, false),
        Accept(Provenance::OmxpTunnelled)
    );
    assert_eq!(
        smtp_verdict(Some(Stage::Enforce), false, true, false),
        Reject
    );
    assert_eq!(
        smtp_verdict(Some(Stage::Enforce), false, true, true),
        Accept(Provenance::SmtpAuthenticated)
    );
    assert_eq!(
        smtp_verdict(Some(Stage::SmtpOff), false, true, true),
        Reject
    );
    assert_eq!(
        smtp_verdict(Some(Stage::Prefer), false, true, false),
        Accept(Provenance::SmtpAuthenticated)
    );
    assert_eq!(
        smtp_verdict(None, false, false, false),
        Accept(Provenance::SmtpUnauthenticated)
    );
}

/// Largest realistic binding: hybrid delegate message signature, hybrid
/// binding, 25 recipients of maximum length. Must fit 32 KiB (06 §5.1). Also checks blob Content-IDs and the HTML `cid:` rewrite (06 §4).
#[tokio::test]
async fn max_size_hybrid_binding_and_blob_cids() {
    let net = Net::new();
    let a = net.pq_node("a.test").await;
    let esp = net.pq_node("esp.test").await;
    let op = net.node("op.test").await;
    a.publish(|p| {
        p.operator = Some("op.test".into());
        p.delegates = vec![Delegate {
            domain: "esp.test".into(),
            local_parts: None,
            classes: None,
            expires: None,
        }]
    });
    let policies: HashMap<String, Arc<Policy>> = [&a, &esp, &op]
        .iter()
        .map(|n| (n.domain.clone(), Arc::new(n.server.policy())))
        .collect();

    let blob = b"\x89PNG fake".to_vec();
    let id = sha256_id(&blob);
    let hex = id.trim_start_matches("sha256:");
    let mut m = message("alice@a.test", "dave@b.test", now());
    m.body.push(BodyPart {
        type_: "text/html".into(),
        content: Some(format!("<p>Hi</p><img src=\"cid:{id}\">")),
        blob: None,
        lang: None,
        key: None,
    });
    m.attachments = Some(vec![Attachment {
        blob: id.clone(),
        size: blob.len() as u64,
        type_: "image/png".into(),
        name: None,
        disposition: Some(Disposition::Inline),
        key: None,
    }]);
    let bytes = m.to_bytes();
    let sig = msgsig::sign(&bytes, &[&esp.key]);
    // 25 recipients of the maximum address length (254 octets, RFC 5321).
    let domain = format!("{0}.{0}.{1}.test", "l".repeat(63), "l".repeat(56));
    let rcpt: Vec<String> = (0..25)
        .map(|i| format!("{i:02}{}@{domain}", "x".repeat(62)))
        .collect();
    assert_eq!(rcpt[0].len(), 254);
    let binding = create_binding(&bytes, &m, &sig, &rcpt, now(), &esp.key).unwrap();
    let size = serde_json::to_vec(&binding).unwrap().len();
    assert!(size <= MAX_BINDING, "binding is {size} bytes");

    let raw = build_mime(&bytes, &m, &binding, std::slice::from_ref(&blob)).unwrap();
    let text = String::from_utf8(raw.clone()).unwrap();
    assert!(text.contains(&format!("Content-ID: <{hex}@blob.omxp.invalid>")));
    let legacy = mail_parser::MessageParser::default().parse(&raw).unwrap();
    let html = legacy.body_html(0).unwrap();
    assert!(
        html.contains(&format!("src=\"cid:{hex}@blob.omxp.invalid\"")),
        "{html}"
    );
    let p = parse(&raw).unwrap();
    assert_eq!(p.blobs[&id], blob);
    let v = verify(&p, &[rcpt[0].clone()], now(), &|d| policies.get(d).cloned()).unwrap();
    assert_eq!(v.tunnelled, [rcpt[0].clone()]);

    // The author's critical pq-sig binds its Ed25519-only operator too.
    let by_op = create_binding(&bytes, &m, &sig, &rcpt, now(), &op.key).unwrap();
    let p = parse(&build_mime(&bytes, &m, &by_op, &[blob]).unwrap()).unwrap();
    let e = verify(&p, &[rcpt[0].clone()], now(), &|d| policies.get(d).cloned()).unwrap_err();
    assert_eq!(e.code, Code::MissingSignature);
}
