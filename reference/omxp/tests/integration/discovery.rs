//! Pinning, stages, downgrade attempts, key continuity and fetch hardening.

use omxp::dane::Tlsa;
use omxp::discovery::{DnsAnswer, Route, is_global, may_fallback_to_smtp};
use omxp::keys::{KeyPair, endorse, sign_policy};
use omxp::model::{KeyUse, Stage};
use omxp::testing::Net;
use omxp::{Code, now};
use std::net::{IpAddr, SocketAddr};

fn stage(r: &Route) -> Option<Stage> {
    match r {
        Route::Omxp(p) => Some(p.stage),
        _ => None,
    }
}

#[tokio::test]
async fn pin_survives_removed_record_and_dnssec_failure_blocks_smtp() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let _b = net.node("b.test").await;
    let d = &a.client.discovery;
    assert_eq!(stage(&d.route("b.test", now()).await), Some(Stage::Coexist));
    // An on-path attacker deletes the record: the pin wins (01 §2.3).
    net.dns
        .set_svcb("_omxp.b.test", DnsAnswer::insecure(vec![]));
    assert_eq!(stage(&d.route("b.test", now()).await), Some(Stage::Coexist));
    // ... until the pin expires.
    assert!(matches!(
        d.route("b.test", now() + 86_401).await,
        Route::Smtp
    ));
    // A signed zone that fails validation never yields SMTP.
    net.dns.set_svcb("_omxp.b.test", DnsAnswer::Bogus);
    assert!(matches!(d.route("b.test", now()).await, Route::Retry(e) if e.code == Code::Dnssec));
}

#[tokio::test]
async fn testing_stage_is_not_pinned_and_allows_fallback() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let _t = net.node_with("t.test", |p| p.stage = Stage::Testing).await;
    let d = &a.client.discovery;
    let Route::Omxp(p) = d.route("t.test", now()).await else {
        panic!("omxp expected")
    };
    assert!(may_fallback_to_smtp(&p));
    net.dns.set_svcb("_omxp.t.test", DnsAnswer::secure(vec![]));
    assert!(matches!(d.route("t.test", now()).await, Route::Smtp));
    // No record at all: SMTP.
    assert!(matches!(d.route("unknown.test", now()).await, Route::Smtp));
}

#[tokio::test]
async fn downgrade_by_foreign_policy_is_refused_but_signed_unpin_works() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let d = &a.client.discovery;
    d.route("b.test", now()).await;

    // Whoever serves omxp.b.test with other keys cannot lower the stage.
    let attacker = KeyPair::insecure_test_key("b.test", "evil");
    let mut forged = b.server.policy();
    forged.stage = Stage::None;
    forged.keys = vec![attacker.policy_key(&[KeyUse::Message, KeyUse::Hop, KeyUse::Receipt])];
    sign_policy(&mut forged, &[&attacker]).unwrap();
    b.server.set_policy(forged);
    assert_eq!(
        d.refresh("b.test", now()).await.unwrap_err().code,
        Code::KeyChange
    );
    assert_eq!(d.cached("b.test").unwrap().policy.stage, Stage::Coexist);
    // A refresh due after half of maxAge falls back to the pin.
    assert_eq!(
        stage(&d.route("b.test", now() + 50_000).await),
        Some(Stage::Coexist)
    );

    // The real domain, signing with its cached key, may unpin at once.
    b.publish(|p| {
        p.keys = vec![
            b.key.policy_key(&[KeyUse::Message, KeyUse::Hop]),
            b.receipt_key.policy_key(&[KeyUse::Receipt]),
        ];
        p.stage = Stage::None;
    });
    d.refresh("b.test", now()).await.unwrap();
    assert!(matches!(d.route("b.test", now()).await, Route::Smtp));
}

#[tokio::test]
async fn rotation_with_endorsement_keeps_continuity() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let d = &a.client.discovery;
    d.route("b.test", now()).await;

    let k2 = KeyPair::insecure_test_key("b.test", "k2");
    let mut new_key = k2.policy_key(&[KeyUse::Message, KeyUse::Hop]);
    endorse(&mut new_key, &b.key).unwrap();
    b.publish(|p| p.keys.push(new_key.clone()));
    d.refresh("b.test", now()).await.unwrap();

    let endorsed = b.server.policy();

    // Switch: only k2 left, document signed by k2, k1 retired.
    let mut p = b.server.policy();
    p.issued = omxp::format_time(now() + 10);
    let mut old = p.keys.remove(0);
    old.valid_from = Some("2026-01-01T00:00:00Z".into());
    old.valid_until = Some(omxp::format_time(now()));
    p.retired.push(old);
    sign_policy(&mut p, &[&k2]).unwrap();
    b.server.set_policy(p);
    let fresh = d.refresh("b.test", now()).await.unwrap();
    assert!(fresh.policy.keys.iter().any(|k| k.kid == "k2"));

    // Replaying the older, validly signed policy fails continuity (rule 3).
    b.server.set_policy(endorsed);
    assert_eq!(
        d.refresh("b.test", now()).await.unwrap_err().code,
        Code::KeyChange
    );
    assert!(
        d.cached("b.test")
            .unwrap()
            .policy
            .retired
            .iter()
            .any(|k| k.kid == "k1")
    );

    // A key that is neither cached nor endorsed breaks continuity, even when
    // the document is signed by a cached key.
    let k3 = KeyPair::insecure_test_key("b.test", "k3");
    let mut p = b.server.policy();
    p.issued = omxp::format_time(now() + 20);
    p.keys.push(k3.policy_key(&[KeyUse::Hop]));
    sign_policy(&mut p, &[&k2]).unwrap();
    b.server.set_policy(p);
    assert_eq!(
        d.refresh("b.test", now()).await.unwrap_err().code,
        Code::KeyChange
    );
}

#[tokio::test]
async fn receiver_defers_deliveries_signed_with_discontinuous_keys() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let _b = net.node("b.test").await;
    let m = omxp::testing::message("alice@a.test", "bob@b.test", now());
    let bytes = m.to_bytes();
    let sig = omxp::msgsig::sign(&bytes, &[&a.key]);
    let rcpt = vec!["bob@b.test".to_string()];
    let out = omxp::client::Outgoing {
        message: &bytes,
        signature: &sig,
        rcpt: &rcpt,
        blobs: &[],
    };
    a.client.deliver(&out).await.unwrap();

    // a.test "loses" its keys and starts over with k9.
    let k9 = KeyPair::insecure_test_key("a.test", "k9");
    let mut p = a.server.policy();
    p.keys = vec![
        k9.policy_key(&[KeyUse::Message, KeyUse::Hop]),
        a.receipt_key.policy_key(&[KeyUse::Receipt]),
    ];
    sign_policy(&mut p, &[&k9]).unwrap();
    a.server.set_policy(p);
    let fresh_client = omxp::client::Client::new(k9.clone(), a.client.discovery.clone());
    let m = omxp::testing::message("alice@a.test", "bob@b.test", now());
    let bytes = m.to_bytes();
    let sig = omxp::msgsig::sign(&bytes, &[&k9]);
    let out = omxp::client::Outgoing {
        message: &bytes,
        signature: &sig,
        rcpt: &rcpt,
        blobs: &[],
    };
    let err = fresh_client.deliver(&out).await.unwrap_err();
    assert_eq!((err.code, err.status), (Code::KeyChange, Some(503)));
    assert!(err.retryable());
}

#[tokio::test]
async fn fetch_hardening() {
    let net = Net::new();
    let a = net.node("a.test").await;
    let d = &a.client.discovery;
    // omxp.x.test resolves to a documentation address: never connected.
    net.dns
        .set_svcb("_omxp.x.test", DnsAnswer::insecure(vec![]));
    net.dns.set_host(
        "omxp.x.test",
        vec![SocketAddr::new("192.0.2.10".parse().unwrap(), 443)],
    );
    let e = d.fetch("x.test", now()).await.unwrap_err();
    assert_eq!(e.code, Code::PolicyFetch);
    // Negative-cached: the second attempt does not even connect.
    assert!(
        d.fetch("x.test", now())
            .await
            .unwrap_err()
            .detail
            .contains("negative-cached")
    );
    for ip in [
        "10.1.2.3",
        "127.0.0.1",
        "100.64.0.1",
        "169.254.1.1",
        "198.51.100.7",
        "203.0.113.9",
        "::1",
        "fd00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(!is_global(ip.parse::<IpAddr>().unwrap()), "{ip}");
    }
    for ip in ["8.8.8.8", "2a00:1450::1"] {
        assert!(is_global(ip.parse::<IpAddr>().unwrap()), "{ip}");
    }
}

#[tokio::test]
async fn policy_document_rules() {
    let net = Net::new();
    let b = net.node("b.test").await;
    let p = b.server.policy();
    let bytes = serde_json::to_vec(&p).unwrap();
    omxp::model::Policy::parse(&bytes, "b.test").unwrap();
    // Fetched for another domain.
    assert_eq!(
        omxp::model::Policy::parse(&bytes, "c.test")
            .unwrap_err()
            .code,
        Code::PolicyInvalid
    );
    // Any change after signing breaks the self-signature.
    let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    v["maxAge"] = 31_557_600.into();
    let e = omxp::model::Policy::parse(&serde_json::to_vec(&v).unwrap(), "b.test").unwrap_err();
    assert!(e.detail.contains("bad-signature"), "{e}");
    // Too large.
    let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    v["x-pad:pad"] = "x".repeat(270_000).into();
    let e = omxp::model::Policy::parse(&serde_json::to_vec(&v).unwrap(), "b.test").unwrap_err();
    assert!(e.detail.contains("too-large"), "{e}");
}

/// `3 1 1` for a certificate: DANE-EE, SubjectPublicKeyInfo, SHA-256.
pub(crate) fn tlsa_311(cert: &[u8]) -> Tlsa {
    use sha2::Digest;
    let (_, c) = x509_parser::parse_x509_certificate(cert).unwrap();
    Tlsa {
        usage: 3,
        selector: 1,
        mtype: 1,
        data: sha2::Sha256::digest(c.tbs_certificate.subject_pki.raw).to_vec(),
    }
}

/// 12 §2: TLSA authenticates the policy host on a secure chain, a mismatch
/// fails the fetch whatever the WebPKI says, and an unvalidated chain or
/// TLSA answer fails it too; an insecure TLSA answer is ignored.
#[tokio::test]
async fn dane_authenticates_the_policy_host() {
    let net = Net::new();
    let b = net.node("b.test").await;
    let host = "omxp.b.test";
    let name = "_443._tcp.omxp.b.test";
    let wrong = Tlsa {
        data: vec![0; 32],
        ..tlsa_311(&b.cert)
    };
    let ca_200 = Tlsa {
        usage: 2,
        selector: 0,
        mtype: 0,
        data: net.ca_der.clone(),
    };
    let fetch = |chain: DnsAnswer<String>, tlsa: Vec<(&str, DnsAnswer<Tlsa>)>| {
        net.dns.set_chain(host, chain);
        for n in [name, "_443._tcp.tenant.hoster.test"] {
            net.dns.set_tlsa(n, DnsAnswer::insecure(vec![]));
        }
        for (n, a) in tlsa {
            net.dns.set_tlsa(n, a);
        }
        // A fresh cache each time: no negative caching between cases.
        let d = net.discovery();
        async move {
            d.fetch("b.test", now())
                .await
                .map(|_| ())
                .map_err(|e| e.code)
        }
    };
    let secure = || DnsAnswer::secure(vec![]);
    let tlsa = |usage, selector, mtype, data| Tlsa {
        usage,
        selector,
        mtype,
        data,
    };
    let spki = |der: &[u8]| {
        let (_, c) = x509_parser::parse_x509_certificate(der).unwrap();
        c.tbs_certificate.subject_pki.raw.to_vec()
    };
    use sha2::Digest;
    let foreign_ca = Net::new().ca_der;
    // Rule 1: DANE-EE and DANE-TA match, the TA also as the CA the server
    // sends in its chain.
    for (rec, want) in [
        (tlsa_311(&b.cert), Ok(())),
        (ca_200.clone(), Ok(())),
        (tlsa(3, 0, 0, b.cert.clone()), Ok(())),
        (
            tlsa(2, 1, 1, sha2::Sha256::digest(spki(&net.ca_der)).to_vec()),
            Ok(()),
        ),
        (
            tlsa(2, 0, 2, sha2::Sha512::digest(&net.ca_der).to_vec()),
            Ok(()),
        ),
        (
            tlsa(2, 1, 1, sha2::Sha256::digest(spki(&foreign_ca)).to_vec()),
            Err(Code::PolicyFetch),
        ),
    ] {
        let got = fetch(secure(), vec![(name, DnsAnswer::secure(vec![rec]))]).await;
        assert_eq!(got, want);
    }
    // Mismatch: the valid WebPKI certificate does not override it.
    let got = fetch(
        secure(),
        vec![(name, DnsAnswer::secure(vec![wrong.clone()]))],
    )
    .await;
    assert_eq!(got, Err(Code::PolicyFetch));
    // Records only of unsupported usages count as absent (rule 2).
    let pkix = Tlsa {
        usage: 1,
        ..wrong.clone()
    };
    let got = fetch(secure(), vec![(name, DnsAnswer::secure(vec![pkix]))]).await;
    assert_eq!(got, Ok(()));
    // CNAME to a hoster: TLSA at the target first (RFC 7671 §7).
    let cname = DnsAnswer::secure(vec!["tenant.hoster.test".to_string()]);
    let got = fetch(
        cname.clone(),
        vec![
            (
                "_443._tcp.tenant.hoster.test",
                DnsAnswer::secure(vec![wrong.clone()]),
            ),
            (name, DnsAnswer::secure(vec![tlsa_311(&b.cert)])),
        ],
    )
    .await;
    assert_eq!(got, Err(Code::PolicyFetch));
    let got = fetch(
        cname,
        vec![(name, DnsAnswer::secure(vec![tlsa_311(&b.cert)]))],
    )
    .await;
    assert_eq!(got, Ok(()));
    // Rule 3: bogus or indeterminate chain or TLSA answer.
    for (chain, tlsa) in [
        (DnsAnswer::Bogus, DnsAnswer::secure(vec![])),
        (DnsAnswer::Indeterminate, DnsAnswer::secure(vec![])),
        (secure(), DnsAnswer::Bogus),
        (secure(), DnsAnswer::Indeterminate),
    ] {
        assert_eq!(fetch(chain, vec![(name, tlsa)]).await, Err(Code::Dnssec));
    }
    // Rule 4: insecure chain or insecure TLSA answer, WebPKI only.
    let got = fetch(DnsAnswer::insecure(vec![]), vec![(name, DnsAnswer::Bogus)]).await;
    assert_eq!(got, Ok(()));
    let got = fetch(secure(), vec![(name, DnsAnswer::insecure(vec![wrong]))]).await;
    assert_eq!(got, Ok(()));
}

/// RFC 9460 §2.5.1: an AliasMode record with target "." means no service,
/// also next to ServiceMode records, which are then ignored (§2.4.1).
#[tokio::test]
async fn alias_to_root_means_no_omxp() {
    let net = Net::new();
    let rec = |priority, target: &str| omxp::discovery::Svcb {
        priority,
        target: target.into(),
        port: None,
    };
    net.dns
        .set_svcb("_omxp.c.test", DnsAnswer::insecure(vec![rec(0, ".")]));
    net.dns.set_svcb(
        "_omxp.d.test",
        DnsAnswer::insecure(vec![rec(1, "mx.d.test"), rec(0, ".")]),
    );
    let d = net.discovery();
    assert_eq!(d.target("c.test").await.unwrap(), None);
    assert_eq!(d.target("d.test").await.unwrap(), None);
}
