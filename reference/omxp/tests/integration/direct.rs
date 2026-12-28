//! Direct path after introduction (10 §4.4): candidate lists.

use omxp::Code;
use omxp::direct::{Candidate, CandidateType, create, usable, verify};
use omxp::keys::KeyPair;
use omxp::model::Policy;
use omxp::vectors::NOW;
use std::path::PathBuf;

const S: [u8; 32] = [1; 32];

fn policy(d: &str) -> Policy {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../test-vectors/policy/{d}.json"));
    Policy::parse(&std::fs::read(p).unwrap(), d).unwrap()
}

fn cand(type_: CandidateType, address: &str, priority: u16) -> Candidate {
    Candidate {
        type_,
        address: address.into(),
        priority,
    }
}

fn list() -> Vec<Candidate> {
    vec![
        cand(CandidateType::Reflexive, "203.0.113.9:50123", 100),
        cand(CandidateType::Host, "[2001:db8::25]:4433", 200),
    ]
}

fn a1() -> KeyPair {
    KeyPair::insecure_test_key("a.test", "k1")
}

#[test]
fn round_trip_and_bindings() {
    let (pa, pb) = (policy("a.test"), policy("b.test"));
    let l = create("b.test", &S, &list(), NOW, NOW + 120, &a1()).unwrap();
    assert_eq!(verify(&l, &pa, "b.test", &S, NOW).unwrap(), list());
    let err = |r: omxp::Result<Vec<Candidate>>| r.unwrap_err().code;
    // Other session, other receiver, reflected to the signer, wrong peer.
    assert_eq!(
        err(verify(&l, &pa, "b.test", &[2; 32], NOW)),
        Code::DirectPathSession
    );
    assert_eq!(
        err(verify(&l, &pa, "c.test", &S, NOW)),
        Code::DirectPathSession
    );
    assert_eq!(err(verify(&l, &pb, "a.test", &S, NOW)), Code::Unauthorized);
    // Clock skew of 300 s both ways.
    assert!(verify(&l, &pa, "b.test", &S, NOW + 420).is_ok());
    assert_eq!(
        err(verify(&l, &pa, "b.test", &S, NOW + 421)),
        Code::HopClockSkew
    );
    assert_eq!(
        err(verify(&l, &pa, "b.test", &S, NOW - 301)),
        Code::HopClockSkew
    );
}

#[test]
fn field_rules() {
    let pa = policy("a.test");
    let err = |c: &[Candidate], exp: i64| {
        let l = create("b.test", &S, c, NOW, NOW + exp, &a1()).unwrap();
        verify(&l, &pa, "b.test", &S, NOW).unwrap_err().code
    };
    assert_eq!(err(&list(), 301), Code::Schema);
    assert_eq!(err(&list(), 0), Code::Schema);
    assert_eq!(err(&[], 60), Code::Schema);
    let nine: Vec<_> = (0..9)
        .map(|i| cand(CandidateType::Host, &format!("[2001:db8::{i}]:4433"), 1))
        .collect();
    assert_eq!(err(&nine, 60), Code::Schema);
    for bad in [
        "mx.a.test:4433",
        "203.0.113.9:0",
        "[fe80::1%eth0]:4433",
        "203.0.113.9",
    ] {
        assert_eq!(
            err(&[cand(CandidateType::Host, bad, 1)], 60),
            Code::Schema,
            "{bad}"
        );
    }
    let dup = [list()[0].clone(), list()[0].clone()];
    assert_eq!(err(&dup, 60), Code::Schema);
    // Signed by a key without `hop` use is caught by the signature check.
    let rc = KeyPair::insecure_test_key("a.test", "rcpt1");
    let l = create("b.test", &S, &list(), NOW, NOW + 60, &rc).unwrap();
    assert_eq!(
        verify(&l, &pa, "b.test", &S, NOW).unwrap_err().code,
        Code::WrongKeyUse
    );
}

#[test]
fn usable_filters_and_orders() {
    let c = [
        cand(CandidateType::Host, "192.168.1.5:4433", 300),
        cand(CandidateType::Reflexive, "198.51.100.7:53", 250),
        cand(CandidateType::Host, "[2001:db8::25]:4433", 200),
        cand(CandidateType::Reflexive, "203.0.113.9:443", 100),
    ];
    // Documentation and private ranges are not global: nothing without allowlist.
    assert!(usable(&c, &[]).is_empty());
    let allow =
        ["192.168.1.5", "198.51.100.7", "2001:db8::25", "203.0.113.9"].map(|a| a.parse().unwrap());
    let got: Vec<String> = usable(&c, &allow).iter().map(|a| a.to_string()).collect();
    assert_eq!(
        got,
        ["192.168.1.5:4433", "[2001:db8::25]:4433", "203.0.113.9:443"]
    );
}
