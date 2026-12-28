//! The checked-in vectors are exactly what `gen-vectors` produces, and they verify.
use omxp::model::Policy;
use omxp::vectors::{self, policy_map};
use std::collections::HashMap;
use std::path::PathBuf;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors")
}

#[test]
fn vectors_are_up_to_date_and_verify() {
    let files: HashMap<String, Vec<u8>> = vectors::generate().unwrap().into_iter().collect();
    for (path, bytes) in &files {
        let on_disk = std::fs::read(dir().join(path))
            .unwrap_or_else(|_| panic!("{path} missing: run `cargo run --bin gen-vectors`"));
        assert!(
            on_disk == *bytes,
            "{path} is stale: run `cargo run --bin gen-vectors`"
        );
    }
    vectors::check_positive(&files).unwrap();
    let pol = policy_map(
        &["a.test", "b.test", "c.test", "pq.test"]
            .map(|d| Policy::parse(&files[&format!("policy/{d}.json")], d).unwrap()),
    );
    let mut negatives = 0;
    for entry in std::fs::read_dir(dir().join("negative")).unwrap() {
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
        let err = vectors::run_negative(&v, &pol).expect_err("negative vector must fail");
        assert_eq!(err.code.as_str(), v["expect"].as_str().unwrap());
        negatives += 1;
    }
    assert!(negatives >= 20);
}
