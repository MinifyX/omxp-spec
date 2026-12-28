//! The conformance suite (src/conformance.rs) against the in-process reference.

use omxp::client::Client;
use omxp::conformance::{Context, Outcome, run};
use omxp::testing::Net;

#[tokio::test]
async fn reference_server_passes_the_conformance_suite() {
    let net = Net::new();
    let sender = net.node("a.test").await;
    let _target = net.node("b.test").await;
    let ctx = Context {
        client: Client::new(sender.key.clone(), net.discovery()),
        target: "b.test".into(),
        rcpt: "bob@b.test".into(),
    };
    let results = run(&ctx).await;
    let unexpected: Vec<_> = results
        .iter()
        .filter(|(_, o)| !matches!(o, Outcome::Pass(_)))
        .map(|(c, o)| format!("{}: {o:?}", c.name))
        .collect();
    assert!(unexpected.is_empty(), "{unexpected:#?}");
    assert!(results.len() >= 12);
}
