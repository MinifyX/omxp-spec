//! Transparency log server, automatic logging, monitoring and gossip (12 §3,
//! §7 to §9), with logs on 127.0.0.1 over TLS.

use omxp::discovery::{Discovery, FakeDns, Mode};
use omxp::keys::{KeyPair, endorse, sign_policy, verify_policy_signatures};
use omxp::log::{AddKeySet, Alarm, Logger};
use omxp::model::{KeyUse, PolicySig};
use omxp::testing::Net;
use omxp::transparency::{
    KeySet, LOG_GOSSIP, LogInfo, LogList, LogState, MemoryLog, check_consistency, entry_bytes,
    key_set, leaf_hash,
};
use omxp::{Code, Context, b64u, format_time, hex, now, random_bytes};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A fresh directory under the target's tmp dir, removed on drop.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new() -> TmpDir {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("log-{}", hex(&random_bytes::<8>())));
        TmpDir(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn entry(domain: &str, kid: &str, t: i64) -> KeySet {
    KeySet {
        omxp: 1,
        type_: "key-set".into(),
        domain: domain.into(),
        issued: format_time(t),
        keys: KeyPair::insecure_test_key(domain, kid).policy_keys(&[KeyUse::Message]),
    }
}

fn signed(e: &KeySet, key: &KeyPair) -> Vec<u8> {
    let sig = key.sign_ctx(Context::KeySet, entry_bytes(e).unwrap().as_bytes());
    serde_json::to_vec(&AddKeySet {
        entry: e.clone(),
        signatures: vec![PolicySig {
            kid: key.kid.clone(),
            sig: b64u(&sig),
        }],
    })
    .unwrap()
}

async fn post(d: &Discovery, url: &str, body: Vec<u8>) -> u16 {
    let url = format!("{url}/add-key-set");
    let http = d.http_for(&url).await.unwrap();
    let r = http.post(&url).body(body).send().await.unwrap();
    r.status().as_u16()
}

#[tokio::test]
async fn domain_logs_its_key_sets_and_peers_accept_the_proofs() {
    let net = Net::new();
    let (d1, d2) = (TmpDir::new(), TmpDir::new());
    let (l1, l2) = (
        net.log("log1.test", &d1.0).await,
        net.log("log2.test", &d2.0).await,
    );
    let list = LogList {
        updated: None,
        logs: vec![l1.info("One"), l2.info("Two")],
    };
    let a = net.node("a.test").await;
    let b = net
        .node_with("b.test", |p| p.extensions = Some(vec![LOG_GOSSIP.into()]))
        .await;
    let logger = Logger::new(list.clone(), vec![a.key.clone()]);
    let t = now();

    // Submitted, but not in a published tree head yet: no proofs.
    assert!(!logger.run(&a.server, t).await.unwrap());
    assert!(a.server.policy().transparency.is_empty());
    for l in [&l1, &l2] {
        assert_eq!(l.server.log.publish(t).unwrap().unwrap().tree_size, 1);
        // At most one head per interval (fixed times).
        assert!(l.server.log.publish(t).unwrap().is_none());
    }
    assert!(logger.run(&a.server, t).await.unwrap());
    assert_eq!(a.server.policy().transparency.len(), 2);
    assert!(!logger.run(&a.server, t).await.unwrap(), "nothing new");

    b.server.discovery.set_logs(list.clone());
    let c = b.server.discovery.refresh("a.test", t).await.unwrap();
    assert!(c.log_confirmed && c.passed);
    assert!(logger.monitor(&a.server, t).await.is_empty());

    // A log refuses a key set not signed by a key of the policy it fetches.
    let evil = KeyPair::insecure_test_key("a.test", "evil");
    let planted = signed(&entry("a.test", "evil", t), &evil);
    assert_eq!(post(&a.server.discovery, &l1.url, planted).await, 403);

    // Gossip: a learns b's tree heads, all consistent.
    a.server.discovery.set_logs(list.clone());
    assert!(a.client.gossip("b.test").await.unwrap().is_empty());
    assert_eq!(a.server.discovery.tree_heads().len(), 2);

    // A key change is logged at once; proofs of the old set are dropped.
    let k2 = KeyPair::insecure_test_key("a.test", "k2");
    let mut k2 = k2.policy_key(&[KeyUse::Message]);
    endorse(&mut k2, &a.key).unwrap();
    a.publish(|p| p.keys.push(k2));
    assert!(logger.run(&a.server, t + 1).await.unwrap());
    assert!(a.server.policy().transparency.is_empty());
    for l in [&l1, &l2] {
        assert_eq!(l.server.log.publish(t + 1).unwrap().unwrap().tree_size, 2);
    }
    assert!(logger.run(&a.server, t + 1).await.unwrap());
    let p = a.server.policy();
    assert_eq!(p.transparency.len(), 2);
    assert!(p.transparency.iter().all(|x| x.tree_head.tree_size == 2));
    let c = b.server.discovery.refresh("a.test", t + 1).await.unwrap();
    assert!(c.passed);
    // The two heads of each log b has seen are consistent.
    assert!(b.server.discovery.check_logs(t + 1).await.is_empty());
}

#[tokio::test]
async fn log_survives_a_restart() {
    let net = Net::new();
    let dir = TmpDir::new();
    let t = now();
    let (e1, e2) = (entry("a.test", "k1", t), entry("b.test", "k1", t));
    let (h1, head) = {
        let l = net.log("log1.test", &dir.0).await;
        let h1 = l.server.log.add(&e1).unwrap();
        assert_eq!(l.server.log.add(&e1).unwrap(), h1, "same entry, same leaf");
        l.server.log.add(&e2).unwrap();
        (h1, l.server.log.publish(t).unwrap().unwrap())
    };
    // A crash in the middle of an append leaves a torn line.
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.0.join("entries.jsonl"))
        .unwrap();
    std::io::Write::write_all(&mut f, b"{\"omxp\":1,").unwrap();

    let l = net.log("log1.test", &dir.0).await;
    assert_eq!(l.server.log.tree_head().unwrap(), head);
    assert_eq!(l.server.log.proof(&h1).unwrap().tree_head, head);
    let e3 = entry("c.test", "k1", t);
    let h3 = l.server.log.add(&e3).unwrap();
    assert!(l.server.log.proof(&h3).is_none(), "not merged yet");
    let head2 = l.server.log.publish(t + 1).unwrap().unwrap();
    assert_eq!(head2.tree_size, 3);
    assert_eq!(l.server.log.proof(&h3).unwrap().leaf_index, 2);

    // Consistency over HTTP between the head before and after the restart.
    let list = LogList {
        updated: None,
        logs: vec![l.info("One")],
    };
    let d = net.discovery();
    d.set_logs(list.clone());
    assert!(d.observe_head(&head, t).is_none());
    assert!(d.observe_head(&head2, t).is_none());
    assert!(d.check_logs(t + 1).await.is_empty());
    let path = l.server.log.consistency(2, 3).unwrap();
    check_consistency(&head, &head2, &path, &list, t + 1).unwrap();
    assert_eq!(
        l.server.log.entries(0, 2).unwrap(),
        [e1, e2, e3].map(|e| serde_json::to_value(e).unwrap())
    );
    assert!(
        l.server.log.entries(0, 3).is_err(),
        "beyond the published head"
    );
}

#[tokio::test]
async fn forked_log_stops_counting() {
    let net = Net::new();
    let dir = TmpDir::new();
    let l = net.log("log1.test", &dir.0).await;
    let t = now();
    let es: Vec<KeySet> = ["a.test", "b.test", "c.test", "d.test"]
        .iter()
        .map(|d| entry(d, "k1", t))
        .collect();
    l.server.log.add(&es[0]).unwrap();
    l.server.log.add(&es[1]).unwrap();
    let h2 = l.server.log.publish(t).unwrap().unwrap();
    l.server.log.add(&es[2]).unwrap();
    l.server.log.add(&es[3]).unwrap();
    let h4 = l.server.log.publish(t + 1).unwrap().unwrap();
    // The same log key signs another tree for a victim (split view).
    let mut fork = MemoryLog::new(KeyPair::insecure_test_key("log1.test", "log"));
    for e in [&es[0], &entry("a.test", "evil", t), &es[2]] {
        fork.add(e).unwrap();
    }
    let list = LogList {
        updated: None,
        logs: vec![l.info("One")],
    };

    // Different sizes: only a consistency proof from the log reveals it.
    let d = net.discovery();
    d.set_logs(list.clone());
    for th in [&h2, &h4, &fork.tree_head(3, t).unwrap()] {
        assert!(d.observe_head(th, t + 1).is_none());
    }
    let forks = d.check_logs(t + 1).await;
    assert_eq!(forks.len(), 1);
    assert_eq!(forks[0].0.tree_size, 3);
    assert_eq!(d.log_list().logs[0].state, LogState::Retired);
    assert_eq!(d.forks().len(), 1);

    // Same size, different root: a fork without asking the log.
    let d = net.discovery();
    d.set_logs(list);
    assert!(d.observe_head(&h2, t).is_none());
    let f = d.observe_head(&fork.tree_head(2, t).unwrap(), t).unwrap();
    assert_eq!((f.0.tree_size, f.1.tree_size), (2, 2));
    assert_eq!(d.log_list().logs[0].state, LogState::Retired);
}

#[tokio::test]
async fn monitor_alarms_on_a_foreign_key_for_the_own_domain() {
    let net = Net::new();
    let dir = TmpDir::new();
    // The log sees no policy for a.test (its vantage point is hijacked or
    // the domain is new), so it admits key sets signed by their own keys.
    let blind = Arc::new(Discovery::new(
        Arc::new(FakeDns::default()),
        &net.http_config(),
    ));
    let l = net.log_with("log1.test", &dir.0, blind).await;
    let list = LogList {
        updated: None,
        logs: vec![l.info("One")],
    };
    let a = net.node("a.test").await;
    let logger = Logger::new(list, vec![a.key.clone()]);
    let t = now();
    logger.run(&a.server, t).await.unwrap();
    let evil = KeyPair::insecure_test_key("a.test", "evil");
    let planted = entry("a.test", "evil", t);
    assert_eq!(
        post(&a.server.discovery, &l.url, signed(&planted, &evil)).await,
        202
    );
    // Another domain's key set is none of a's business.
    let other = KeyPair::insecure_test_key("b.test", "k1");
    let b_entry = entry("b.test", "k1", t);
    assert_eq!(
        post(&a.server.discovery, &l.url, signed(&b_entry, &other)).await,
        202
    );
    l.server.log.publish(t).unwrap().unwrap();

    let alarms = logger.monitor(&a.server, t).await;
    assert_eq!(
        alarms,
        vec![Alarm::ForeignKeySet {
            log: l.server.log.id(),
            index: 1,
            entry: planted.clone(),
        }]
    );
    assert_eq!(
        leaf_hash(entry_bytes(&planted).unwrap().as_bytes()),
        leaf_hash(
            omxp::jcs::canonicalize(&l.server.log.entries(1, 1).unwrap()[0])
                .unwrap()
                .as_bytes()
        )
    );
    // Entries already read are not reported again.
    assert!(logger.monitor(&a.server, t).await.is_empty());
}

#[tokio::test]
async fn audit_mode_accepts_failures_but_keeps_no_downgrade() {
    let net = Net::new();
    let (mut l1, mut l2, list) = crate::transparency::two_logs();
    let a = net.node_with("a.test", |p| p.max_age = 30 * 86_400).await;
    let d = net.discovery();
    d.set_mode(Mode::Audit, list.clone());
    let t = now();

    // No proofs: accepted with the normal pin and no warning, recorded.
    let c = d.refresh("a.test", t).await.unwrap();
    assert!(c.log_confirmed && !c.passed);
    assert_eq!(c.expires(), t + 30 * 86_400);

    let p = a.server.policy();
    a.publish(|q| q.transparency = crate::transparency::prove(&mut l1, &mut l2, &p));
    assert!(d.refresh("a.test", t).await.unwrap().passed);

    // Proofs dropped: refused over the pin taken with a passing check.
    a.publish(|q| q.transparency.clear());
    let e = d.refresh("a.test", t).await.unwrap_err();
    assert_eq!(e.code, Code::TransparencyMissing);

    // Mode off drops that pin, so the next fetch is a first contact.
    d.set_mode(Mode::Off, LogList::default());
    assert!(d.cached("a.test").is_none());
}

#[tokio::test]
async fn logger_signs_with_the_keys_of_a_rotation() {
    let net = Net::new();
    let dir = TmpDir::new();
    let l = net.log("log1.test", &dir.0).await;
    let list = LogList {
        updated: None,
        logs: vec![l.info("One")],
    };
    let a = net.node("a.test").await;
    let k2 = KeyPair::insecure_test_key("a.test", "k2");
    let logger = Logger::new(list, vec![a.key.clone(), k2.clone()]);
    let t = now();
    let sign = |edit: &dyn Fn(&mut omxp::model::Policy), t: i64, keys: &[&KeyPair]| {
        let mut p = a.server.policy();
        p.issued = format_time(t);
        edit(&mut p);
        sign_policy(&mut p, keys).unwrap();
        a.server.set_policy(p);
    };
    let kids = |p: &omxp::model::Policy| {
        p.signatures
            .iter()
            .map(|s| s.kid.clone())
            .collect::<Vec<_>>()
    };

    // Old and new key both sign: the republished policy keeps both.
    let mut new = k2.policy_key(&[KeyUse::Message, KeyUse::Hop]);
    endorse(&mut new, &a.key).unwrap();
    sign(&|p| p.keys.push(new.clone()), t + 1, &[&a.key, &k2]);
    logger.run(&a.server, t + 1).await.unwrap();
    l.server.log.publish(t + 1).unwrap().unwrap();
    assert!(logger.run(&a.server, t + 1).await.unwrap());
    let p = a.server.policy();
    assert_eq!(kids(&p), ["k1", "k2"]);
    verify_policy_signatures(&p, &p).unwrap();

    // The old key retires and only the new one signs.
    sign(
        &|p| {
            let mut old = p.keys.remove(0);
            old.endorsement = None;
            old.valid_from = Some(format_time(t - 86_400));
            old.valid_until = Some(format_time(t + 2));
            p.retired.push(old);
        },
        t + 2,
        &[&k2],
    );
    assert!(
        logger.run(&a.server, t + 2).await.unwrap(),
        "proofs dropped"
    );
    l.server.log.publish(t + 2).unwrap().unwrap();
    assert!(logger.run(&a.server, t + 2).await.unwrap());
    let p = a.server.policy();
    assert_eq!(
        (kids(&p), p.transparency.len()),
        (vec!["k2".to_string()], 1)
    );
    verify_policy_signatures(&p, &p).unwrap();

    // A logger without a key of the published policy publishes nothing.
    let stranger = Logger::new(LogList::default(), vec![a.key.clone()]);
    assert!(stranger.run(&a.server, t + 3).await.is_err());
    assert_eq!(a.server.policy(), p);
}

#[tokio::test]
async fn logger_keeps_a_policy_published_while_it_waits() {
    let net = Net::new();
    let dir = TmpDir::new();
    let l = net.log("log1.test", &dir.0).await;
    // A second log that accepts the connection and then hangs.
    let slow = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    net.dns
        .set_host("slow.test", vec![slow.local_addr().unwrap()]);
    let slow_key = KeyPair::insecure_test_key("slow.test", "log").pub_b64();
    let list = LogList {
        updated: None,
        logs: vec![
            l.info("One"),
            LogInfo {
                operator: "Slow".into(),
                url: "https://slow.test/omxp-log/v1".into(),
                alg: omxp::model::Alg::Ed25519,
                key: slow_key,
                state: LogState::Usable,
            },
        ],
    };
    let a = net.node("a.test").await;
    let logger = Arc::new(Logger::new(list, vec![a.key.clone()]));
    let t = now();

    let (lg, srv) = (logger.clone(), a.server.clone());
    let round = tokio::spawn(async move { lg.run(&srv, t).await });
    // The round has submitted to log1 and now waits on the slow log.
    let (conn, _) = slow.accept().await.unwrap();
    l.server.log.publish(t).unwrap().unwrap();
    // The operator changes the policy meanwhile.
    let mine = a.publish(|p| p.max_age = 3600);
    drop(conn);
    tokio::spawn(async move {
        while let Ok((c, _)) = slow.accept().await {
            drop(c);
        }
    });
    assert!(!round.await.unwrap().unwrap(), "stale result dropped");
    assert_eq!(a.server.policy(), mine);
    // The next round works on the new policy.
    assert!(logger.run(&a.server, t + 1).await.unwrap());
    let p = a.server.policy();
    assert_eq!((p.max_age, p.transparency.len()), (3600, 1));
}

#[tokio::test]
async fn monitor_alarms_on_wrong_key_states() {
    let net = Net::new();
    let dir = TmpDir::new();
    let blind = Arc::new(Discovery::new(
        Arc::new(FakeDns::default()),
        &net.http_config(),
    ));
    let l = net.log_with("log1.test", &dir.0, blind).await;
    let list = LogList {
        updated: None,
        logs: vec![l.info("One")],
    };
    let a = net.node("a.test").await;
    let t = now();
    let (old, ret) = (
        KeyPair::insecure_test_key("a.test", "old"),
        KeyPair::insecure_test_key("a.test", "ret"),
    );
    a.publish(|p| {
        let mut r = old.policy_key(&[KeyUse::Message]);
        r.compromised_since = Some(format_time(t - 1000));
        r.valid_from = Some(format_time(t - 5000));
        r.valid_until = Some(format_time(t + 5000));
        p.revoked.push(r);
        let mut r = ret.policy_key(&[KeyUse::Message]);
        r.valid_from = Some(format_time(t - 5000));
        r.valid_until = Some(format_time(t - 100));
        p.retired.push(r);
    });
    let logger = Logger::new(list, vec![a.key.clone()]);
    logger.run(&a.server, t).await.unwrap();
    // Entries from before the logger started (as after a restart).
    let revoked_active = entry("a.test", "old", t - 10);
    let before_compromise = entry("a.test", "old", t - 2000);
    let retired_active = entry("a.test", "ret", t - 10);
    let own_before = key_set(&a.server.policy(), &format_time(t - 10));
    // Logged while active, inside the retired key's window: own.
    let retired_inside = entry("a.test", "ret", t - 200);
    for (e, k) in [
        (&revoked_active, &old),
        (&before_compromise, &old),
        (&retired_active, &ret),
        (&own_before, &a.key),
        (&retired_inside, &ret),
    ] {
        assert_eq!(post(&a.server.discovery, &l.url, signed(e, k)).await, 202);
    }
    l.server.log.publish(t).unwrap().unwrap();
    let id = l.server.log.id();
    assert_eq!(
        logger.monitor(&a.server, t).await,
        vec![
            Alarm::ForeignKeySet {
                log: id.clone(),
                index: 1,
                entry: revoked_active,
            },
            Alarm::ForeignKeySet {
                log: id,
                index: 3,
                entry: retired_active,
            },
        ]
    );
}

#[tokio::test]
async fn large_entries_are_paged_and_duplicate_kids_refused() {
    let net = Net::new();
    let dir = TmpDir::new();
    let l = net.log("log1.test", &dir.0).await;
    let t = now();
    // About 30 KiB per entry: one answer holds about 35 of 40.
    let big = |i: usize| {
        let mut e = entry(&format!("d{i}.test"), "k1", t);
        let k = e.keys[0].clone();
        e.keys = (0..300)
            .map(|j| omxp::model::Key {
                kid: format!("k{j:03}"),
                ..k.clone()
            })
            .collect();
        e
    };
    for i in 0..40 {
        l.server.log.add(&big(i)).unwrap();
    }
    l.server.log.publish(t).unwrap().unwrap();
    let page = l.server.log.entries(0, 39).unwrap();
    assert!(!page.is_empty() && page.len() < 40);
    assert_eq!(l.server.log.entries(39, 39).unwrap().len(), 1);

    let mut dup = entry("e.test", "k1", t);
    dup.keys.push(dup.keys[0].clone());
    assert!(l.server.log.add(&dup).is_err());
}

#[tokio::test]
async fn retired_log_heads_are_not_forks() {
    let net = Net::new();
    let dir = TmpDir::new();
    let l = net.log("log1.test", &dir.0).await;
    let t = now();
    l.server.log.add(&entry("a.test", "k1", t)).unwrap();
    let h1 = l.server.log.publish(t).unwrap().unwrap();
    l.server.log.add(&entry("b.test", "k1", t)).unwrap();
    let h2 = l.server.log.publish(t + 1).unwrap().unwrap();
    let mut list = LogList {
        updated: None,
        logs: vec![l.info("One")],
    };
    let d = net.discovery();
    d.set_logs(list.clone());
    assert!(d.observe_head(&h1, t + 1).is_none());
    assert!(d.observe_head(&h2, t + 1).is_none());
    list.logs[0].state = LogState::Retired;
    d.set_logs(list);
    assert!(d.check_logs(t + 1).await.is_empty());
    assert!(d.forks().is_empty());
}

#[tokio::test]
async fn planted_pin_is_lifted_by_a_logged_override() {
    use omxp::model::{Policy, Stage};
    use omxp::transparency::PinOverride;
    let net = Net::new();
    let (d1, d2) = (TmpDir::new(), TmpDir::new());
    let (l1, l2) = (
        net.log("log1.test", &d1.0).await,
        net.log("log2.test", &d2.0).await,
    );
    let list = LogList {
        updated: None,
        logs: vec![l1.info("One"), l2.info("Two")],
    };
    let a = net.node("a.test").await;
    let b = net.node("b.test").await;
    let d = &b.server.discovery;
    d.set_mode(Mode::Enforce, list.clone());
    let t = now();
    let proofs = |e: &KeySet| {
        let leaf = leaf_hash(entry_bytes(e).unwrap().as_bytes());
        vec![
            l1.server.log.proof(&leaf).unwrap(),
            l2.server.log.proof(&leaf).unwrap(),
        ]
    };

    // The real key set is logged first.
    let real = key_set(&a.server.policy(), &format_time(t));
    let planted_key = KeyPair::insecure_test_key("a.test", "evil");
    let mut planted = Policy::new(
        "a.test",
        &a.server.policy().endpoint,
        Stage::Coexist,
        planted_key.policy_keys(&[KeyUse::Message, KeyUse::Hop]),
    );
    // The planted set calls the real keys revoked (not logged, 12 §3.1):
    // that must not block the override.
    planted.revoked = a
        .server
        .policy()
        .keys
        .iter()
        .map(|k| {
            let mut k = k.clone();
            k.compromised_since = Some(format_time(t - 60));
            k
        })
        .collect();
    let fake = key_set(&planted, &format_time(t));
    for l in [&l1, &l2] {
        l.server.log.add(&real).unwrap();
        l.server.log.add(&fake).unwrap();
        l.server.log.publish(t).unwrap().unwrap();
    }
    // An attacker serves b a planted policy with logged proofs: b pins it.
    let genuine = a.server.policy();
    planted.transparency = proofs(&fake);
    sign_policy(&mut planted, &[&planted_key]).unwrap();
    a.server.set_policy(planted);
    assert!(d.refresh("a.test", t).await.unwrap().passed);

    // The real policy breaks continuity with the planted pin.
    let mut p = genuine.clone();
    p.issued = format_time(t + 1);
    p.transparency = proofs(&real);
    sign_policy(&mut p, &[&a.key]).unwrap();
    a.server.set_policy(p.clone());
    assert_eq!(
        d.refresh("a.test", t + 1).await.unwrap_err().code,
        Code::KeyChange
    );

    // The domain logs an override signed by a key of the predecessor.
    let mut ov = PinOverride {
        target: b64u(&leaf_hash(entry_bytes(&fake).unwrap().as_bytes())),
        issued: format_time(t + 2),
        kid: String::new(),
        signer_proofs: proofs(&real),
        proofs: vec![],
        sig: String::new(),
        alt_sigs: None,
    };
    ov.sign(&a.key).unwrap();
    let entry = ov.entry("a.test").unwrap();
    assert!(
        omxp::log::log_entry(d, &list, &entry, &[&a.key])
            .await
            .is_empty()
    );
    for l in [&l1, &l2] {
        l.server.log.publish(t + 2).unwrap().unwrap();
    }
    ov.proofs = omxp::log::log_entry(d, &list, &entry, &[&a.key]).await;
    assert_eq!(ov.proofs.len(), 2);
    let mut with = p.clone();
    with.issued = format_time(t + 2);
    with.pin_overrides = Some(vec![ov.clone()]);
    sign_policy(&mut with, &[&a.key]).unwrap();
    a.server.set_policy(with);
    let c = d.refresh("a.test", t + 3).await.unwrap();
    assert_eq!(c.policy.keys, genuine.keys);

    // An override signed by the planted key itself is refused (rule 3a).
    let mut forged = ov;
    forged.sign(&planted_key).unwrap();
    let mut pin = omxp::model::Policy::clone(&c.policy);
    pin.pin_overrides = Some(vec![forged.clone()]);
    let lookup = |_: &LogInfo, i: u64| i.checked_sub(1);
    let old = {
        let mut o = genuine.clone();
        o.keys = planted_key.policy_keys(&[KeyUse::Message, KeyUse::Hop]);
        o.transparency = proofs(&fake);
        o
    };
    assert!(
        omxp::transparency::check_override(&old, &pin, &forged, false, &lookup, &list, t + 3)
            .is_err()
    );
}
