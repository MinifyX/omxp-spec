//! TEST ONLY harness: in-process OMXP servers on 127.0.0.1:0 with a private
//! test CA, an in-memory DNS and deterministic keys. Loopback is reachable
//! only because each node's HTTP client allowlists 127.0.0.1 (01 §2.5 lets
//! administrators allowlist addresses). Never use this outside tests and the
//! local demo (`omxp-demo`).

use crate::client::Client;
use crate::discovery::{Discovery, DnsAnswer, FakeDns, HttpConfig, Svcb};
use crate::keys::{KeyPair, PQ_SIG, sign_policy};
use crate::log::{Log, LogServer};
use crate::model::{KeyUse, Limits, Message, Policy, Stage};
use crate::server::{Server, serve, tls_config};
use crate::transparency::LogInfo;
use sha2::Digest as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

/// Shared DNS and test CA for a set of nodes.
pub struct Net {
    pub dns: Arc<FakeDns>,
    /// The test CA certificate (DER).
    pub ca_der: Vec<u8>,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

/// One running domain: server, sender client and keys.
pub struct Node {
    pub domain: String,
    /// `<domain>#k1`, use `message` and `hop` (pq nodes: with ML-DSA-65
    /// companion `<domain>#pq1`).
    pub key: KeyPair,
    /// `<domain>#rcpt1`, use `receipt` (pq nodes: companion `<domain>#rcpt-pq1`).
    pub receipt_key: KeyPair,
    pub server: Arc<Server>,
    pub client: Client,
    pub port: u16,
    /// The TLS certificate of `mx.<domain>` and `omxp.<domain>` (DER).
    pub cert: Vec<u8>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A running transparency log at `https://<host>/omxp-log/v1`.
pub struct LogNode {
    pub server: Arc<LogServer>,
    pub url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for LogNode {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl LogNode {
    pub fn info(&self, operator: &str) -> LogInfo {
        self.server.log.info(operator, &self.url)
    }
}

impl Default for Net {
    fn default() -> Self {
        Self::new()
    }
}

impl Net {
    pub fn new() -> Net {
        let ca_key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "OMXP test CA (TEST ONLY)");
        let ca_der = params.self_signed(&ca_key).expect("ca").der().to_vec();
        Net {
            dns: Arc::default(),
            ca_der,
            issuer: rcgen::Issuer::new(params, ca_key),
        }
    }

    /// HTTP settings of every node: trust the test CA, allow loopback.
    pub fn http_config(&self) -> HttpConfig {
        HttpConfig {
            test_roots: vec![self.ca_der.clone()],
            allow_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        }
    }

    pub fn discovery(&self) -> Arc<Discovery> {
        Arc::new(Discovery::new(self.dns.clone(), &self.http_config()))
    }

    /// TLS certificate (DER) for `names` from the test CA, with its key.
    fn cert(&self, names: Vec<String>) -> (Vec<u8>, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = rcgen::CertificateParams::new(names)
            .expect("params")
            .signed_by(&key, &self.issuer)
            .expect("cert");
        (cert.der().to_vec(), key)
    }

    /// Starts (or restarts) a log with key `<host>#log`, stored in `dir`,
    /// publishing at most once a second, admitting with policies fetched
    /// through this net.
    pub async fn log(&self, host: &str, dir: &std::path::Path) -> LogNode {
        self.log_with(host, dir, self.discovery()).await
    }

    /// As [`Net::log`], fetching submitters' policies through `discovery`.
    pub async fn log_with(
        &self,
        host: &str,
        dir: &std::path::Path,
        discovery: Arc<Discovery>,
    ) -> LogNode {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        self.dns.set_host(host, vec![addr]);
        let (cert, key) = self.cert(vec![host.into()]);
        let log = Log::open(dir, KeyPair::insecure_test_key(host, "log"), 1).expect("open log");
        let server = Arc::new(LogServer::new(log, discovery));
        let tls = tls_config(vec![cert, self.ca_der.clone()], key.serialize_der());
        let task = tokio::spawn(serve(listener, tls, server.clone().router("/omxp-log/v1")));
        LogNode {
            server,
            url: format!("https://{host}/omxp-log/v1"),
            task,
        }
    }

    /// Starts `domain` at stage `coexist` with mailboxes alice, bob, carol, dave, erin.
    pub async fn node(&self, domain: &str) -> Node {
        self.node_with(domain, |_| {}).await
    }

    pub async fn node_with(&self, domain: &str, edit: impl FnOnce(&mut Policy)) -> Node {
        self.start(domain, false, None, edit).await
    }

    /// As `node`, with read-receipt state in the SQLite file `store`; start
    /// it again with the same file to test a restart.
    pub async fn node_with_store(&self, domain: &str, store: &std::path::Path) -> Node {
        self.start(domain, false, Some(store), |_| {}).await
    }

    /// A node with hybrid keys that lists `pq-sig` in `extensions` and
    /// `critical` (01 §3.5).
    pub async fn pq_node(&self, domain: &str) -> Node {
        self.start(domain, true, None, |p| {
            p.extensions = Some(vec![PQ_SIG.into()]);
            p.critical = Some(vec![PQ_SIG.into()]);
        })
        .await
    }

    /// A node implementing `e2ee` (13): `vrf` key `vrf1` in its policy,
    /// epoch 1 and server-mode keys for every mailbox.
    pub async fn e2ee_node(&self, domain: &str) -> Node {
        let seed: [u8; 32] = sha2::Sha256::digest(format!("vrf {domain}")).into();
        let n = self
            .node_with(domain, |p| {
                p.keys
                    .push(crate::e2ee::server::vrf_policy_key("vrf1", &seed));
                p.extensions
                    .get_or_insert_with(Vec::new)
                    .push(crate::e2ee::E2EE.into());
            })
            .await;
        n.server.set_vrf_key("vrf1", seed);
        for user in ["alice", "bob", "carol", "dave", "erin"] {
            let a = format!("{user}@{domain}");
            n.server.set_epoch(&a, 1);
            n.server
                .create_server_keys(&a, crate::now())
                .expect("server keys");
        }
        n
    }

    async fn start(
        &self,
        domain: &str,
        pq: bool,
        store: Option<&std::path::Path>,
        edit: impl FnOnce(&mut Policy),
    ) -> Node {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let target = format!("mx.{domain}");
        let policy_host = format!("omxp.{domain}");
        let mut key = KeyPair::insecure_test_key(domain, "k1");
        let mut receipt_key = KeyPair::insecure_test_key(domain, "rcpt1");
        if pq {
            key = key.with_pq(KeyPair::insecure_test_ml_dsa_key(domain, "pq1"));
            receipt_key =
                receipt_key.with_pq(KeyPair::insecure_test_ml_dsa_key(domain, "rcpt-pq1"));
        }
        let mut policy = Policy::new(
            domain,
            &format!("https://{target}/omxp/v1"),
            Stage::Coexist,
            [
                key.policy_keys(&[KeyUse::Message, KeyUse::Hop]),
                receipt_key.policy_keys(&[KeyUse::Receipt]),
            ]
            .concat(),
        );
        policy.limits = Some(Limits {
            max_message_size: Some(4 * 1024 * 1024),
            max_blob_size: Some(2 * 1024 * 1024),
            max_recipients: Some(10),
            max_concurrent: None,
            ..Default::default()
        });
        edit(&mut policy);
        sign_policy(&mut policy, &[&key]).expect("sign");
        policy.validate(domain).expect("valid test policy");

        let (cert, leaf_key) = self.cert(vec![target.clone(), policy_host.clone()]);
        // The chain includes the CA, so DANE-TA can match an anchor sent by the server.
        let tls = tls_config(
            vec![cert.clone(), self.ca_der.clone()],
            leaf_key.serialize_der(),
        );

        self.dns.set_svcb(
            &format!("_omxp.{domain}"),
            DnsAnswer::insecure(vec![Svcb {
                priority: 1,
                target: target.clone(),
                port: None,
            }]),
        );
        // TEST ONLY: the non-zero port replaces 443 for both host names.
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        self.dns.set_host(&target, vec![addr]);
        self.dns.set_host(&policy_host, vec![addr]);

        let discovery = self.discovery();
        let (hop, rcpt, disc) = (key.clone(), receipt_key.clone(), discovery.clone());
        let server = Arc::new(match store {
            Some(path) => Server::open(policy, hop, rcpt, disc, path).expect("store"),
            None => Server::new(policy, hop, rcpt, disc),
        });
        for user in ["alice", "bob", "carol", "dave", "erin"] {
            server.add_mailbox(&format!("{user}@{domain}"));
        }
        let task = tokio::spawn(serve(listener, tls, server.clone().router()));
        Node {
            domain: domain.into(),
            client: Client::new(key.clone(), discovery),
            key,
            receipt_key,
            server,
            port,
            cert,
            task,
        }
    }
}

impl Node {
    /// Edits the published policy, moves `issued` forward and re-signs it
    /// with `k1`.
    pub fn publish(&self, edit: impl FnOnce(&mut Policy)) -> Policy {
        let mut p = self.server.policy();
        let prev = crate::parse_time(&p.issued).expect("issued");
        p.issued = crate::format_time(crate::now().max(prev + 1));
        edit(&mut p);
        sign_policy(&mut p, &[&self.key]).expect("sign");
        self.server.set_policy(p.clone());
        p
    }
}

/// A valid personal message from `from` to `to` dated `date` (Unix seconds).
pub fn message(from: &str, to: &str, date: i64) -> Message {
    serde_json::from_value(serde_json::json!({
        "omxp": 1,
        "class": "personal",
        "from": { "address": from, "name": "Alice" },
        "to": [{ "address": to }],
        "subject": "Holiday photos",
        "date": crate::format_time(date),
        "nonce": crate::hex(&crate::random_bytes::<12>()),
        "thread": "t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a5d",
        "body": [{ "type": "text/plain", "content": "Hi, here are the photos." }]
    }))
    .expect("valid message")
}
