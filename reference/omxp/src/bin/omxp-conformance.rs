//! Runs the conformance checks (src/conformance.rs) against a live OMXP
//! receiver. See conformance/README.md.
//!
//! The suite is a sending domain (`--sender`). It serves its signed policy at
//! `https://omxp.<sender>/.well-known/omxp` on `--listen` with a CA it
//! generates per run, and prints both. The operator of the target makes
//! `omxp.<sender>` reach this listener and trusts that CA (or pins the
//! printed policy as administrator), then presses Enter.

use omxp::client::Client;
use omxp::conformance::{Context, Outcome, run, sender_policy};
use omxp::discovery::{BoxFuture, Discovery, DnsAnswer, HttpConfig, Resolver, Svcb};
use omxp::dns::DnsResolver;
use omxp::keys::KeyPair;
use omxp::server::{Server, serve, tls_config};
use std::net::SocketAddr;
use std::sync::Arc;

const USAGE: &str = "usage: omxp-conformance --target DOMAIN --rcpt ADDRESS
  [--sender DOMAIN]      sending domain of the suite (default conformance.test)
  [--connect IP:PORT]    reach every target host name here instead of DNS
  [--dns IP:PORT]        upstream DNS resolver, repeatable (default: system
                         configuration); it must return DNSSEC records,
                         validation is local
  [--ca FILE.pem]        trust only these roots for the target (default: web PKI)
  [--listen IP:PORT]     where the sender policy is served (default 0.0.0.0:8443)
  [--seed-file FILE]     sender key seed, created if missing (default omxp-conformance.seed)
  [--no-wait]            run at once instead of waiting for Enter";

/// Lab setup without DNS for the target (`--connect`): every name resolves
/// to that address, `_omxp.<target>` counts as present and every zone as
/// unsigned. Without `--connect` the suite uses the DNSSEC-validating
/// resolver, so discovery records and DANE of the target are tested too.
struct Lab(SocketAddr);

impl Resolver for Lab {
    fn svcb<'a>(&'a self, owner: &'a str) -> BoxFuture<'a, DnsAnswer> {
        let target = owner.trim_start_matches("_omxp.").to_string();
        Box::pin(async move {
            DnsAnswer::insecure(vec![Svcb {
                priority: 1,
                target,
                port: None,
            }])
        })
    }
    fn addrs<'a>(&'a self, _host: &'a str) -> BoxFuture<'a, Vec<SocketAddr>> {
        Box::pin(async move { vec![self.0] })
    }
}

fn die(msg: &str) -> ! {
    eprintln!("{msg}\n\n{USAGE}");
    std::process::exit(2)
}

fn seed(path: &str) -> [u8; 32] {
    if let Ok(s) = std::fs::read_to_string(path) {
        let s = s.trim();
        let bytes: Option<Vec<u8>> = (0..s.len())
            .step_by(2)
            .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
            .collect();
        return bytes
            .and_then(|b| b.try_into().ok())
            .unwrap_or_else(|| die(&format!("{path}: not 64 hex characters")));
    }
    let seed = omxp::random_bytes::<32>();
    std::fs::write(path, omxp::hex(&seed)).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    seed
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let (mut target, mut rcpt, mut connect, mut ca) = (None, None, None, None);
    let mut dns: Vec<SocketAddr> = vec![];
    let mut sender = "conformance.test".to_string();
    let mut listen = "0.0.0.0:8443".to_string();
    let mut seed_file = "omxp-conformance.seed".to_string();
    let mut wait = true;
    while let Some(a) = args.next() {
        let mut val = || {
            args.next()
                .unwrap_or_else(|| die(&format!("{a} needs a value")))
        };
        match a.as_str() {
            "--target" => target = Some(val()),
            "--rcpt" => rcpt = Some(val()),
            "--sender" => sender = val(),
            "--connect" => {
                connect = Some(
                    val()
                        .parse::<SocketAddr>()
                        .unwrap_or_else(|_| die("--connect takes IP:PORT")),
                )
            }
            "--dns" => dns.push(val().parse().unwrap_or_else(|_| die("--dns takes IP:PORT"))),
            "--ca" => ca = Some(val()),
            "--listen" => listen = val(),
            "--seed-file" => seed_file = val(),
            "--no-wait" => wait = false,
            _ => die(&format!("unknown argument {a}")),
        }
    }
    let target = target.unwrap_or_else(|| die("--target is required"));
    let rcpt = rcpt.unwrap_or_else(|| die("--rcpt is required"));

    let http = HttpConfig {
        test_roots: ca
            .map(|p| {
                omxp::pem_to_der(
                    &std::fs::read_to_string(&p).unwrap_or_else(|e| die(&format!("{p}: {e}"))),
                )
                .unwrap_or_else(|_| die("--ca: invalid PEM"))
            })
            .unwrap_or_default(),
        allow_ips: connect.iter().map(SocketAddr::ip).collect(),
    };
    let resolver: Arc<dyn Resolver> = match connect {
        Some(a) => Arc::new(Lab(a)),
        None => Arc::new(DnsResolver::new(&dns, None).unwrap_or_else(|e| die(&e.to_string()))),
    };
    let discovery = Arc::new(Discovery::new(resolver, &http));

    // Sender policy, served over TLS with a per-run CA.
    let key = KeyPair::from_seed(&sender, "k1", seed(&seed_file));
    let policy = sender_policy(&key).unwrap_or_else(|e| die(&format!("--sender: {e}")));
    let ca_key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "OMXP conformance CA (TEST ONLY)");
    let ca_cert = params.self_signed(&ca_key).expect("ca");
    let issuer = rcgen::Issuer::new(params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().expect("key");
    let leaf = rcgen::CertificateParams::new(vec![format!("omxp.{sender}")])
        .unwrap_or_else(|_| die("--sender: invalid domain"))
        .signed_by(&leaf_key, &issuer)
        .expect("cert");
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| die(&format!("--listen {listen}: {e}")));
    let tls = tls_config(
        vec![leaf.der().to_vec(), ca_cert.der().to_vec()],
        leaf_key.serialize_der(),
    );
    let server = Arc::new(Server::new(
        policy.clone(),
        key.clone(),
        key.clone(),
        discovery.clone(),
    ));
    tokio::spawn(serve(listener, tls, server.router()));

    println!(
        "Sender {sender}: policy served at https://omxp.{sender}/.well-known/omxp on {listen}"
    );
    println!(
        "\nSender policy (for an administrator pin):\n{}",
        policy.value()
    );
    println!(
        "\nCA of omxp.{sender} (valid for this run only):\n{}",
        ca_cert.pem()
    );
    if wait {
        println!(
            "Let {target} reach omxp.{sender} at {listen} and trust the CA, then press Enter."
        );
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }

    let ctx = Context {
        client: Client::new(key, discovery),
        target,
        rcpt,
    };
    let results = run(&ctx).await;
    let (mut passed, mut failed, mut skipped) = (0, 0, 0);
    println!("{:<24} {:<6} {:<22} detail", "check", "result", "spec");
    for (c, o) in &results {
        let (word, detail) = match o {
            Outcome::Pass(d) => {
                passed += 1;
                ("PASS", d)
            }
            Outcome::Fail(d) => {
                failed += 1;
                ("FAIL", d)
            }
            Outcome::Skip(d) => {
                skipped += 1;
                ("SKIP", d)
            }
        };
        println!("{:<24} {word:<6} {:<22} {detail}", c.name, c.section);
    }
    println!("\n{passed} passed, {failed} failed, {skipped} skipped");
    std::process::exit(if failed > 0 { 1 } else { 0 });
}
