//! A transparency log (12 §9): `omxp::log::LogServer` over TLS 1.3 with a
//! persistent store and tree heads at fixed times. See
//! implementations/omxp-ref.md.

use omxp::keys::KeyPair;
use omxp::log::{Log, LogServer};
use omxp::server::{serve, tls_config};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

const USAGE: &str = "usage: omxp-log --dir DIR --url URL --cert FILE.pem --key FILE.pem
  --dir DIR            store (entries.jsonl, heads.jsonl) and log key
                       (log.key, 64 hex characters, created if missing)
  --url URL            public https base URL of the log, e.g.
                       https://log.example.org/omxp-log/v1
  --cert FILE.pem      TLS certificate chain for the URL's host
  --key FILE.pem       its PKCS#8 private key
  [--listen IP:PORT]   default 0.0.0.0:443
  [--interval SECS]    tree head interval = merge delay, 3600 to 86400
                       (default 3600); 1 to 3599 for demos only (12 §9.1
                       says at most one head per hour)
  [--operator NAME]    operator name printed in the log list entry
  [--dns IP:PORT]      upstream DNS for the admission policy fetch,
                       repeatable (default: system configuration)
  [--trust-anchor FILE] DNSKEY records replacing the root trust anchors
  [--test-ca FILE.pem] TEST ONLY: CA replacing the web PKI roots
  [--allow-ip IP]      non-global address it may fetch from, repeatable
  [--info FILE]        also write the log list entry (JSON) to FILE";

fn die(msg: &str) -> ! {
    eprintln!("{msg}\n\n{USAGE}");
    std::process::exit(2)
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("{path}: {e}")))
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let (mut dir, mut url, mut cert, mut key) = (None, None, None, None);
    let mut listen = "0.0.0.0:443".to_string();
    let mut interval = 3600i64;
    let mut operator = "unnamed operator".to_string();
    let mut dns: Vec<SocketAddr> = vec![];
    let (mut anchor, mut test_ca, mut info) = (None, None, None);
    let mut allow: Vec<std::net::IpAddr> = vec![];
    while let Some(a) = args.next() {
        let mut val = || {
            args.next()
                .unwrap_or_else(|| die(&format!("{a} needs a value")))
        };
        match a.as_str() {
            "--dir" => dir = Some(PathBuf::from(val())),
            "--url" => url = Some(val()),
            "--cert" => cert = Some(val()),
            "--key" => key = Some(val()),
            "--listen" => listen = val(),
            "--interval" => {
                interval = val()
                    .parse()
                    .ok()
                    .filter(|i| (1..=86_400).contains(i))
                    .unwrap_or_else(|| die("--interval takes 1 to 86400"))
            }
            "--operator" => operator = val(),
            "--dns" => dns.push(val().parse().unwrap_or_else(|_| die("--dns takes IP:PORT"))),
            "--trust-anchor" => anchor = Some(PathBuf::from(val())),
            "--test-ca" => test_ca = Some(PathBuf::from(val())),
            "--allow-ip" => allow.push(
                val()
                    .parse()
                    .unwrap_or_else(|_| die("--allow-ip takes an IP")),
            ),
            "--info" => info = Some(PathBuf::from(val())),
            _ => die(&format!("unknown argument {a}")),
        }
    }
    let dir = dir.unwrap_or_else(|| die("--dir is required"));
    let url = url.unwrap_or_else(|| die("--url is required"));
    let u = reqwest::Url::parse(&url)
        .ok()
        .filter(|u| u.scheme() == "https" && u.host_str().is_some())
        .unwrap_or_else(|| die("--url must be an https URL"));
    let certs = omxp::pem_to_der(&read(&cert.unwrap_or_else(|| die("--cert is required"))))
        .unwrap_or_else(|_| die("--cert: invalid PEM"));
    let pkcs8 = omxp::pem_to_der(&read(&key.unwrap_or_else(|| die("--key is required"))))
        .ok()
        .and_then(|k| k.into_iter().next())
        .unwrap_or_else(|| die("--key: invalid PEM"));

    std::fs::create_dir_all(&dir).unwrap_or_else(|e| die(&format!("--dir: {e}")));
    let seed = omxp::keys::load_or_create_seed(&dir.join("log.key"))
        .unwrap_or_else(|e| die(&e.to_string()));
    let log_key = KeyPair::from_seed(u.host_str().unwrap(), "log", seed);
    let log = Log::open(&dir, log_key, interval).unwrap_or_else(|e| die(&e.to_string()));
    let discovery = omxp::node::discovery(&dns, anchor.as_deref(), test_ca.as_deref(), allow)
        .unwrap_or_else(|e| die(&e.to_string()));
    let server = Arc::new(LogServer::new(log, discovery));
    let entry = serde_json::to_string_pretty(&server.log.info(&operator, &url)).unwrap();
    println!("Log ID {}\nLog list entry:\n{entry}", server.log.id());
    if let Some(f) = info {
        std::fs::write(&f, &entry).unwrap_or_else(|e| die(&format!("--info: {e}")));
    }

    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| die(&format!("--listen {listen}: {e}")));
    tokio::spawn(serve(
        listener,
        tls_config(certs, pkcs8),
        server.clone().router(u.path()),
    ));
    // Tree heads at fixed times (12 §9.1); checking each minute is enough.
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(interval.min(60) as u64));
    loop {
        tick.tick().await;
        match server.log.publish(omxp::now()) {
            Ok(Some(th)) => println!("tree head {} at {}", th.tree_size, th.timestamp),
            Ok(None) => {}
            Err(e) => eprintln!("publishing tree head: {e}"),
        }
    }
}
