//! TEST ONLY: a DNSSEC-signed authoritative zone and a throwaway CA for the
//! Compose demo (reference/demo/). Never point real resolvers at it.
//!
//! `certs` makes a test CA and certificates signed by it; `serve` signs a
//! zone file with a key of its own, writes that key as trust anchor (a
//! DNSKEY record, the `trust_anchor` of omxp-server) and answers over UDP and
//! TCP. `{ca-sha256}` in the zone becomes the SHA-256 of the CA certificate,
//! for DANE-TA TLSA records (`2 0 1`).

use hickory_server::dnssec::NxProofKind;
use hickory_server::net::runtime::TokioRuntimeProvider;
use hickory_server::proto::dnssec::crypto::Ed25519SigningKey;
use hickory_server::proto::dnssec::rdata::DNSKEY;
use hickory_server::proto::dnssec::{DnssecSigner, PublicKey, SigningKey};
use hickory_server::proto::rr::{LowerName, Name};
use hickory_server::proto::serialize::txt::Parser;
use hickory_server::store::in_memory::InMemoryZoneHandler;
use hickory_server::zone_handler::{AxfrPolicy, Catalog, ZoneType};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const USAGE: &str = "usage:
  omxp-testdns certs DIR NAME:HOST[,HOST]...
      test CA DIR/ca.pem and per NAME DIR/NAME.pem (chain with the CA) and
      DIR/NAME.key; does nothing if DIR/ca.pem exists
  omxp-testdns serve --zone FILE --origin NAME --key FILE --anchor FILE
                     [--ca FILE.pem] [--listen IP:PORT]
      --key: zone signing key (PKCS#8, created if missing)
      --anchor: written with the DNSKEY record of that key
      --listen: default 0.0.0.0:53";

fn die(msg: &str) -> ! {
    eprintln!("{msg}\n\n{USAGE}");
    std::process::exit(2)
}

fn write(path: &Path, data: &[u8]) {
    std::fs::write(path, data).unwrap_or_else(|e| die(&format!("{}: {e}", path.display())))
}

fn certs(dir: &Path, names: &[String]) {
    if dir.join("ca.pem").exists() {
        return;
    }
    std::fs::create_dir_all(dir).unwrap_or_else(|e| die(&e.to_string()));
    let ca_key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "OMXP demo CA (TEST ONLY)");
    let ca = params.self_signed(&ca_key).expect("ca");
    let issuer = rcgen::Issuer::new(params, ca_key);
    for n in names {
        let (name, hosts) = n
            .split_once(':')
            .unwrap_or_else(|| die(&format!("{n}: want NAME:HOST[,HOST]")));
        let key = rcgen::KeyPair::generate().expect("key");
        let hosts = hosts.split(',').map(String::from).collect::<Vec<_>>();
        let cert = rcgen::CertificateParams::new(hosts)
            .unwrap_or_else(|e| die(&e.to_string()))
            .signed_by(&key, &issuer)
            .expect("cert");
        write(
            &dir.join(format!("{name}.pem")),
            format!("{}{}", cert.pem(), ca.pem()).as_bytes(),
        );
        write(
            &dir.join(format!("{name}.key")),
            key.serialize_pem().as_bytes(),
        );
    }
    // Last, so an interrupted run starts over.
    write(&dir.join("ca.pem"), ca.pem().as_bytes());
}

async fn serve(args: &[String]) {
    let opt = |f: &str| args.windows(2).find(|w| w[0] == f).map(|w| w[1].clone());
    let need = |f: &str| opt(f).unwrap_or_else(|| die(&format!("{f} is required")));
    let read = |p: &str| std::fs::read(p).unwrap_or_else(|e| die(&format!("{p}: {e}")));
    let origin = Name::from_ascii(need("--origin")).unwrap_or_else(|e| die(&e.to_string()));
    let mut zone =
        String::from_utf8(read(&need("--zone"))).unwrap_or_else(|_| die("zone: not UTF-8"));
    if let Some(ca) = opt("--ca") {
        let der = omxp::pem_to_der(&String::from_utf8_lossy(&read(&ca)))
            .ok()
            .and_then(|d| d.into_iter().next())
            .unwrap_or_else(|| die("--ca: invalid PEM"));
        zone = zone.replace("{ca-sha256}", &omxp::hex(&Sha256::digest(der)));
    }
    let key_path = PathBuf::from(need("--key"));
    if !key_path.exists() {
        let pkcs8 = Ed25519SigningKey::generate_pkcs8().expect("key");
        write(&key_path, pkcs8.secret_pkcs8_der());
    }
    let key = Ed25519SigningKey::from_pkcs8(&read(key_path.to_str().unwrap()).into())
        .unwrap_or_else(|e| die(&format!("--key: {e}")));
    let public = key.to_public_key().expect("public key");
    write(
        Path::new(&need("--anchor")),
        format!(
            "{} 3600 IN DNSKEY 257 3 15 {}\n",
            origin.to_ascii(),
            omxp::b64(public.public_bytes())
        )
        .as_bytes(),
    );

    let (_, records) = Parser::new(zone, None, Some(origin.clone()))
        .parse()
        .unwrap_or_else(|e| die(&format!("zone: {e}")));
    let mut z = InMemoryZoneHandler::<TokioRuntimeProvider>::new(
        origin.clone(),
        records,
        ZoneType::Primary,
        AxfrPolicy::Deny,
        Some(NxProofKind::Nsec),
    )
    .unwrap_or_else(|e| die(&format!("zone: {e}")));
    let signer = DnssecSigner::new(
        DNSKEY::from_key(&public),
        Box::new(key),
        origin.clone(),
        Duration::from_secs(3600),
    );
    z.add_zone_signing_key_mut(signer).expect("signing key");
    z.secure_zone_mut().expect("signed zone");
    let mut catalog = Catalog::new();
    catalog.upsert(LowerName::from(origin), vec![Arc::new(z)]);

    let listen = opt("--listen").unwrap_or("0.0.0.0:53".into());
    let udp = tokio::net::UdpSocket::bind(&listen)
        .await
        .unwrap_or_else(|e| die(&format!("--listen {listen}: {e}")));
    let tcp = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| die(&format!("--listen {listen}: {e}")));
    let mut server = hickory_server::Server::new(catalog);
    server.register_socket(udp);
    server.register_listener(tcp, Duration::from_secs(5), 64);
    println!("serving {} on {listen}", need("--origin"));
    let _ = server.block_until_done().await;
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("certs") if args.len() >= 3 => certs(Path::new(&args[1]), &args[2..]),
        Some("serve") => serve(&args[1..]).await,
        _ => die("unknown command"),
    }
}
