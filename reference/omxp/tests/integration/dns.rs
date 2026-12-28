//! The hickory adapter (feature `dns`): proof → status, record parsing, and
//! one ignored run against real DNS.

use omxp::Code;
use omxp::discovery::{Discovery, DnsAnswer, HttpConfig, Resolver};
use omxp::dns::hickory_resolver::lookup::Lookup;
use omxp::dns::hickory_resolver::net::{DnsError, NetError, NoRecords};
use omxp::dns::hickory_resolver::proto::dnssec::Proof;
use omxp::dns::hickory_resolver::proto::op::{Query, ResponseCode};
use omxp::dns::hickory_resolver::proto::rr::rdata::tlsa::{CertUsage, Matching, Selector};
use omxp::dns::hickory_resolver::proto::rr::rdata::{A, CNAME, SOA, SVCB, TLSA};
use omxp::dns::hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use omxp::dns::{DnsResolver, answer, cname, combine, followed, host, svcb, tlsa};
use std::sync::Arc;

fn name(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn rec_at(owner: &str, data: RData, proof: Proof) -> Record {
    let mut r = Record::from_rdata(name(owner), 300, data);
    r.proof = proof;
    r
}

fn rec(data: RData, proof: Proof) -> Record {
    rec_at("omxp.a.example.", data, proof)
}

fn a(proof: Proof) -> Record {
    rec(RData::A(A::new(192, 0, 2, 1)), proof)
}

fn cname_rec(from: &str, to: &str, proof: Proof) -> Record {
    rec_at(from, RData::CNAME(CNAME(name(to))), proof)
}

fn q() -> Name {
    name("omxp.a.example.")
}

fn lookup_of(t: RecordType, records: Vec<Record>) -> Result<Lookup, NetError> {
    Ok(Lookup::new_with_max_ttl(
        Query::query(name("omxp.a.example."), t),
        records,
    ))
}

fn lookup(records: Vec<Record>) -> Result<Lookup, NetError> {
    lookup_of(RecordType::A, records)
}

fn negative(code: ResponseCode, soa: Option<Proof>) -> Result<Lookup, NetError> {
    let mut nr = NoRecords::new(Query::query(name("omxp.a.example."), RecordType::A), code);
    nr.soa = soa.map(|p| {
        let soa = SOA::new(
            name("ns.example."),
            name("admin.example."),
            1,
            3600,
            600,
            86400,
            300,
        );
        let mut r = Record::from_rdata(name("example."), 300, soa);
        r.proof = p;
        Box::new(r)
    });
    Err(DnsError::NoRecordsFound(nr).into())
}

/// RFC 4035 §4.3 statuses from hickory's per-record proofs, without network.
#[test]
fn proofs_map_to_statuses() {
    let target = || cname_rec("omxp.a.example.", "tenant.hoster.example.", Proof::Secure);
    let tenant_a = |p| rec_at("tenant.hoster.example.", RData::A(A::new(192, 0, 2, 1)), p);
    let st = |r: &Result<Lookup, NetError>| answer(&q(), r, cname);
    assert_eq!(
        st(&lookup(vec![target(), tenant_a(Proof::Secure)])),
        DnsAnswer::secure(vec!["tenant.hoster.example".into()])
    );
    // One insecure answer makes the whole answer insecure.
    assert_eq!(
        st(&lookup(vec![target(), tenant_a(Proof::Insecure)])),
        DnsAnswer::insecure(vec!["tenant.hoster.example".into()])
    );
    assert_eq!(
        st(&lookup(vec![a(Proof::Secure), a(Proof::Bogus)])),
        DnsAnswer::Bogus
    );
    assert_eq!(
        st(&lookup(vec![a(Proof::Indeterminate)])),
        DnsAnswer::Indeterminate
    );
    // Negative answers take the proof of their authority section.
    assert_eq!(
        st(&negative(ResponseCode::NXDomain, Some(Proof::Secure))),
        DnsAnswer::secure(vec![])
    );
    assert_eq!(
        st(&negative(ResponseCode::NoError, Some(Proof::Insecure))),
        DnsAnswer::insecure(vec![])
    );
    // Without any proof, SERVFAIL, timeouts and validation failures.
    assert_eq!(
        st(&negative(ResponseCode::NoError, None)),
        DnsAnswer::Indeterminate
    );
    assert_eq!(
        st(&Err(DnsError::ResponseCode(ResponseCode::ServFail).into())),
        DnsAnswer::Indeterminate
    );
    assert_eq!(st(&Err(NetError::Timeout)), DnsAnswer::Indeterminate);
    assert_eq!(st(&Err(DnsError::DnssecBogus.into())), DnsAnswer::Bogus);

    // The chain rule of 12 §2.
    let c = |v: Vec<DnsAnswer<String>>| combine(v);
    let (s, i) = (DnsAnswer::secure(vec![]), DnsAnswer::insecure(vec![]));
    assert_eq!(c(vec![s.clone(), s.clone()]), s);
    assert_eq!(c(vec![s.clone(), i.clone()]), i);
    assert_eq!(c(vec![i.clone(), DnsAnswer::Bogus]), DnsAnswer::Bogus);
    assert_eq!(
        c(vec![DnsAnswer::Indeterminate, s]),
        DnsAnswer::Indeterminate
    );

    assert_eq!(host(&name("MX.Example.COM.")), "mx.example.com");
}

/// A negative answer for a CNAME target (other query name, or an SOA that
/// is not an ancestor) is marked, so the CNAME's proof can be added.
#[test]
fn negative_behind_cname_is_followed() {
    assert!(!followed(
        &negative(ResponseCode::NoError, Some(Proof::Secure)),
        &q()
    ));
    assert!(followed(
        &negative(ResponseCode::NoError, Some(Proof::Secure)),
        &name("www.b.example.")
    ));
    let mut nr = NoRecords::new(
        Query::query(name("omxp.a.example."), RecordType::A),
        ResponseCode::NoError,
    );
    let soa = SOA::new(
        name("ns.hoster.test."),
        name("admin.hoster.test."),
        1,
        3600,
        600,
        86400,
        300,
    );
    nr.soa = Some(Box::new(Record::from_rdata(name("hoster.test."), 300, soa)));
    assert!(followed(&Err(DnsError::NoRecordsFound(nr).into()), &q()));
    assert!(!followed(&lookup(vec![a(Proof::Secure)]), &q()));
}

/// Records off the path from the query name are ignored, signed or not:
/// neither their data nor their proof counts.
#[test]
fn strays_are_ignored() {
    let clean = || {
        vec![
            cname_rec("omxp.a.example.", "tenant.hoster.example.", Proof::Secure),
            rec_at(
                "tenant.hoster.example.",
                RData::A(A::new(192, 0, 2, 1)),
                Proof::Secure,
            ),
        ]
    };
    let want = DnsAnswer::secure(vec!["tenant.hoster.example".to_string()]);
    for proof in [Proof::Secure, Proof::Insecure, Proof::Bogus] {
        // A stray CNAME (e.g. from the attacker's own signed zone).
        let mut rs = clean();
        rs.push(cname_rec(
            "x.attacker.example.",
            "y.attacker.example.",
            proof,
        ));
        assert_eq!(answer(&q(), &lookup(rs), cname), want, "{proof:?}");
        // A stray A record at another name.
        let mut rs = clean();
        rs.push(rec_at(
            "y.attacker.example.",
            RData::A(A::new(198, 51, 100, 1)),
            proof,
        ));
        assert_eq!(answer(&q(), &lookup(rs), cname), want, "{proof:?}");
        // Stray SVCB and TLSA: only those at the query name are taken.
        let tlsa_at = |owner: &str, p| {
            rec_at(
                owner,
                RData::TLSA(TLSA::new(
                    CertUsage::DaneEe,
                    Selector::Spki,
                    Matching::Sha256,
                    vec![0xab; 32],
                )),
                p,
            )
        };
        let rs = vec![
            tlsa_at("omxp.a.example.", Proof::Secure),
            tlsa_at("_443._tcp.y.attacker.example.", proof),
        ];
        let got = answer(&q(), &lookup_of(RecordType::TLSA, rs), tlsa);
        assert!(
            matches!(&got, DnsAnswer::Records { records, secure: true } if records.len() == 1),
            "{got:?}"
        );
        let svcb_at = |owner: &str, p| {
            rec_at(
                owner,
                RData::SVCB(SVCB::new(1, name("mx.y.attacker.example."), vec![])),
                p,
            )
        };
        let got = answer(
            &q(),
            &lookup_of(
                RecordType::SVCB,
                vec![svcb_at("_omxp.y.attacker.example.", proof)],
            ),
            svcb,
        );
        assert_eq!(got, DnsAnswer::Indeterminate, "{proof:?}");
    }
    // After a CNAME hop hickory's lookup names the target as its query; the
    // path still starts at the name asked for.
    let hop = Lookup::new_with_max_ttl(
        Query::query(name("tenant.hoster.example."), RecordType::A),
        clean(),
    );
    assert_eq!(answer(&q(), &Ok(hop), cname), want);
    // Only strays: nothing on the path, nothing proven.
    assert_eq!(
        answer(
            &q(),
            &lookup(vec![cname_rec(
                "x.attacker.example.",
                "y.attacker.example.",
                Proof::Secure
            )]),
            cname
        ),
        DnsAnswer::Indeterminate
    );
    assert_eq!(host(&Name::root()), ".");
}

fn status<T>(a: &DnsAnswer<T>) -> &'static str {
    match a {
        DnsAnswer::Records { secure: true, .. } => "secure",
        DnsAnswer::Records { secure: false, .. } => "insecure",
        // A validating upstream answers SERVFAIL for a bogus zone, which
        // is indeterminate here; both fail alike (12 §2 rule 3).
        DnsAnswer::Bogus | DnsAnswer::Indeterminate => "bogus",
    }
}

/// Manual check against the system resolver; not in CI.
#[tokio::test]
#[ignore = "needs internet"]
async fn real_dns() {
    let servers: Vec<std::net::SocketAddr> = std::env::var("OMXP_DNS")
        .map(|s| s.split(',').map(|a| a.parse().unwrap()).collect())
        .unwrap_or_default();
    let r = DnsResolver::new(&servers, None).unwrap();
    for (name, want) in [
        ("ietf.org", "secure"),
        ("www.ietf.org", "secure"),
        ("dnssec-failed.org", "bogus"),
        ("github.com", "insecure"),
        ("www.github.com", "insecure"),
        ("nonexistent-omxp-check.ietf.org", "secure"),
    ] {
        let c = r.chain(name).await;
        println!("chain {name}: {} {c:?}", status(&c));
        println!("addrs {name}: {:?}", r.addrs(name).await);
        assert_eq!(status(&c), want, "{name}");
    }
    for (name, want) in [
        ("_25._tcp.mail.ietf.org", "secure"),
        ("_443._tcp.www.ietf.org", "secure"),
        ("_443._tcp.github.com", "insecure"),
        ("_443._tcp.dnssec-failed.org", "bogus"),
    ] {
        let t = r.tlsa(name).await;
        println!("tlsa {name}: {} {t:?}", status(&t));
        assert_eq!(status(&t), want, "{name}");
    }
    for name in [
        "_omxp.ietf.org",
        "_omxp.github.com",
        "_omxp.dnssec-failed.org",
    ] {
        let s = r.svcb(name).await;
        println!("svcb {name}: {} {s:?}", status(&s));
    }
}

mod zone {
    //! An authoritative server on 127.0.0.1:0 with zone `test.` signed by a
    //! key used as trust anchor, an unsigned delegation `plain.test.` and a
    //! child `bogus.test.` whose DS does not match its key.
    use hickory_server::dnssec::NxProofKind;
    use hickory_server::net::runtime::{Time, TokioRuntimeProvider};
    use hickory_server::proto::dnssec::crypto::Ed25519SigningKey;
    use hickory_server::proto::dnssec::rdata::DNSKEY;
    use hickory_server::proto::dnssec::{DnssecSigner, SigningKey, TrustAnchors};
    use hickory_server::proto::rr::RecordType;
    use hickory_server::proto::rr::{LowerName, Name};
    use hickory_server::proto::serialize::txt::Parser;
    use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
    use hickory_server::store::in_memory::InMemoryZoneHandler;
    use hickory_server::zone_handler::{AxfrPolicy, Catalog, ZoneHandler, ZoneType};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    const SOA: &str =
        "@ 300 IN SOA ns.test. admin.test. 1 3600 600 86400 300\n@ 300 IN NS ns.test.\n";

    fn zone(origin: &str, body: &str, key: Option<Ed25519SigningKey>) -> Arc<dyn ZoneHandler> {
        let name = Name::from_ascii(origin).unwrap();
        let text = format!("$ORIGIN {origin}\n{SOA}{body}");
        let (_, records) = Parser::new(text, None, Some(name.clone())).parse().unwrap();
        let mut z = InMemoryZoneHandler::<TokioRuntimeProvider>::new(
            name.clone(),
            records,
            ZoneType::Primary,
            AxfrPolicy::Deny,
            Some(NxProofKind::Nsec),
        )
        .unwrap();
        if let Some(k) = key {
            let dnskey = DNSKEY::from_key(&k.to_public_key().unwrap());
            let signer = DnssecSigner::new(dnskey, Box::new(k), name, Duration::from_secs(3600));
            z.add_zone_signing_key_mut(signer).unwrap();
            z.secure_zone_mut().unwrap();
        }
        Arc::new(z)
    }

    fn key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap()
    }

    /// DS queries go to the parent zone, everything else to the closest one.
    struct Split {
        all: Catalog,
        parents: Catalog,
    }

    #[async_trait::async_trait]
    impl RequestHandler for Split {
        async fn handle_request<R: ResponseHandler, T: Time>(
            &self,
            request: &Request,
            response: R,
        ) -> ResponseInfo {
            let ds = request
                .queries
                .queries()
                .first()
                .is_some_and(|q| q.query_type() == RecordType::DS);
            let c = if ds { &self.parents } else { &self.all };
            c.handle_request::<R, T>(request, response).await
        }
    }

    /// Starts the server; returns its address and the trust anchor.
    pub async fn serve(tlsa_hex: &str) -> (SocketAddr, TrustAnchors) {
        let n = |s: &str| LowerName::from(Name::from_ascii(s).unwrap());
        let (k, child) = (key(), key());
        let mut anchors = TrustAnchors::empty();
        anchors.insert_with_name(&k.to_public_key().unwrap(), n("test."));
        let test = zone(
            "test.",
            &format!(
                "ns 300 IN A 192.0.2.53
_omxp.a 300 IN SVCB 2 mx2.a.test. alpn=h2
_omxp.a 300 IN SVCB 1 mx.a.test. alpn=h2 port=8443
_omxp.alias 300 IN SVCB 0 _omxp.a.test.
omxp.a 300 IN CNAME tenant.hoster.test.
omxp.mixed 300 IN CNAME host.plain.test.
tenant.hoster 300 IN A 192.0.2.10
_443._tcp.tenant.hoster 300 IN TLSA 3 1 1 {tlsa_hex}
plain 300 IN NS ns.test.
bogus 300 IN NS ns.test.
bogus 300 IN DS 4711 15 2 {}
",
                "00".repeat(32)
            ),
            Some(k),
        );
        let plain = zone(
            "plain.test.",
            "omxp 300 IN A 192.0.2.20\nhost 300 IN A 192.0.2.21\nx 300 IN CNAME tenant.hoster.test.\n",
            None,
        );
        let bogus = zone("bogus.test.", "omxp 300 IN A 192.0.2.30\n", Some(child));
        let (mut all, mut parents) = (Catalog::new(), Catalog::new());
        parents.upsert(n("test."), vec![test.clone()]);
        all.upsert(n("test."), vec![test]);
        all.upsert(n("plain.test."), vec![plain]);
        all.upsert(n("bogus.test."), vec![bogus]);
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
        let mut server = hickory_server::Server::new(Split { all, parents });
        server.register_socket(udp);
        server.register_listener(tcp, Duration::from_secs(5), 64);
        tokio::spawn(async move {
            let _ = server.block_until_done().await;
        });
        (addr, anchors)
    }
}

/// 12 §2 statuses end to end against the signed test zone.
#[tokio::test]
async fn signed_zone_statuses() {
    let (addr, anchors) = zone::serve(&"ab".repeat(32)).await;
    let r = DnsResolver::new(&[addr], Some(anchors)).unwrap();

    let s = r.svcb("_omxp.a.test").await;
    let DnsAnswer::Records {
        mut records,
        secure: true,
    } = s
    else {
        panic!("{s:?}")
    };
    records.sort_by_key(|r| r.priority);
    assert_eq!(records[0].target, "mx.a.test");
    assert_eq!(records[0].port, Some(8443));
    assert_eq!(records[1].port, None);
    let s = r.svcb("_omxp.alias.test").await;
    assert!(
        matches!(&s, DnsAnswer::Records { records, secure: true } if records[0].priority == 0 && records[0].target == "_omxp.a.test"),
        "{s:?}"
    );
    // Authenticated absence (NSEC NODATA). NXDOMAIN is only checked against
    // real DNS (`real_dns`): hickory-server 0.26 leaves out the wildcard NSEC.
    assert_eq!(r.svcb("ns.test").await, DnsAnswer::secure(vec![]));
    assert_eq!(r.tlsa("omxp.a.test").await, DnsAnswer::secure(vec![]));

    let c = r.chain("omxp.a.test").await;
    assert_eq!(c, DnsAnswer::secure(vec!["tenant.hoster.test".to_string()]));
    assert_eq!(
        r.addrs("omxp.a.test").await,
        vec!["192.0.2.10:0".parse().unwrap()]
    );
    let t = r.tlsa("_443._tcp.tenant.hoster.test").await;
    let DnsAnswer::Records {
        records,
        secure: true,
    } = t
    else {
        panic!("{t:?}")
    };
    assert_eq!(
        (records[0].usage, records[0].selector, records[0].mtype),
        (3, 1, 1)
    );
    assert_eq!(records[0].data, vec![0xab; 32]);

    // Unsigned delegation, proven by the parent's NSEC: insecure.
    assert_eq!(
        r.chain("omxp.plain.test").await,
        DnsAnswer::insecure(vec![])
    );
    assert_eq!(
        r.tlsa("_443._tcp.omxp.plain.test").await,
        DnsAnswer::insecure(vec![])
    );
    // Signed customer zone, CNAME to an unsigned hoster (12 §2): insecure.
    assert_eq!(
        r.chain("omxp.mixed.test").await,
        DnsAnswer::insecure(vec!["host.plain.test".to_string()])
    );
    // Unsigned CNAME to a securely denied target: the CNAME's proof counts.
    assert_eq!(r.tlsa("x.plain.test").await, DnsAnswer::insecure(vec![]));
    assert_eq!(
        r.chain("x.plain.test").await,
        DnsAnswer::insecure(vec!["tenant.hoster.test".to_string()])
    );
    // DS does not match the child's key: bogus.
    assert_eq!(r.chain("omxp.bogus.test").await, DnsAnswer::Bogus);
    assert_eq!(r.svcb("_omxp.bogus.test").await, DnsAnswer::Bogus);

    // Discovery on top: AliasMode followed, bogus is a DNSSEC failure.
    let d = Discovery::new(Arc::new(r), &HttpConfig::default());
    let t = d.target("alias.test").await.unwrap().unwrap();
    assert_eq!((t.priority, t.target.as_str()), (1, "mx.a.test"));
    assert_eq!(d.target("ns.test").await.unwrap(), None);
    assert_eq!(d.target("bogus.test").await.unwrap_err().code, Code::Dnssec);
}
