//! DNSSEC-validating resolver for the real network (feature `dns`): a
//! [`Resolver`] on hickory-resolver. Validation runs locally against the
//! IANA root KSKs built into hickory; the upstream servers (system
//! configuration or explicit) only have to answer with DNSSEC records (DO
//! bit), which most recursive resolvers do. A stub that strips RRSIGs makes
//! every signed zone bogus.

use crate::dane::Tlsa;
use crate::discovery::{BoxFuture, DnsAnswer, Resolver, Svcb};
use crate::{Code, Error, Result};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::dnssec::{Proof, TrustAnchors};
use hickory_resolver::proto::rr::rdata::svcb::SvcParamValue;
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use std::net::SocketAddr;
use std::sync::Arc;

pub use hickory_resolver;

/// The DNSSEC status of one lookup result (RFC 4035 §4.3), with the records
/// mapped by `pick`. Only the records on the path from `qname` count
/// (see [`path`]). Server failures and timeouts are indeterminate. A
/// negative answer behind a CNAME carries only the target's proof: see
/// [`followed`].
pub fn answer<T>(
    qname: &Name,
    res: &std::result::Result<Lookup, NetError>,
    pick: impl Fn(&RData) -> Option<T>,
) -> DnsAnswer<T> {
    let (records, proof) = match res {
        Ok(l) => {
            let path = path(qname, l.query().query_type(), l.answers());
            (
                path.iter().filter_map(|r| pick(&r.data)).collect(),
                path.iter()
                    .map(|r| r.proof)
                    .min()
                    .unwrap_or(Proof::Indeterminate),
            )
        }
        // NXDOMAIN/NODATA: the proof of the authority section (SOA, NSEC);
        // none at all proves nothing.
        Err(NetError::Dns(DnsError::NoRecordsFound(nr))) => {
            let auth = nr.authorities.as_deref().unwrap_or_default();
            let soa = nr.soa.as_ref().map(|s| s.proof);
            (
                vec![],
                proofs(auth)
                    .chain(soa)
                    .min()
                    .unwrap_or(Proof::Indeterminate),
            )
        }
        Err(NetError::Dns(DnsError::Nsec { proof, .. })) => (vec![], *proof),
        Err(NetError::Dns(DnsError::DnssecBogus)) => (vec![], Proof::Bogus),
        Err(_) => (vec![], Proof::Indeterminate),
    };
    with_proof(records, proof)
}

fn with_proof<T>(records: Vec<T>, proof: Proof) -> DnsAnswer<T> {
    match proof {
        Proof::Secure => DnsAnswer::secure(records),
        Proof::Insecure => DnsAnswer::insecure(records),
        Proof::Bogus => DnsAnswer::Bogus,
        Proof::Indeterminate => DnsAnswer::Indeterminate,
    }
}

/// The answer records on the path from `qname`, the name asked for (after a
/// CNAME hop, hickory's [`Lookup::query`] is the target): the CNAMEs from it,
/// then the records of the queried type at the end of the chain. Anything
/// else in the answer section (strays from an upstream or someone on the
/// path, signed or not) is ignored, and with it its proof. Proofs order as
/// Indeterminate < Bogus < Insecure < Secure; the weakest one counts.
pub fn path<'a>(qname: &Name, t: RecordType, answers: &'a [Record]) -> Vec<&'a Record> {
    let mut out = vec![];
    let mut cur = qname.clone();
    // Same limit as hickory's CNAME chain.
    for _ in 0..8 {
        let here: Vec<&Record> = answers.iter().filter(|r| r.name == cur).collect();
        let hits: Vec<&Record> = here
            .iter()
            .copied()
            .filter(|r| r.record_type() == t)
            .collect();
        if !hits.is_empty() {
            out.extend(hits);
            break;
        }
        match here.iter().find_map(|r| match &r.data {
            RData::CNAME(c) => Some((*r, c.0.clone())),
            _ => None,
        }) {
            Some((r, next)) => {
                out.push(r);
                cur = next;
            }
            None => break,
        }
    }
    out
}

/// Whether a negative answer is for a CNAME target rather than for `qname`
/// itself: hickory then drops the CNAMEs and their proof, so the caller has
/// to look the CNAME up on its own.
pub fn followed(res: &std::result::Result<Lookup, NetError>, qname: &Name) -> bool {
    let (q, zone) = match res {
        Err(NetError::Dns(DnsError::NoRecordsFound(nr))) => {
            (nr.query.name(), nr.soa.as_ref().map(|s| s.name.clone()))
        }
        Err(NetError::Dns(DnsError::Nsec {
            query, response, ..
        })) => (
            query.name(),
            response
                .authorities
                .iter()
                .find(|r| r.record_type() == RecordType::SOA)
                .map(|r| r.name.clone()),
        ),
        _ => return false,
    };
    q != qname || zone.is_some_and(|z| !z.zone_of(qname))
}

fn proofs(records: &[Record]) -> impl Iterator<Item = Proof> + '_ {
    records
        .iter()
        .filter(|r| r.record_type() != RecordType::RRSIG)
        .map(|r| r.proof)
}

/// Lowercase name without the trailing dot; the root stays ".".
pub fn host(n: &Name) -> String {
    let s = n.to_ascii().to_ascii_lowercase();
    match s.strip_suffix('.') {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => s,
    }
}

pub fn svcb(r: &RData) -> Option<Svcb> {
    let RData::SVCB(s) = r else { return None };
    Some(Svcb {
        priority: s.svc_priority,
        target: host(&s.target_name),
        port: s.svc_params.iter().find_map(|(_, v)| match v {
            SvcParamValue::Port(p) => Some(*p),
            _ => None,
        }),
    })
}

pub fn cname(r: &RData) -> Option<String> {
    match r {
        RData::CNAME(c) => Some(host(&c.0)),
        _ => None,
    }
}

pub fn tlsa(r: &RData) -> Option<Tlsa> {
    let RData::TLSA(t) = r else { return None };
    Some(Tlsa {
        usage: t.cert_usage.into(),
        selector: t.selector.into(),
        mtype: t.matching.into(),
        data: t.cert_data.clone(),
    })
}

/// Combines the answers of one chain (12 §2): bogus or indeterminate if any
/// answer is, otherwise insecure if any is, secure only if all are.
pub fn combine<T>(answers: Vec<DnsAnswer<T>>) -> DnsAnswer<T> {
    let mut out = DnsAnswer::secure(vec![]);
    for a in answers {
        out = match (out, a) {
            (
                DnsAnswer::Records {
                    mut records,
                    secure,
                },
                DnsAnswer::Records {
                    records: r,
                    secure: s,
                },
            ) => {
                records.extend(r);
                DnsAnswer::Records {
                    records,
                    secure: secure && s,
                }
            }
            (DnsAnswer::Records { .. }, bad) | (bad, _) => bad,
        };
    }
    out
}

/// hickory-resolver with DNSSEC validation, CNAMEs kept in answers.
pub struct DnsResolver(TokioResolver);

impl DnsResolver {
    /// `servers` are the upstream resolvers (UDP and TCP); empty means the
    /// system configuration (`/etc/resolv.conf`). `anchors` replaces the
    /// built-in root KSKs (tests with their own signed zone).
    pub fn new(servers: &[SocketAddr], anchors: Option<TrustAnchors>) -> Result<DnsResolver> {
        let err = |e: NetError| Error::new(Code::PolicyFetch, format!("DNS resolver: {e}"));
        let provider = TokioRuntimeProvider::default();
        let mut b = if servers.is_empty() {
            TokioResolver::builder(provider).map_err(err)?
        } else {
            let ns = servers.iter().map(|s| {
                let mut c = NameServerConfig::udp_and_tcp(s.ip());
                for conn in &mut c.connections {
                    conn.port = s.port();
                }
                c
            });
            TokioResolver::builder_with_config(
                ResolverConfig::from_name_servers(ns.collect()),
                provider,
            )
        };
        let o = b.options_mut();
        // Fixed instead of resolv.conf: an unreachable zone costs at most
        // 2 × 3 s per lookup.
        o.timeout = std::time::Duration::from_secs(3);
        o.attempts = 2;
        o.validate = true;
        o.preserve_intermediates = true;
        if let Some(a) = anchors {
            b = b.with_trust_anchor(Arc::new(a));
        }
        Ok(DnsResolver(b.build().map_err(err)?))
    }

    /// [`answer`] of one lookup; a negative answer behind a CNAME also takes
    /// the proof of that CNAME (12 §2: every answer on the path counts).
    async fn get<T>(
        &self,
        name: &str,
        t: RecordType,
        pick: fn(&RData) -> Option<T>,
    ) -> DnsAnswer<T> {
        let Ok(n) = fqdn(name) else {
            return DnsAnswer::Indeterminate;
        };
        let res = self.0.lookup(n.clone(), t).await;
        let out = answer(&n, &res, pick);
        // Only a secure answer can get weaker. Saves the lookup in the common
        // insecure case; systemd-resolved's stub lets CNAME queries with the
        // DO bit time out, which would turn insecure into indeterminate.
        if !matches!(out, DnsAnswer::Records { secure: true, .. }) || !followed(&res, &n) {
            return out;
        }
        let c = self.0.lookup(n.clone(), RecordType::CNAME).await;
        combine(vec![out, answer(&n, &c, |_| None)])
    }
}

/// Fully qualified: no search domains.
fn fqdn(name: &str) -> std::result::Result<Name, NetError> {
    Ok(Name::from_ascii(format!(
        "{}.",
        name.trim_end_matches('.')
    ))?)
}

impl Resolver for DnsResolver {
    fn svcb<'a>(&'a self, owner: &'a str) -> BoxFuture<'a, DnsAnswer> {
        Box::pin(self.get(owner, RecordType::SVCB, svcb))
    }

    fn addrs<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Vec<SocketAddr>> {
        Box::pin(async move {
            let Ok(n) = fqdn(host) else { return vec![] };
            let (aaaa, a) = tokio::join!(
                self.0.lookup(n.clone(), RecordType::AAAA),
                self.0.lookup(n.clone(), RecordType::A)
            );
            [aaaa, a]
                .iter()
                .flatten()
                .flat_map(|l| path(&n, l.query().query_type(), l.answers()))
                .filter_map(|r| match &r.data {
                    RData::A(a) => Some(SocketAddr::new(a.0.into(), 0)),
                    RData::AAAA(a) => Some(SocketAddr::new(a.0.into(), 0)),
                    _ => None,
                })
                .collect()
        })
    }

    /// CNAMEs from the A or AAAA answer, status over both.
    fn chain<'a>(&'a self, host: &'a str) -> BoxFuture<'a, DnsAnswer<String>> {
        Box::pin(async move {
            let (a, aaaa) = tokio::join!(
                self.get(host, RecordType::A, cname),
                self.get(host, RecordType::AAAA, cname)
            );
            let longer = match (&a, &aaaa) {
                (DnsAnswer::Records { records: x, .. }, DnsAnswer::Records { records: y, .. })
                    if y.len() > x.len() =>
                {
                    y.clone()
                }
                (DnsAnswer::Records { records: x, .. }, _) => x.clone(),
                _ => vec![],
            };
            match combine(vec![a, aaaa]) {
                DnsAnswer::Records { secure, .. } => DnsAnswer::Records {
                    records: longer,
                    secure,
                },
                bad => bad,
            }
        })
    }

    fn tlsa<'a>(&'a self, name: &'a str) -> BoxFuture<'a, DnsAnswer<Tlsa>> {
        Box::pin(self.get(name, RecordType::TLSA, tlsa))
    }
}
