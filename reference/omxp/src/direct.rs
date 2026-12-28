//! Direct path after introduction (10 §4.4, extension `direct-path`):
//! create, sign and verify candidate lists, and pick the addresses worth
//! trying. No QUIC here: the caller supplies the TLS exporter value of the
//! end-to-end connection inside the helper stream as `session`.
//! shortcut: no `/rendezvous/candidates` route, no QUIC or punch datagrams, until the reference gets HTTP/3 and helpers (10 §4).

use crate::discovery::is_global;
use crate::keys::{KeyPair, Purpose};
use crate::model::{KeyUse, Policy, check_domain, split_key_id, typed};
use crate::receipt::{sign_object, verify_object};
use crate::{Code, Context, Error, HOP_SKEW, Result, b64u, b64u_decode, format_time, parse_time};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

/// TLS exporter label of the `session` value (RFC 8446 §7.5), 32 bytes.
pub const EXPORTER_LABEL: &str = "EXPORTER-omxp-direct-path";
pub const MAX_CANDIDATES: usize = 8;
/// Longest allowed `expires - issued`.
pub const MAX_LIFETIME: i64 = 300;
/// Largest accepted request body on `/rendezvous/candidates`.
pub const MAX_LIST_SIZE: usize = 4 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CandidateType {
    Host,
    Reflexive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    #[serde(rename = "type")]
    pub type_: CandidateType,
    pub address: String,
    pub priority: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct List {
    omxp_candidates: u8,
    peer: String,
    session: String,
    issued: String,
    expires: String,
    candidates: Vec<Candidate>,
    #[allow(dead_code)]
    by: String,
    #[allow(dead_code)]
    sig: String,
    #[allow(dead_code)]
    alt_sigs: Option<Value>,
}

/// Parses `<IPv4>:<port>` or `[<IPv6>]:<port>` (no zone ID, port ≥ 1).
pub fn parse_address(s: &str) -> Result<SocketAddr> {
    let a: SocketAddr = s
        .parse()
        .map_err(|_| Error::new(Code::Schema, format!("bad candidate address {s:?}")))?;
    let zone = matches!(a, SocketAddr::V6(v6) if v6.scope_id() != 0);
    if a.port() == 0 || zone || s.contains('%') {
        return Err(Error::new(
            Code::Schema,
            format!("bad candidate address {s:?}"),
        ));
    }
    Ok(a)
}

/// Creates a list for `peer`, bound to `session`, signed with a `hop` key.
pub fn create(
    peer: &str,
    session: &[u8; 32],
    candidates: &[Candidate],
    issued: i64,
    expires: i64,
    key: &KeyPair,
) -> Result<Value> {
    let mut v = json!({
        "omxpCandidates": 1,
        "peer": peer,
        "session": b64u(session),
        "issued": format_time(issued),
        "expires": format_time(expires),
        "candidates": candidates,
    });
    sign_object(&mut v, Context::DirectPath, key)?;
    Ok(v)
}

/// Verifies a list received from `from` (the authenticated other side, whose
/// cached policy is `from_policy`) by `own` on the connection with exporter
/// value `session` (10 §4.4.2 rules 1–5). Returns its candidates.
pub fn verify(
    v: &Value,
    from_policy: &Policy,
    own: &str,
    session: &[u8; 32],
    now: i64,
) -> Result<Vec<Candidate>> {
    let l: List = typed(v.clone())?;
    let issued = parse_time(&l.issued)?;
    let expires = parse_time(&l.expires)?;
    let mut seen = BTreeSet::new();
    if l.omxp_candidates != 1
        || !(1..=MAX_CANDIDATES).contains(&l.candidates.len())
        || expires <= issued
        || expires - issued > MAX_LIFETIME
        || b64u_decode(&l.session)?.len() != 32
    {
        return Err(Error::new(Code::Schema, "candidate list fields"));
    }
    check_domain(&l.peer)?;
    for c in &l.candidates {
        if !seen.insert(parse_address(&c.address)?) {
            return Err(Error::new(Code::Schema, "duplicate candidate address"));
        }
    }
    // Rule 3 before the signature check: a list signed by someone other than
    // the authenticated peer is refused without touching other policies.
    let (by_domain, _) = split_key_id(v["by"].as_str().unwrap_or_default())?;
    if by_domain != from_policy.domain {
        return Err(Error::new(
            Code::Unauthorized,
            format!("list signed by {by_domain}, peer is {}", from_policy.domain),
        ));
    }
    verify_object(
        v,
        Context::DirectPath,
        from_policy,
        KeyUse::Hop,
        Purpose::Current,
    )?;
    if l.peer != own || l.session != b64u(session) {
        return Err(Error::new(
            Code::DirectPathSession,
            "list is for another peer or session",
        ));
    }
    if issued > now + HOP_SKEW {
        return Err(Error::new(Code::HopClockSkew, "list issued in the future"));
    }
    if expires < now - HOP_SKEW {
        return Err(Error::new(Code::HopClockSkew, "list expired"));
    }
    Ok(l.candidates)
}

/// Addresses to try, highest priority first: only those passing 01 §2.5
/// (or allowlisted) and with port 443 or ≥ 1024 (10 §4.4.2).
pub fn usable(candidates: &[Candidate], allow: &[IpAddr]) -> Vec<SocketAddr> {
    let mut c: Vec<(u16, SocketAddr)> = candidates
        .iter()
        .filter_map(|c| Some((c.priority, parse_address(&c.address).ok()?)))
        .filter(|(_, a)| a.port() == 443 || a.port() >= 1024)
        .filter(|(_, a)| is_global(a.ip()) || allow.contains(&a.ip()))
        .collect();
    c.sort_by_key(|x| std::cmp::Reverse(x.0));
    c.into_iter().map(|(_, a)| a).collect()
}
