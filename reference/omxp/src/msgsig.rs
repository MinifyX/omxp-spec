//! Message signatures in `OMXP-Signature` (01 §3.3, §3.5, §4.3): an RFC 8941
//! Dictionary, one Byte Sequence per signature with a `kid` parameter
//! (`<domain>#<kid>`). Each signature is Ed25519 in context `message` over
//! the exact message bytes (01 §3.1). Two members with the same `kid` make
//! the header invalid.

use crate::authz::may_sign;
use crate::keys::{KeyPair, Purpose, check_algs, find_key, pq_critical, verify_ctx};
use crate::model::{KeyUse, Message, Policy, split_key_id};
use crate::{Code, Context, Error, Result, b64};
use sfv::{BareItem, Dictionary, ListEntry, Parser};

/// One parsed signature member.
#[derive(Debug, Clone)]
pub struct Sig {
    pub label: String,
    pub domain: String,
    pub kid: String,
    pub sig: Vec<u8>,
}

/// Signs message bytes; labels are `s1`, `s2`, ...
/// ML-DSA-65 companions sign too (01 §3.5).
pub fn sign(bytes: &[u8], keys: &[&KeyPair]) -> String {
    sign_in(Context::Message, bytes, keys)
}

/// As [`sign`], in another context (`sealed`, `sealed-inner`; 13 §5).
pub fn sign_in(ctx: Context, bytes: &[u8], keys: &[&KeyPair]) -> String {
    keys.iter()
        .flat_map(|k| k.all())
        .enumerate()
        .map(|(i, k)| {
            format!(
                "s{}=:{}:;kid=\"{}\"",
                i + 1,
                b64(&k.sign_ctx(ctx, bytes)),
                k.key_id()
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn parse(header: &str) -> Result<Vec<Sig>> {
    let bad = |m: &str| Error::new(Code::MissingSignature, format!("OMXP-Signature: {m}"));
    let dict: Dictionary = Parser::new(header)
        .parse()
        .map_err(|e| bad(&e.to_string()))?;
    if dict.is_empty() {
        return Err(bad("empty"));
    }
    let mut out = Vec::new();
    for (label, entry) in &dict {
        let ListEntry::Item(item) = entry else {
            return Err(bad("inner list"));
        };
        let sig = item
            .bare_item
            .as_byte_sequence()
            .ok_or_else(|| bad("not a byte sequence"))?;
        let kid = match item.params.get("kid") {
            Some(BareItem::String(s)) => s.as_str().to_string(),
            _ => return Err(bad("missing kid")),
        };
        if out
            .iter()
            .any(|s: &Sig| format!("{}#{}", s.domain, s.kid) == kid)
        {
            return Err(bad("duplicate kid"));
        }
        let (domain, kid) = split_key_id(&kid).map_err(|e| bad(&e.detail))?;
        if out.first().is_some_and(|s: &Sig| s.domain != domain) {
            return Err(Error::new(
                Code::BadSignature,
                "OMXP-Signature: members name different domains",
            ));
        }
        out.push(Sig {
            label: label.as_str().into(),
            domain: domain.into(),
            kid: kid.into(),
            sig: sig.to_vec(),
        });
    }
    Ok(out)
}

/// Verifies all signatures of `header` over `bytes` (01 §3.3, §3.5):
/// every signature must verify, at least one Ed25519 signature must exist,
/// every signing domain that lists `pq-sig` as critical must also have an
/// ML-DSA-65 one, and every signing domain must be the author domain or a
/// delegate whose scope covers `msg`. `policy` returns the (already fetched)
/// policy of a domain. Returns the signing domains.
pub fn verify_message(
    bytes: &[u8],
    header: &str,
    msg: &Message,
    now: i64,
    purpose: Purpose,
    policy: &dyn Fn(&str) -> Option<std::sync::Arc<Policy>>,
) -> Result<Vec<String>> {
    let author = policy(msg.author_domain()).ok_or_else(|| {
        Error::new(
            Code::UnknownKey,
            format!("no policy for {}", msg.author_domain()),
        )
    })?;
    let mut verified = Vec::new();
    for s in parse(header)? {
        may_sign(&author, &s.domain, &msg.from.address, msg.class, now)?;
        let p = policy(&s.domain)
            .ok_or_else(|| Error::new(Code::UnknownKey, format!("no policy for {}", s.domain)))?;
        let key = find_key(&p, &s.kid, KeyUse::Message, purpose)?;
        verify_ctx(&key, Context::Message, bytes, &s.sig)?;
        verified.push((s.domain, key.alg()));
    }
    // An author domain with critical `pq-sig` binds its delegates too (01 §3.5).
    let author_pq = pq_critical(&author);
    check_algs(&verified, |d| {
        author_pq || policy(d).is_some_and(|p| pq_critical(&p))
    })?;
    let mut domains: Vec<String> = verified.into_iter().map(|(d, _)| d).collect();
    domains.dedup();
    Ok(domains)
}

/// Verifies an `OMXP-Signature` value in context `ctx` that only `policy`'s
/// domain may make (sealed outer and inner signatures, 13 §5.1, §5.2):
/// every signature verifies with a `message` key valid for `purpose`, one is
/// Ed25519, an ML-DSA-65 one too if the domain lists `pq-sig` as critical.
/// shortcut: delegates (01 §3.6) cannot sign sealed messages here.
pub fn verify_domain(
    ctx: Context,
    bytes: &[u8],
    header: &str,
    policy: &Policy,
    purpose: Purpose,
) -> Result<()> {
    let mut verified = Vec::new();
    for s in parse(header)? {
        if s.domain != policy.domain {
            return Err(Error::new(
                Code::Unauthorized,
                format!("{} may not sign for {}", s.domain, policy.domain),
            ));
        }
        let key = find_key(policy, &s.kid, KeyUse::Message, purpose)?;
        verify_ctx(&key, ctx, bytes, &s.sig)?;
        verified.push((s.domain, key.alg()));
    }
    check_algs(&verified, |_| pq_critical(policy))
}
