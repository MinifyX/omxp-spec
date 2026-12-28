//! Hop authentication (01 §3.2): HTTP Message Signatures (RFC 9421) with an
//! Ed25519 `hop` key (plus an ML-DSA-65 one for `pq-sig`, 01 §3.5), covering at least `@method`, `@target-uri`, and with a
//! body `content-type` and `content-digest` (RFC 9530), plus
//! `idempotency-key` when present. Parameters `created`, `keyid`, `nonce`,
//! `alg` (`ed25519` or `ml-dsa-65`) and `tag="omxp-hop"` are required.
//!
//! Minimal RFC 9421 subset: covered components are `@method`, `@target-uri`
//! and plain header fields (no `;sf`/`;key`/`;bs`/`;req` flags, no other
//! derived components). `expires` is honoured; other parameters are ignored.

use crate::keys::{KeyPair, Purpose, check_algs, find_key, pq_critical};
use crate::model::{Alg, KeyUse, Policy, split_key_id};
use crate::{Code, Error, HOP_SKEW, Result, b64};
use axum::http::HeaderMap;
use sfv::{BareItem, Dictionary, FieldType, Key, ListEntry, Parser};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub const TAG: &str = "omxp-hop";

/// RFC 9421 `alg` value of a key algorithm (`ml-dsa-65` is provisional, 01 §3.5).
pub fn alg_name(alg: Alg) -> &'static str {
    match alg {
        Alg::Ed25519 => "ed25519",
        Alg::MlDsa65 => "ml-dsa-65",
    }
}

/// `Content-Digest` value (RFC 9530) with SHA-256.
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", b64(&Sha256::digest(body)))
}

/// Checks a `Content-Digest` header against the body. Other algorithms in the
/// dictionary are ignored; `sha-256` is required.
pub fn check_digest(header: Option<&str>, body: &[u8]) -> Result<()> {
    let bad = |m: &str| Error::new(Code::DigestMismatch, m.to_string());
    let dict: Dictionary = Parser::new(header.ok_or_else(|| bad("no Content-Digest"))?)
        .parse()
        .map_err(|_| bad("malformed Content-Digest"))?;
    let got = match dict.get("sha-256") {
        Some(ListEntry::Item(i)) => i
            .bare_item
            .as_byte_sequence()
            .ok_or_else(|| bad("sha-256 not bytes"))?,
        _ => return Err(bad("no sha-256 member")),
    };
    if got != Sha256::digest(body).as_slice() {
        return Err(bad("body does not match Content-Digest"));
    }
    Ok(())
}

/// The three headers a signed request carries.
#[derive(Debug, Clone)]
pub struct SignedHeaders {
    pub content_digest: String,
    pub signature_input: String,
    pub signature: String,
    /// The RFC 9421 signature base of each signature (`sig1`, `sig2`), for
    /// test vectors and debugging.
    pub bases: Vec<String>,
}

/// What a request carries besides method and URI.
#[derive(Debug, Clone, Copy, Default)]
pub struct Request<'a> {
    pub body: &'a [u8],
    pub content_type: Option<&'a str>,
    pub idempotency_key: Option<&'a str>,
    /// RFC 9421 `nonce` of `sig1`; random when `None`. Without it two
    /// identical requests in the same second (a commit retry) would carry
    /// identical signatures and trip the receiver's replay cache (01 §3.2).
    /// A fixed nonce gives `sig2` one derived from it (TEST ONLY vectors).
    pub nonce: Option<&'a str>,
}

/// Signs a request with label `sig1`, and `sig2` with the ML-DSA-65
/// companion of `key` if it has one (01 §3.5). `content_digest` is empty
/// when the request has no body (then neither it nor `Content-Type` is
/// covered).
pub fn sign(
    method: &str,
    target_uri: &str,
    req: Request,
    key: &KeyPair,
    created: i64,
) -> SignedHeaders {
    let cd = if req.body.is_empty() {
        String::new()
    } else {
        content_digest(req.body)
    };
    let mut comps = vec![("@method", method), ("@target-uri", target_uri)];
    if !req.body.is_empty() {
        comps.push((
            "content-type",
            req.content_type.unwrap_or("application/octet-stream"),
        ));
        comps.push(("content-digest", &cd));
    }
    if let Some(k) = req.idempotency_key {
        comps.push(("idempotency-key", k));
    }
    let names: Vec<String> = comps.iter().map(|(n, _)| format!("\"{n}\"")).collect();
    let (mut inputs, mut sigs, mut bases) = (Vec::new(), Vec::new(), Vec::new());
    for (i, k) in key.all().enumerate() {
        let nonce = match req.nonce {
            Some(n) if i == 0 => n.to_string(),
            Some(n) => crate::b64u(&Sha256::digest(n.as_bytes())[..12]),
            None => crate::b64u(&crate::random_bytes::<12>()),
        };
        let params = format!(
            "({});created={created};keyid=\"{}\";nonce=\"{nonce}\";alg=\"{}\";tag=\"{TAG}\"",
            names.join(" "),
            k.key_id(),
            alg_name(k.alg()),
        );
        let base = signature_base(&comps, &params);
        let label = format!("sig{}", i + 1);
        inputs.push(format!("{label}={params}"));
        sigs.push(format!("{label}=:{}:", b64(&k.sign(base.as_bytes()))));
        bases.push(base);
    }
    SignedHeaders {
        content_digest: cd,
        signature_input: inputs.join(", "),
        signature: sigs.join(", "),
        bases,
    }
}

/// RFC 9421 §2.5 signature base.
pub fn signature_base(components: &[(&str, &str)], params: &str) -> String {
    let mut s = String::new();
    for (name, value) in components {
        s.push_str(&format!("\"{name}\": {value}\n"));
    }
    s.push_str(&format!("\"@signature-params\": {params}"));
    s
}

/// One parsed signature of a request.
#[derive(Debug, Clone)]
pub struct HopSig {
    pub label: String,
    pub domain: String,
    pub kid: String,
    pub alg: Alg,
    pub created: i64,
    pub expires: Option<i64>,
    pub components: Vec<String>,
    /// Serialized inner list with parameters, the `@signature-params` value.
    pub params: String,
    pub sig: Vec<u8>,
}

/// Parses `Signature-Input` and `Signature`.
pub fn parse(signature_input: &str, signature: &str) -> Result<Vec<HopSig>> {
    let bad = |m: String| Error::new(Code::MissingSignature, m);
    let input: Dictionary = Parser::new(signature_input)
        .parse()
        .map_err(|e| bad(format!("Signature-Input: {e}")))?;
    let sigs: Dictionary = Parser::new(signature)
        .parse()
        .map_err(|e| bad(format!("Signature: {e}")))?;
    let mut out = Vec::new();
    for (label, entry) in &input {
        let ListEntry::InnerList(list) = entry else {
            return Err(bad(format!("{}: not an inner list", label.as_str())));
        };
        let string = |k: &str| {
            list.params
                .get(k)
                .and_then(BareItem::as_string)
                .map(|s| s.as_str())
        };
        // Signatures of other parties (proxies, CDNs) are not hop signatures (01 §3.5).
        if string("tag") != Some(TAG) {
            continue;
        }
        let mut components = Vec::new();
        for item in &list.items {
            if !item.params.is_empty() {
                return Err(bad("component parameters are not supported".into()));
            }
            let name = item
                .bare_item
                .as_string()
                .ok_or_else(|| bad("component is not a string".into()))?;
            components.push(name.as_str().to_string());
        }
        let int = |k: &str| {
            list.params
                .get(k)
                .and_then(BareItem::as_integer)
                .map(i64::from)
        };
        let created = int("created").ok_or_else(|| bad("missing created".into()))?;
        let keyid = match list.params.get("keyid") {
            Some(BareItem::String(s)) => s.as_str().to_string(),
            _ => return Err(bad("missing keyid".into())),
        };
        let alg = [Alg::Ed25519, Alg::MlDsa65]
            .into_iter()
            .find(|a| string("alg") == Some(alg_name(*a)))
            .ok_or_else(|| bad("alg=\"ed25519\" or \"ml-dsa-65\" required".into()))?;
        if string("nonce").is_none_or(str::is_empty) {
            return Err(bad("nonce required".into()));
        }
        let (domain, kid) = split_key_id(&keyid).map_err(|e| bad(e.detail))?;
        let sig = match sigs.get(label) {
            Some(ListEntry::Item(i)) => i
                .bare_item
                .as_byte_sequence()
                .ok_or_else(|| bad("Signature not bytes".into()))?,
            _ => return Err(bad(format!("no Signature for {}", label.as_str()))),
        };
        // @signature-params is the re-serialised member value (RFC 9421 §2.3).
        let mut one = Dictionary::new();
        one.insert(
            Key::from_string(label.as_str().into()).expect("valid key"),
            entry.clone(),
        );
        let ser = one.serialize().expect("non-empty");
        let params = ser[label.as_str().len() + 1..].to_string();
        out.push(HopSig {
            label: label.as_str().into(),
            domain: domain.into(),
            kid: kid.into(),
            alg,
            created,
            expires: int("expires"),
            components,
            params,
            sig: sig.to_vec(),
        });
    }
    if out.is_empty() {
        return Err(bad(format!("no signature with tag=\"{TAG}\"")));
    }
    Ok(out)
}

/// Value of a header component (RFC 9421 §2.1): field lines trimmed and joined by ", ".
fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let vals: Vec<String> = headers
        .get_all(name)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()).trim().to_string())
        .collect();
    (!vals.is_empty()).then(|| vals.join(", "))
}

/// Verifies all request signatures with active `hop` keys and returns the
/// delivering domain. `has_body`: the request carries a non-empty body.
/// `policy` returns a domain's policy. Every signature must verify with a key
/// of its `alg`, at least one must be Ed25519, and all must be from one
/// domain. An ML-DSA-65 one is required if that domain lists `pq-sig` as
/// critical, or if `receiver_pq` (the receiver's own policy does, 01 §3.5).
#[allow(clippy::too_many_arguments)]
pub fn verify_request(
    method: &str,
    target_uri: &str,
    headers: &HeaderMap,
    has_body: bool,
    sigs: &[HopSig],
    now: i64,
    policy: &dyn Fn(&str) -> Result<Arc<Policy>>,
    receiver_pq: bool,
) -> Result<String> {
    let domain = &sigs
        .first()
        .ok_or_else(|| Error::new(Code::MissingSignature, "no signature"))?
        .domain;
    let mut verified = Vec::new();
    for s in sigs {
        if &s.domain != domain {
            return Err(Error::new(
                Code::BadSignature,
                "hop signatures from different domains",
            ));
        }
        let mut required = vec!["@method", "@target-uri"];
        if has_body {
            required.extend(["content-type", "content-digest"]);
        }
        if headers.contains_key("idempotency-key") {
            required.push("idempotency-key");
        }
        if let Some(missing) = required
            .iter()
            .find(|r| !s.components.iter().any(|c| c == *r))
        {
            return Err(Error::new(
                Code::MissingSignature,
                format!("{missing} not covered"),
            ));
        }
        if (s.created - now).abs() > HOP_SKEW {
            return Err(Error::new(
                Code::HopClockSkew,
                format!("created {} too far from now {now}", s.created),
            ));
        }
        if s.expires.is_some_and(|e| e < now) {
            return Err(Error::new(Code::HopClockSkew, "signature expired"));
        }
        let mut comps = Vec::new();
        for c in &s.components {
            let v = match c.as_str() {
                "@method" => method.to_ascii_uppercase(),
                "@target-uri" => target_uri.to_string(),
                c if c.starts_with('@') => {
                    return Err(Error::new(
                        Code::MissingSignature,
                        format!("component {c} not supported"),
                    ));
                }
                c => header_value(headers, c).ok_or_else(|| {
                    Error::new(
                        Code::MissingSignature,
                        format!("covered header {c} missing"),
                    )
                })?,
            };
            comps.push((c.as_str(), v));
        }
        let pairs: Vec<(&str, &str)> = comps.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let base = signature_base(&pairs, &s.params);
        let p = policy(&s.domain)?;
        let k = find_key(&p, &s.kid, KeyUse::Hop, Purpose::Current)?;
        if k.alg() != s.alg {
            return Err(Error::new(
                Code::BadSignature,
                format!("alg of {} does not match its key", s.label),
            ));
        }
        k.verify(base.as_bytes(), &s.sig)?;
        verified.push((s.domain.clone(), k.alg()));
    }
    let pq = receiver_pq || pq_critical(policy(domain)?.as_ref());
    check_algs(&verified, |_| pq)?;
    Ok(domain.clone())
}
