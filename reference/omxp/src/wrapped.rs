//! Verification of every wrapped original (01 §5.5.1): one result per layer,
//! outermost first, within the receiver's limits. A failed or skipped layer
//! never rejects the delivery; it and everything below it is quoted data
//! without provenance.

use crate::keys::Purpose;
use crate::model::{ForwardKind, Forwarded, Message, Policy, Provenance};
use crate::{Code, msgsig, parse_time, sha256_id};
use std::collections::HashMap;
use std::sync::Arc;

/// Reason for a layer beyond the receiver's limits.
pub const LIMIT: &str = "limit";
/// Reason for a layer below a layer that did not verify.
pub const OUTER: &str = "outer-unverified";

/// Receiver limits of 01 §5.5.1. The defaults are the maxima; a receiver
/// may choose lower values, but always checks at least one layer.
#[derive(Debug, Clone, Copy)]
pub struct LayerLimits {
    pub layers: usize,
    pub bytes: usize,
    pub signatures: usize,
}

impl Default for LayerLimits {
    fn default() -> Self {
        LayerLimits {
            layers: 8,
            bytes: 4 * 1024 * 1024,
            signatures: 16,
        }
    }
}

/// The result for one wrapped original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer {
    /// Message ID (its `chain` entry).
    pub id: String,
    /// `from` of the layer, if it was parsed.
    pub from: Option<String>,
    /// Provenance (06 §2.2), or the reason the layer has none: a problem
    /// code of 01 §4.7, [`LIMIT`] or [`OUTER`].
    pub result: Result<Provenance, &'static str>,
    /// The policies of the layer's author and of every domain whose keys
    /// verified its signature are log-confirmed; `false` is the warning
    /// `not-log-confirmed` (12 §5, 06 §2.3). Always `false` without
    /// provenance, `true` for a forwarded SMTP original (no policy).
    pub log_confirmed: bool,
}

struct Budget {
    limits: LayerLimits,
    bytes: usize,
    signatures: usize,
}

/// Verifies all layers below `wrapper`. `blob` returns stored blob bytes,
/// `policy(domain, kid)` the policy of a domain and whether it is
/// log-confirmed (None if unavailable).
pub async fn verify_layers<P, F>(
    wrapper: &Message,
    limits: LayerLimits,
    blob: impl Fn(&str) -> Option<Vec<u8>>,
    policy: P,
) -> Vec<Layer>
where
    P: Fn(String, Option<String>) -> F,
    F: Future<Output = Option<(Arc<Policy>, bool)>>,
{
    let mut out = Vec::new();
    let mut budget = Budget {
        limits,
        bytes: 0,
        signatures: 0,
    };
    let mut parent = wrapper.forwarded.clone();
    while let Some(f) = parent.take() {
        let mut l = Layer {
            id: f.original.clone(),
            from: None,
            result: Err(LIMIT),
            log_confirmed: false,
        };
        if out.len() < limits.layers.max(1) {
            match check(&f, &mut l, &mut budget, &blob, &policy).await {
                Ok((p, confirmed, next)) => {
                    l.result = Ok(p);
                    l.log_confirmed = confirmed;
                    parent = next;
                }
                Err(r) => l.result = Err(r),
            }
        }
        let stop = l.result.err();
        out.push(l);
        if let Some(r) = stop {
            // Deeper layers as the parent's `chain` names them, not parsed.
            let reason = if r == LIMIT { LIMIT } else { OUTER };
            let deeper = &f.chain[..f.chain.len().saturating_sub(1)];
            out.extend(deeper.iter().rev().map(|id| Layer {
                id: id.clone(),
                from: None,
                result: Err(reason),
                log_confirmed: false,
            }));
            break;
        }
    }
    out
}

/// One layer: `f` is the `forwarded` field of the layer above it.
async fn check<P, F>(
    f: &Forwarded,
    l: &mut Layer,
    budget: &mut Budget,
    blob: &impl Fn(&str) -> Option<Vec<u8>>,
    policy: &P,
) -> Result<(Provenance, bool, Option<Forwarded>), &'static str>
where
    P: Fn(String, Option<String>) -> F,
    F: Future<Output = Option<(Arc<Policy>, bool)>>,
{
    let code = |e: crate::Error| e.code.as_str();
    if f.kind == ForwardKind::Smtp {
        // shortcut: a tunnel inside a forwarded SMTP original is not
        // verified (06 §2.2 `omxp-tunnelled`); add when wrapped SMTP mail
        // with tunnels shows up in practice.
        let pass = f.smtp_auth.as_ref().is_some_and(|a| a.result == "pass");
        return Ok((
            if pass {
                Provenance::SmtpAuthenticated
            } else {
                Provenance::SmtpUnauthenticated
            },
            true,
            None,
        ));
    }
    let bytes = blob(&f.original).ok_or(Code::UndeclaredBlob.as_str())?;
    if sha256_id(&bytes) != f.original {
        return Err(Code::BlobMismatch.as_str());
    }
    budget.bytes += bytes.len();
    if budget.bytes > budget.limits.bytes {
        return Err(LIMIT);
    }
    let msg = Message::parse(&bytes).map_err(code)?;
    l.from = Some(msg.from.address.clone());
    let header = f.signature.as_deref().unwrap_or_default();
    let sigs = msgsig::parse(header).map_err(code)?;
    budget.signatures += sigs.len();
    if budget.signatures > budget.limits.signatures {
        return Err(LIMIT);
    }
    // Chain rule (01 §5.5): this layer's `chain` is the parent's without
    // its last entry.
    let rest = &f.chain[..f.chain.len() - 1];
    let ok = match &msg.forwarded {
        Some(g) => g.chain == rest,
        None => rest.is_empty(),
    };
    if !ok {
        return Err(Code::Schema.as_str());
    }
    let mut policies = HashMap::new();
    let mut confirmed = HashMap::new();
    let author = msg.author_domain().to_string();
    let wanted =
        std::iter::once((author, None)).chain(sigs.into_iter().map(|s| (s.domain, Some(s.kid))));
    for (d, kid) in wanted {
        let (p, c) = policy(d.clone(), kid)
            .await
            .ok_or(Code::PolicyFetch.as_str())?;
        confirmed.insert(d.clone(), c);
        policies.insert(d, p);
    }
    // Retired keys count if valid at the original's date; freshness does
    // not apply (01 §3.7 rule 3).
    let at = parse_time(&msg.date).map_err(code)?;
    let signers = msgsig::verify_message(&bytes, header, &msg, at, Purpose::Stored { at }, &|d| {
        policies.get(d).cloned()
    })
    .map_err(code)?;
    // 12 §5 per layer: the author's policy and every verifying signer's.
    let all = std::iter::once(msg.author_domain())
        .chain(signers.iter().map(String::as_str))
        .all(|d| confirmed.get(d).copied().unwrap_or(false));
    Ok((Provenance::Omxp, all, msg.forwarded))
}

/// Runs a future that never waits, e.g. `verify_layers` with policies
/// already at hand (test vectors).
pub fn ready<T>(f: impl Future<Output = T>) -> T {
    let mut f = std::pin::pin!(f);
    match f
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("future waited"),
    }
}
