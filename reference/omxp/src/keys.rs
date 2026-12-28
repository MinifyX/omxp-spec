//! Domain keys (01 §3.1): Ed25519 and, for extension `pq-sig`, ML-DSA-65
//! (01 §3.5). Key lookup with retired/revoked rules and rotation
//! endorsement / key continuity (01 §3.4).

use crate::model::{Alg, Endorsement, Key, KeyUse, Policy, PolicySig};
use crate::{Code, Context, Error, Result, b64u, b64u_decode, jcs, parse_time, signed_bytes};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ml_dsa::{EncodedVerifyingKey, Keypair as _, MlDsa65};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Extension ID of hybrid post-quantum signatures (01 §3.5).
pub const PQ_SIG: &str = "pq-sig";

/// `pub`: the raw 32-byte Ed25519 key, base64url without padding (01 §3.1).
pub fn encode_pub(k: &VerifyingKey) -> String {
    b64u(k.as_bytes())
}

pub fn decode_pub(s: &str) -> Result<VerifyingKey> {
    let raw: [u8; 32] = b64u_decode(s)
        .ok()
        .and_then(|r| r.try_into().ok())
        .filter(|_| s.len() == 43)
        .ok_or_else(|| Error::new(Code::PolicyInvalid, "pub is not a 32-byte base64url key"))?;
    VerifyingKey::from_bytes(&raw)
        .map_err(|_| Error::new(Code::PolicyInvalid, "invalid Ed25519 point"))
}

/// A public key of a supported algorithm.
#[derive(Debug, Clone)]
pub enum PubKey {
    Ed25519(VerifyingKey),
    MlDsa65(Box<ml_dsa::VerifyingKey<MlDsa65>>),
}

impl PubKey {
    pub fn alg(&self) -> Alg {
        match self {
            PubKey::Ed25519(_) => Alg::Ed25519,
            PubKey::MlDsa65(_) => Alg::MlDsa65,
        }
    }

    /// Verifies `sig` over `data`; ML-DSA-65 in pure mode with an empty
    /// context string (01 §3.5).
    pub fn verify(&self, data: &[u8], sig: &[u8]) -> Result<()> {
        let malformed = || Error::new(Code::BadSignature, "malformed signature");
        let ok = match self {
            PubKey::Ed25519(k) => {
                let sig = Signature::from_slice(sig).map_err(|_| malformed())?;
                k.verify(data, &sig).is_ok()
            }
            PubKey::MlDsa65(k) => {
                let sig = ml_dsa::Signature::<MlDsa65>::try_from(sig).map_err(|_| malformed())?;
                k.verify_with_context(data, &[], &sig)
            }
        };
        if !ok {
            return Err(Error::new(Code::BadSignature, "signature does not verify"));
        }
        Ok(())
    }
}

/// Decodes the `pub` of a policy key: 32 bytes for Ed25519, the 1952-byte
/// FIPS 204 encoding for ML-DSA-65, base64url without padding.
pub fn decode_key(k: &Key) -> Result<PubKey> {
    match k.alg {
        Alg::Ed25519 => decode_pub(&k.pub_).map(PubKey::Ed25519),
        Alg::MlDsa65 => {
            let enc = b64u_decode(&k.pub_)
                .ok()
                .filter(|_| k.pub_.len() == 2603)
                .and_then(|r| EncodedVerifyingKey::<MlDsa65>::try_from(r.as_slice()).ok())
                .ok_or_else(|| {
                    Error::new(
                        Code::PolicyInvalid,
                        "pub is not a 1952-byte base64url ML-DSA-65 key",
                    )
                })?;
            Ok(PubKey::MlDsa65(Box::new(ml_dsa::VerifyingKey::decode(
                &enc,
            ))))
        }
    }
}

#[derive(Clone)]
pub enum Signing {
    Ed25519(Box<SigningKey>),
    /// `hedged`: FIPS 204 hedged signing (fresh randomness per signature).
    /// Only TEST ONLY keys sign deterministically, so vectors are reproducible.
    MlDsa65 {
        key: Arc<ml_dsa::SigningKey<MlDsa65>>,
        hedged: bool,
    },
}

/// A private key with its `<domain>#<kid>`. `pq` is an optional ML-DSA-65
/// companion key (01 §3.5): every signature made with this key pair is then
/// made with both, the companion's next to the Ed25519 one.
#[derive(Clone)]
pub struct KeyPair {
    pub domain: String,
    pub kid: String,
    pub signing: Signing,
    pub pq: Option<Box<KeyPair>>,
}

impl KeyPair {
    pub fn generate(domain: &str, kid: &str) -> KeyPair {
        Self::from_seed(domain, kid, crate::random_bytes())
    }

    /// Ed25519 key from its 32-byte seed.
    pub fn from_seed(domain: &str, kid: &str, seed: [u8; 32]) -> KeyPair {
        KeyPair {
            domain: domain.into(),
            kid: kid.into(),
            signing: Signing::Ed25519(Box::new(SigningKey::from_bytes(&seed))),
            pq: None,
        }
    }

    /// ML-DSA-65 key from its 32-byte FIPS 204 seed, signing hedged.
    pub fn ml_dsa_from_seed(domain: &str, kid: &str, seed: [u8; 32]) -> KeyPair {
        KeyPair {
            domain: domain.into(),
            kid: kid.into(),
            signing: Signing::MlDsa65 {
                key: Arc::new(ml_dsa::SigningKey::from_seed(&seed.into())),
                hedged: true,
            },
            pq: None,
        }
    }

    pub fn ml_dsa_generate(domain: &str, kid: &str) -> KeyPair {
        Self::ml_dsa_from_seed(domain, kid, crate::random_bytes())
    }

    fn test_seed(domain: &str, kid: &str) -> [u8; 32] {
        Sha256::digest(format!("omxp-test-key:{domain}#{kid}")).into()
    }

    /// TEST ONLY: deterministic key from a label, for tests and test vectors.
    pub fn insecure_test_key(domain: &str, kid: &str) -> KeyPair {
        Self::from_seed(domain, kid, Self::test_seed(domain, kid))
    }

    /// TEST ONLY: deterministic ML-DSA-65 key from a label that also signs
    /// deterministically (FIPS 204 deterministic variant).
    pub fn insecure_test_ml_dsa_key(domain: &str, kid: &str) -> KeyPair {
        let mut k = Self::ml_dsa_from_seed(domain, kid, Self::test_seed(domain, kid));
        if let Signing::MlDsa65 { hedged, .. } = &mut k.signing {
            *hedged = false;
        }
        k
    }

    /// Adds an ML-DSA-65 companion key (01 §3.5).
    pub fn with_pq(mut self, pq: KeyPair) -> KeyPair {
        assert_eq!(pq.alg(), Alg::MlDsa65, "companion must be ML-DSA-65");
        self.pq = Some(Box::new(pq));
        self
    }

    /// This key followed by its companion, if any: the keys to sign with.
    pub fn all(&self) -> impl Iterator<Item = &KeyPair> {
        std::iter::once(self).chain(self.pq.as_deref())
    }

    pub fn alg(&self) -> Alg {
        match self.signing {
            Signing::Ed25519(_) => Alg::Ed25519,
            Signing::MlDsa65 { .. } => Alg::MlDsa65,
        }
    }

    pub fn key_id(&self) -> String {
        format!("{}#{}", self.domain, self.kid)
    }

    /// The Ed25519 public key. Panics for an ML-DSA-65 key.
    pub fn verifying(&self) -> VerifyingKey {
        match &self.signing {
            Signing::Ed25519(k) => k.verifying_key(),
            Signing::MlDsa65 { .. } => panic!("{} is not an Ed25519 key", self.key_id()),
        }
    }

    /// The 32-byte seed (Ed25519 secret key or FIPS 204 seed).
    pub fn seed(&self) -> [u8; 32] {
        match &self.signing {
            Signing::Ed25519(k) => k.to_bytes(),
            Signing::MlDsa65 { key, .. } => key.to_seed().into(),
        }
    }

    /// `pub` as published in the policy (01 §3.1, §3.5).
    pub fn pub_b64(&self) -> String {
        match &self.signing {
            Signing::Ed25519(k) => encode_pub(&k.verifying_key()),
            Signing::MlDsa65 { key, .. } => b64u(&key.verifying_key().encode()),
        }
    }

    /// Raw signature over `data` with this key only (hop signatures sign the
    /// RFC 9421 base directly). ML-DSA-65: pure mode, empty context string.
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        match &self.signing {
            Signing::Ed25519(k) => k.sign(data).to_bytes().to_vec(),
            Signing::MlDsa65 { key, hedged } => {
                let rnd = if *hedged {
                    crate::random_bytes::<32>()
                } else {
                    [0; 32]
                };
                // FIPS 204 Algorithm 2: M' = 0 || |ctx| || ctx || M, ctx empty.
                key.expanded_key()
                    .sign_internal(&[&[0, 0], data], &rnd.into())
                    .encode()
                    .to_vec()
            }
        }
    }

    /// Signature in a context (01 §3.1) with this key only.
    pub fn sign_ctx(&self, ctx: Context, payload: &[u8]) -> Vec<u8> {
        self.sign(&signed_bytes(ctx, payload))
    }

    /// The policy `keys` entry for this key.
    pub fn policy_key(&self, uses: &[KeyUse]) -> Key {
        Key {
            kid: self.kid.clone(),
            alg: self.alg(),
            pub_: self.pub_b64(),
            use_: uses.to_vec(),
            endorsement: None,
            valid_from: None,
            valid_until: None,
            compromised_since: None,
        }
    }

    /// Policy `keys` entries for this key and its companion.
    pub fn policy_keys(&self, uses: &[KeyUse]) -> Vec<Key> {
        self.all().map(|k| k.policy_key(uses)).collect()
    }
}

pub fn verify_ctx(key: &PubKey, ctx: Context, payload: &[u8], sig: &[u8]) -> Result<()> {
    key.verify(&signed_bytes(ctx, payload), sig)
}

/// The domain lists `pq-sig` in `critical`: all its signatures are hybrid
/// (01 §3.5 stripping protection).
pub fn pq_critical(p: &Policy) -> bool {
    p.critical.iter().flatten().any(|c| c == PQ_SIG)
}

/// Algorithm rules of one signature slot (01 §3.5), given the (domain,
/// algorithm) of every signature that verified: at least one Ed25519, and an
/// ML-DSA-65 one from every domain for which `pq_required` holds.
pub fn check_algs(verified: &[(String, Alg)], pq_required: impl Fn(&str) -> bool) -> Result<()> {
    if !verified.iter().any(|(_, a)| *a == Alg::Ed25519) {
        return Err(Error::new(
            Code::MissingSignature,
            "no valid Ed25519 signature",
        ));
    }
    for (d, _) in verified {
        if pq_required(d) && !verified.iter().any(|(e, a)| e == d && *a == Alg::MlDsa65) {
            return Err(Error::new(
                Code::MissingSignature,
                format!("{d} lists {PQ_SIG} as critical; ML-DSA-65 signature missing"),
            ));
        }
    }
    Ok(())
}

/// What a key is looked up for.
#[derive(Debug, Clone, Copy)]
pub enum Purpose {
    /// A direct delivery: active keys only (01 §3.4).
    Current,
    /// Stored, archived or wrapped objects, and tunnels (06 §5.4): active
    /// keys, or retired keys whose validity window contains `at`.
    /// Revoked keys are rejected; use `Evidence` to date them.
    Stored { at: i64 },
    /// Evidence bundles (09 §11): like `Stored`, but revoked keys are also
    /// returned so the caller can check the signature and then grade the
    /// evidence that dates it before `compromisedSince`.
    Evidence { at: i64 },
}

/// Finds key `kid` of `policy` for `use_` (01 §3.1, §3.4).
pub fn find_key(policy: &Policy, kid: &str, use_: KeyUse, purpose: Purpose) -> Result<PubKey> {
    let id = format!("{}#{kid}", policy.domain);
    let revoked = policy.revoked.iter().find(|r| r.kid == kid);
    if revoked.is_some() && !matches!(purpose, Purpose::Evidence { .. }) {
        return Err(Error::new(Code::RevokedKey, id));
    }
    let key = if let Some(k) = policy.keys.iter().find(|k| k.kid == kid) {
        k
    } else if let Some(k) = revoked {
        k
    } else if let Some(k) = policy.retired.iter().find(|k| k.kid == kid) {
        let (Purpose::Stored { at } | Purpose::Evidence { at }) = purpose else {
            return Err(Error::new(Code::RetiredKey, id));
        };
        let from = parse_time(k.valid_from.as_deref().unwrap_or(""))?;
        let until = parse_time(k.valid_until.as_deref().unwrap_or(""))?;
        if at < from || at > until {
            return Err(Error::new(
                Code::RetiredKey,
                format!("{id} not valid at that time"),
            ));
        }
        k
    } else {
        return Err(Error::new(Code::UnknownKey, id));
    };
    if !key.use_.contains(&use_) {
        return Err(Error::new(
            Code::WrongKeyUse,
            format!("{id} has no use {}", use_.as_str()),
        ));
    }
    decode_key(key)
}

/// Payload of a key endorsement: JCS of the key object without `endorsement`.
pub fn endorsement_payload(key: &Key) -> Result<String> {
    let mut k = key.clone();
    k.endorsement = None;
    jcs::canonicalize(&serde_json::to_value(&k).expect("serializable"))
}

/// Endorses `new_key` with an active `message` key (01 §3.4 rotation).
pub fn endorse(new_key: &mut Key, by: &KeyPair) -> Result<()> {
    let payload = endorsement_payload(new_key)?;
    new_key.endorsement = Some(Endorsement {
        kid: by.kid.clone(),
        sig: b64u(&by.sign_ctx(Context::KeyEndorsement, payload.as_bytes())),
    });
    Ok(())
}

/// The active `message` key `kid` of `p`, if any.
pub fn active_message_key(p: &Policy, kid: &str) -> Option<PubKey> {
    p.keys
        .iter()
        .find(|k| k.kid == kid && k.use_.contains(&KeyUse::Message))
        .and_then(|k| decode_key(k).ok())
}

/// Checks `key.endorsement` against the active Ed25519 `message` keys of
/// `endorsers` (an endorsement has one signature slot, so it is Ed25519).
pub fn verify_endorsement(key: &Key, endorsers: &Policy) -> Result<()> {
    let e = key
        .endorsement
        .as_ref()
        .ok_or_else(|| Error::new(Code::MissingSignature, "key has no endorsement"))?;
    let signer = active_message_key(endorsers, &e.kid)
        .filter(|k| k.alg() == Alg::Ed25519)
        .ok_or_else(|| {
            Error::new(
                Code::UnknownKey,
                format!("endorsing key {} is not an active message key", e.kid),
            )
        })?;
    verify_ctx(
        &signer,
        Context::KeyEndorsement,
        endorsement_payload(key)?.as_bytes(),
        &b64u_decode(&e.sig)?,
    )
}

/// Payload of policy signatures: JCS of the document without `signatures`.
pub fn policy_payload(p: &Policy) -> Result<String> {
    jcs::without(&p.value(), &["signatures"])
}

/// Signs a policy with the given active `message` keys and their ML-DSA-65
/// companions (replaces `signatures`).
pub fn sign_policy(p: &mut Policy, keys: &[&KeyPair]) -> Result<()> {
    p.signatures.clear();
    p.raw = Value::Null;
    let payload = policy_payload(p)?;
    p.signatures = keys
        .iter()
        .flat_map(|k| k.all())
        .map(|k| PolicySig {
            kid: k.kid.clone(),
            sig: b64u(&k.sign_ctx(Context::Policy, payload.as_bytes())),
        })
        .collect();
    Ok(())
}

/// Verifies `p.signatures` with active `message` keys of `signers` (`p`
/// itself for the self-signature, the cached policy for continuity). Rules of
/// 01 §3.5: every signature with a known key must verify, at least one
/// Ed25519 signature must verify, and if `signers` lists `pq-sig` as critical
/// an ML-DSA-65 one must verify too (so continuity cannot be passed by
/// dropping `critical` and signing with Ed25519 alone). Signatures by keys
/// `signers` does not hold are skipped for continuity; for the self-signature
/// every entry must name an active `message` key of the document.
pub fn verify_policy_signatures(p: &Policy, signers: &Policy) -> Result<()> {
    let payload = signed_bytes(Context::Policy, policy_payload(p)?.as_bytes());
    let own = std::ptr::eq(p, signers);
    let mut verified = Vec::new();
    for s in &p.signatures {
        let Some(k) = active_message_key(signers, &s.kid) else {
            if own {
                return Err(Error::new(
                    Code::BadSignature,
                    format!("policy signed by {}, not an active message key", s.kid),
                ));
            }
            continue;
        };
        k.verify(&payload, &b64u_decode(&s.sig)?)?;
        verified.push((p.domain.clone(), k.alg()));
    }
    check_algs(&verified, |_| pq_critical(signers)).map_err(|e| {
        Error::new(
            Code::BadSignature,
            format!("{}: no valid policy signature: {}", p.domain, e.detail),
        )
    })
}

/// Key continuity (01 §3.4): with an unexpired cached policy, a fresh one is
/// accepted only if (1) one of its signatures verifies with an active
/// `message` key of the cached policy, (2) every fresh key is cached
/// (same kid and pub) or endorsed by a cached active `message` key and
/// (3) it is not older than the cached one (same `issued`: same content).
pub fn continuity(cached: &Policy, fresh: &Policy) -> Result<()> {
    let change = |m: &str| Error::new(Code::KeyChange, format!("{}: {m}", fresh.domain));
    let (old, new) = (
        crate::parse_time(&cached.issued)?,
        crate::parse_time(&fresh.issued)?,
    );
    if new < old || (new == old && policy_payload(fresh)? != policy_payload(cached)?) {
        return Err(change(
            "issued is older than the cached policy, or equal with other content",
        ));
    }
    verify_policy_signatures(fresh, cached).map_err(|_| change("not signed by a cached key"))?;
    let known = |k: &Key| {
        cached
            .keys
            .iter()
            .any(|c| c.kid == k.kid && c.pub_ == k.pub_)
    };
    if let Some(k) = fresh
        .keys
        .iter()
        .find(|k| !known(k) && verify_endorsement(k, cached).is_err())
    {
        return Err(change(&format!(
            "key {} is neither cached nor endorsed by a cached key",
            k.kid
        )));
    }
    Ok(())
}

/// A 32-byte key seed stored as 64 hex characters in `path`; a new random
/// one is created (mode 0600, never overwritten) if the file is missing.
pub fn load_or_create_seed(path: &std::path::Path) -> Result<[u8; 32]> {
    let err = |e: String| Error::new(Code::Schema, format!("{}: {e}", path.display()));
    if let Ok(s) = std::fs::read_to_string(path) {
        let s = s.trim();
        let bytes: Option<Vec<u8>> = (0..s.len())
            .step_by(2)
            .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
            .collect();
        return bytes
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| err("not 64 hex characters".into()));
    }
    let seed = crate::random_bytes::<32>();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    std::io::Write::write_all(
        &mut opts.open(path).map_err(|e| err(e.to_string()))?,
        crate::hex(&seed).as_bytes(),
    )
    .map_err(|e| err(e.to_string()))?;
    Ok(seed)
}
