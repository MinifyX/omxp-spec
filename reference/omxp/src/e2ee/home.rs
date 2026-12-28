//! The home domain of an MLS group (13 §6.4): one order of Commits per
//! epoch, commit-auth keys, signed acceptances, stored Commits. Independent
//! of any MLS library: the home domain never decrypts.

use super::Outer;
use crate::keys::{KeyPair, PubKey, Purpose, decode_pub, find_key};
use crate::model::{KeyUse, Policy};
use crate::{Code, Context, Error, Result, b64u, b64u_decode, jcs, sha256_id, signed_bytes};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

/// Exporter label of the commit-auth key (13 §6.4).
pub const COMMIT_AUTH_LABEL: &str = "OMXP/1 commit-auth";

/// The commit-auth key pair of an epoch from its exporter secret.
pub fn commit_auth_key(seed: [u8; 32]) -> KeyPair {
    KeyPair::from_seed("", "commit-auth", seed)
}

/// Signs a commit or fetch request with the epoch's commit-auth key
/// (context `mls-commit-auth`, over JCS without `sig`).
pub fn sign_request(req: &mut Value, key: &KeyPair) {
    req.as_object_mut().expect("object").remove("sig");
    let payload = jcs::canonicalize(req).expect("JCS");
    req["sig"] = json!(b64u(
        &key.sign_ctx(Context::MlsCommitAuth, payload.as_bytes())
    ));
}

fn check_request_sig(req: &Value, pub_b64: &str) -> Result<()> {
    let auth = || Error::new(Code::MlsAuth, "commit-auth signature does not verify");
    let sig = b64u_decode(req["sig"].as_str().ok_or_else(auth)?).map_err(|_| auth())?;
    let payload = jcs::without(req, &["sig"])?;
    PubKey::Ed25519(decode_pub(pub_b64).map_err(|_| auth())?)
        .verify(
            &signed_bytes(Context::MlsCommitAuth, payload.as_bytes()),
            &sig,
        )
        .map_err(|_| auth())
}

struct Group {
    /// Commit-auth public key per epoch.
    keys: BTreeMap<u64, String>,
    /// Accepted (acceptance, Commit bytes) per epoch.
    accepted: BTreeMap<u64, (Value, Vec<u8>)>,
}

/// Commit order of the groups this domain is home for.
#[derive(Default)]
pub struct Home {
    groups: HashMap<String, Group>,
}

/// A refused commit: the problem and, for `mls-epoch`, the acceptance
/// that won.
pub struct Refused(pub Error, pub Option<Value>);

impl From<Error> for Refused {
    fn from(e: Error) -> Self {
        Refused(e, None)
    }
}

impl Home {
    /// `POST /mls/commits`: the first valid request per (group, epoch) wins.
    pub fn submit(
        &mut self,
        req: &Value,
        receipt_key: &KeyPair,
        at: &str,
    ) -> std::result::Result<Value, Refused> {
        let bad = |m: &str| Error::new(Code::Schema, format!("commit request: {m}"));
        let obj = req.as_object().ok_or_else(|| bad("not an object"))?;
        if obj
            .keys()
            .any(|k| !["group", "epoch", "commit", "next", "pub", "sig"].contains(&k.as_str()))
        {
            return Err(bad("unknown member").into());
        }
        let group = req["group"]
            .as_str()
            .ok_or_else(|| bad("group"))?
            .to_string();
        let epoch = req["epoch"].as_u64().ok_or_else(|| bad("epoch"))?;
        let commit = b64u_decode(req["commit"].as_str().ok_or_else(|| bad("commit"))?)?;
        let next = req["next"].as_str().ok_or_else(|| bad("next"))?.to_string();
        decode_pub(&next)?;
        if b64u_decode(&group)?.len() != 32 {
            return Err(bad("group ID must be 32 bytes").into());
        }
        let g = self.groups.get(&group);
        // A retry of the accepted request gets the same acceptance.
        if let Some(g) = g
            && let Some((acc, _)) = g.accepted.get(&epoch)
        {
            let key = g.keys.get(&epoch).map_or("", String::as_str);
            return if acc["commit"] == json!(sha256_id(&commit))
                && check_request_sig(req, key).is_ok()
            {
                Ok(acc.clone())
            } else {
                Err(Refused(
                    Error::new(Code::MlsEpoch, "another commit was accepted for this epoch"),
                    Some(acc.clone()),
                ))
            };
        }
        let key = match (g, req["pub"].as_str()) {
            (None, Some(p)) if epoch == 0 => p.to_string(),
            (None, _) => return Err(Error::new(Code::MlsUnknownGroup, "unknown group").into()),
            (Some(_), Some(_)) => return Err(bad("pub only registers a new group").into()),
            (Some(g), None) => g
                .keys
                .get(&epoch)
                .cloned()
                .ok_or_else(|| Error::new(Code::MlsEpoch, "no such epoch yet"))?,
        };
        check_request_sig(req, &key)?;
        // shortcut: no `clientSig` for `list`/`mailbox` groups (13 §6.4);
        // add together with those group kinds.
        let mut acc = json!({
            "group": group,
            "epoch": epoch,
            "commit": sha256_id(&commit),
            "at": at,
            "by": format!("{}#{}", receipt_key.domain, receipt_key.kid),
        });
        let payload = jcs::canonicalize(&acc)?;
        acc["sig"] = json!(b64u(
            &receipt_key.sign_ctx(Context::MlsCommit, payload.as_bytes())
        ));
        let g = self.groups.entry(group).or_insert_with(|| Group {
            keys: BTreeMap::from([(epoch, key)]),
            accepted: BTreeMap::new(),
        });
        g.keys.insert(epoch + 1, next);
        g.accepted.insert(epoch, (acc.clone(), commit));
        Ok(acc)
    }

    /// `POST /mls/commits/fetch`: an accepted Commit for a member of that
    /// epoch.
    pub fn fetch(&self, req: &Value) -> Result<(Value, Vec<u8>)> {
        let group = req["group"].as_str().unwrap_or_default();
        let epoch = req["epoch"].as_u64().unwrap_or(u64::MAX);
        let g = self
            .groups
            .get(group)
            .ok_or_else(|| Error::new(Code::MlsUnknownGroup, "unknown group"))?;
        let key = g
            .keys
            .get(&epoch)
            .ok_or_else(|| Error::new(Code::NotFound, "no such epoch"))?;
        check_request_sig(req, key)?;
        g.accepted
            .get(&epoch)
            .cloned()
            .ok_or_else(|| Error::new(Code::NotFound, "no commit accepted for this epoch"))
    }
}

/// Checks an acceptance (13 §6.4): signed by a `receipt` key of the home
/// domain's policy in context `mls-commit`, for exactly this group, epoch
/// and Commit.
pub fn verify_acceptance(
    acc: &Value,
    home: &Policy,
    group: &[u8],
    epoch: u64,
    commit: &[u8],
) -> Result<()> {
    let bad = |m: &str| Error::new(Code::MlsAuth, format!("acceptance: {m}"));
    if acc["group"] != json!(b64u(group))
        || acc["epoch"] != json!(epoch)
        || acc["commit"] != json!(sha256_id(commit))
    {
        return Err(bad("for another group, epoch or commit"));
    }
    let by = acc["by"].as_str().unwrap_or_default();
    let (domain, kid) = by.split_once('#').ok_or_else(|| bad("by"))?;
    if domain != home.domain {
        return Err(bad("not signed by the home domain"));
    }
    let k = find_key(home, kid, KeyUse::Receipt, Purpose::Current)?;
    let payload = jcs::without(acc, &["sig"])?;
    let sig = b64u_decode(acc["sig"].as_str().unwrap_or_default())?;
    crate::keys::verify_ctx(&k, Context::MlsCommit, payload.as_bytes(), &sig)
}

/// The `group_id` of an MLS `PublicMessage` or `PrivateMessage` in the
/// outer `ct` (RFC 9420 §6): what the receiving server sees (13 §5.7).
pub fn group_id_of(o: &Outer) -> Result<Vec<u8>> {
    group_id(&b64u_decode(&o.ct)?)
}

pub fn group_id(m: &[u8]) -> Result<Vec<u8>> {
    let bad = || Error::new(Code::SealedInvalid, "not an MLS group message");
    // version mls10 = 1, wire_format public = 1 / private = 2.
    let [0, 1, 0, wf, rest @ ..] = m else {
        return Err(bad());
    };
    if !matches!(wf, 1 | 2) {
        return Err(bad());
    }
    let (len, n) = varint(rest).ok_or_else(bad)?;
    rest.get(n..n + len).map(<[u8]>::to_vec).ok_or_else(bad)
}

/// RFC 9000 §16 variable-length integer as used by RFC 9420 §2.1.2.
pub(crate) fn varint(b: &[u8]) -> Option<(usize, usize)> {
    let first = *b.first()?;
    let n = 1usize << (first >> 6);
    if n > 4 {
        return None;
    }
    let mut v = (first & 0x3f) as usize;
    for x in b.get(1..n)? {
        v = (v << 8) | *x as usize;
    }
    Some((v, n))
}
