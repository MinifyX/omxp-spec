//! Key transparency (12): key-set entries, Merkle tree hashes and proofs as
//! in RFC 9162 §2.1, signed tree heads, log lists, the policy check of
//! 12 §5 and a small in-memory log for tests and vectors.

use crate::keys::{KeyPair, decode_pub};
use crate::model::{Key, Policy};
use crate::{Code, Context, Error, Result, b64u, b64u_decode, jcs, parse_time, signed_bytes};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub type Hash = [u8; 32];

/// Extension of a receiver that answers `GET {endpoint}/tree-heads` (12 §7).
pub const LOG_GOSSIP: &str = "log-gossip";
/// Valid proofs from this many distinct operators are required (12 §5).
pub const MIN_OPERATORS: usize = 2;
/// At most this many proofs in one policy (12 §4.1).
pub const MAX_PROOFS: usize = 8;
/// Tree heads may be this far ahead of the verifier's clock (12 §4.2).
const SKEW: i64 = 300;
/// A policy proof whose tree head is older than this does not count (12 §4.2).
pub const MAX_PROOF_AGE: i64 = 90 * 86_400;

/// A logged key set (12 §3.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeySet {
    pub omxp: u8,
    #[serde(rename = "type")]
    pub type_: String,
    pub domain: String,
    pub issued: String,
    pub keys: Vec<Key>,
}

/// Signed tree head (12 §3.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TreeHead {
    pub log: String,
    pub tree_size: u64,
    pub root_hash: String,
    pub timestamp: String,
    pub sig: String,
}

/// A proof for any log entry (`user-keys`, `pin-override`; 12 §4,
/// 13 §4.4): the entry as a JSON value, whose JCS is the leaf data.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EntryProof {
    pub entry: serde_json::Value,
    pub leaf_index: u64,
    pub path: Vec<String>,
    pub tree_head: TreeHead,
}

/// Verifies an [`EntryProof`] (tree head, age, inclusion). `Ok(None)`: from
/// a log the verifier does not list, or too old, so it is ignored.
pub fn verify_entry_proof<'a>(
    proof: &EntryProof,
    list: &'a LogList,
    now: i64,
) -> Result<Option<&'a LogInfo>> {
    let Some(log) = verify_tree_head(&proof.tree_head, list, now)? else {
        return Ok(None);
    };
    if parse_time(&proof.tree_head.timestamp)? < now - MAX_PROOF_AGE {
        return Ok(None);
    }
    let path = proof
        .path
        .iter()
        .map(|h| decode_hash(h))
        .collect::<Result<Vec<_>>>()?;
    let leaf = leaf_hash(jcs::canonicalize(&proof.entry)?.as_bytes());
    let root = decode_hash(&proof.tree_head.root_hash)?;
    if !verify_inclusion(
        &leaf,
        proof.leaf_index,
        proof.tree_head.tree_size,
        &path,
        &root,
    ) {
        return Err(invalid(format!("inclusion proof for {} fails", log.url)));
    }
    Ok(Some(log))
}

/// Proofs for `entry` from at least [`MIN_OPERATORS`] operators (12 §5)?
/// Proofs for other entries or that fail make it `false`.
pub fn entry_confirmed(
    proofs: &[EntryProof],
    entry: &serde_json::Value,
    list: &LogList,
    now: i64,
) -> bool {
    let mut operators = BTreeSet::new();
    for p in proofs {
        if &p.entry != entry {
            return false;
        }
        match verify_entry_proof(p, list, now) {
            Ok(Some(log)) => {
                operators.insert(&log.operator);
            }
            Ok(None) => {}
            Err(_) => return false,
        }
    }
    operators.len() >= MIN_OPERATORS
}

/// Log proof, the inclusion receipt of 12 §4.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LogProof {
    pub entry: KeySet,
    pub leaf_index: u64,
    pub path: Vec<String>,
    pub tree_head: TreeHead,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogState {
    Usable,
    Readonly,
    Retired,
}

/// One log of a verifier's log list (12 §6).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogInfo {
    pub operator: String,
    pub url: String,
    pub alg: crate::model::Alg,
    pub key: String,
    pub state: LogState,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogList {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    pub logs: Vec<LogInfo>,
}

impl LogList {
    /// The log whose ID is `id`, if listed.
    pub fn find(&self, id: &str) -> Option<&LogInfo> {
        self.logs.iter().find(|l| log_id(&l.key) == id)
    }
}

fn hash(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// RFC 9162 §2.1.1: leaf hash.
pub fn leaf_hash(data: &[u8]) -> Hash {
    hash(&[&[0], data])
}

fn node(l: &Hash, r: &Hash) -> Hash {
    hash(&[&[1], l, r])
}

/// Log ID: base64url of SHA-256 over the raw public key (12 §3.3).
pub fn log_id(key_b64: &str) -> String {
    b64u(&hash(&[&b64u_decode(key_b64).unwrap_or_default()]))
}

/// Leaf data of an entry: its JCS bytes (12 §3.1).
pub fn entry_bytes(e: &KeySet) -> Result<String> {
    jcs::canonicalize(&serde_json::to_value(e).expect("serializable"))
}

/// The entry a domain logs for `p`: every key of `keys` and `retired`,
/// reduced to `kid`, `alg`, `pub` and `use`, retired keys also with their
/// `validFrom` and `validUntil`, sorted by `kid` (12 §3.1).
pub fn key_set(p: &Policy, issued: &str) -> KeySet {
    let active = p.keys.iter().map(|k| Key {
        endorsement: None,
        valid_from: None,
        valid_until: None,
        compromised_since: None,
        ..k.clone()
    });
    let retired = p.retired.iter().map(|k| Key {
        endorsement: None,
        compromised_since: None,
        ..k.clone()
    });
    let mut keys: Vec<Key> = active.chain(retired).collect();
    keys.sort_by(|a, b| a.kid.cmp(&b.kid));
    KeySet {
        omxp: 1,
        type_: "key-set".into(),
        domain: p.domain.clone(),
        issued: issued.into(),
        keys,
    }
}

/// Largest power of two smaller than `n` (n ≥ 2).
fn split(n: usize) -> usize {
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// MTH of RFC 9162 §2.1.1 over leaf hashes.
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => hash(&[]),
        1 => leaves[0],
        n => {
            let k = split(n);
            node(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// PATH(m, D[n]) of RFC 9162 §2.1.3.1.
pub fn inclusion_path(leaves: &[Hash], m: usize) -> Vec<Hash> {
    let n = leaves.len();
    if n <= 1 {
        return vec![];
    }
    let k = split(n);
    let (mut p, sibling) = if m < k {
        (inclusion_path(&leaves[..k], m), root(&leaves[k..]))
    } else {
        (inclusion_path(&leaves[k..], m - k), root(&leaves[..k]))
    };
    p.push(sibling);
    p
}

/// PROOF(m, D[n]) of RFC 9162 §2.1.4.1 (0 < m ≤ n).
pub fn consistency_path(leaves: &[Hash], m: usize) -> Vec<Hash> {
    fn sub(leaves: &[Hash], m: usize, complete: bool) -> Vec<Hash> {
        let n = leaves.len();
        if m == n {
            return if complete { vec![] } else { vec![root(leaves)] };
        }
        let k = split(n);
        if m <= k {
            let mut p = sub(&leaves[..k], m, complete);
            p.push(root(&leaves[k..]));
            p
        } else {
            let mut p = sub(&leaves[k..], m - k, false);
            p.push(root(&leaves[..k]));
            p
        }
    }
    sub(leaves, m, true)
}

/// RFC 9162 §2.1.3.2: verifies an inclusion proof.
pub fn verify_inclusion(leaf: &Hash, index: u64, size: u64, path: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut fnn, mut sn, mut r) = (index, size - 1, *leaf);
    for p in path {
        if sn == 0 {
            return false;
        }
        if fnn & 1 == 1 || fnn == sn {
            r = node(p, &r);
            while fnn & 1 == 0 && fnn != 0 {
                fnn >>= 1;
                sn >>= 1;
            }
        } else {
            r = node(&r, p);
        }
        fnn >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *root
}

/// RFC 9162 §2.1.4.2: verifies a consistency proof between tree sizes
/// `first` ≤ `second`.
pub fn verify_consistency(
    first: u64,
    second: u64,
    first_root: &Hash,
    second_root: &Hash,
    path: &[Hash],
) -> bool {
    if first == 0 || first > second {
        return false;
    }
    if first == second {
        return path.is_empty() && first_root == second_root;
    }
    let mut path = path.to_vec();
    if first.is_power_of_two() {
        path.insert(0, *first_root);
    }
    let Some((head, rest)) = path.split_first() else {
        return false;
    };
    let (mut fnn, mut sn) = (first - 1, second - 1);
    while fnn & 1 == 1 {
        fnn >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr) = (*head, *head);
    for c in rest {
        if sn == 0 {
            return false;
        }
        if fnn & 1 == 1 || fnn == sn {
            fr = node(c, &fr);
            sr = node(c, &sr);
            while fnn & 1 == 0 && fnn != 0 {
                fnn >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node(&sr, c);
        }
        fnn >>= 1;
        sn >>= 1;
    }
    fr == *first_root && sr == *second_root && sn == 0
}

fn invalid(m: impl Into<String>) -> Error {
    Error::new(Code::TransparencyInvalid, m)
}

pub fn decode_hash(s: &str) -> Result<Hash> {
    b64u_decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| invalid("hash is not 32 bytes of base64url"))
}

/// Payload of a tree head signature: JCS without `sig`, context `tree-head`.
pub fn tree_head_payload(th: &TreeHead) -> Result<String> {
    jcs::without(&serde_json::to_value(th).expect("serializable"), &["sig"])
}

/// Checks a tree head against the verifier's log list. `None`: the log is
/// not listed or retired, so its tree heads do not count (12 §6).
pub fn verify_tree_head<'a>(
    th: &TreeHead,
    list: &'a LogList,
    now: i64,
) -> Result<Option<&'a LogInfo>> {
    let Some(log) = list.find(&th.log).filter(|l| l.state != LogState::Retired) else {
        return Ok(None);
    };
    let key = decode_pub(&log.key).map_err(|_| invalid("log key in the log list"))?;
    let sig = b64u_decode(&th.sig)
        .ok()
        .and_then(|s| ed25519_dalek::Signature::from_slice(&s).ok())
        .ok_or_else(|| invalid("malformed tree head signature"))?;
    let payload = signed_bytes(Context::TreeHead, tree_head_payload(th)?.as_bytes());
    key.verify_strict(&payload, &sig)
        .map_err(|_| invalid(format!("tree head of {} does not verify", log.url)))?;
    decode_hash(&th.root_hash)?;
    if parse_time(&th.timestamp)? > now + SKEW {
        return Err(invalid("tree head timestamp in the future"));
    }
    Ok(Some(log))
}

/// Same key and state: `kid`, `alg`, `pub`, the set of `use`, and the
/// same `validFrom`/`validUntil` (none for an active key, 12 §3.1).
pub fn same_key(a: &Key, b: &Key) -> bool {
    a.kid == b.kid
        && a.alg == b.alg
        && a.pub_ == b.pub_
        && a.use_.iter().collect::<BTreeSet<_>>() == b.use_.iter().collect::<BTreeSet<_>>()
        && a.valid_from == b.valid_from
        && a.valid_until == b.valid_until
}

/// A well-formed key-set entry (12 §3.1).
pub fn check_entry(e: &KeySet) -> Result<()> {
    if e.omxp != 1 || e.type_ != "key-set" {
        return Err(invalid("entry is not a key-set entry"));
    }
    crate::model::check_domain(&e.domain).map_err(|x| invalid(x.detail))?;
    parse_time(&e.issued)?;
    if e.keys.is_empty() {
        return Err(invalid("entry without keys"));
    }
    // Each key once (12 §3.1); admission checks a signature against one key.
    let mut kids = BTreeSet::new();
    if !e.keys.iter().all(|k| kids.insert(&k.kid)) {
        return Err(invalid("entry lists a kid twice"));
    }
    for k in &e.keys {
        if k.endorsement.is_some()
            || k.compromised_since.is_some()
            || k.valid_from.is_some() != k.valid_until.is_some()
            || k.use_.is_empty()
        {
            return Err(invalid(
                "entry keys carry more than kid, alg, pub, use and a validity window",
            ));
        }
        crate::keys::decode_key(k).map_err(|x| invalid(x.detail))?;
    }
    Ok(())
}

/// Verifies one proof for `p` (12 §4.2). `Ok(None)`: from a log the
/// verifier does not list (or retired), or older than [`MAX_PROOF_AGE`], so
/// it is ignored.
pub fn verify_proof<'a>(
    proof: &LogProof,
    p: &Policy,
    list: &'a LogList,
    now: i64,
) -> Result<Option<&'a LogInfo>> {
    let Some(log) = verify_tree_head(&proof.tree_head, list, now)? else {
        return Ok(None);
    };
    if parse_time(&proof.tree_head.timestamp)? < now - MAX_PROOF_AGE {
        return Ok(None);
    }
    let e = &proof.entry;
    check_entry(e)?;
    if e.domain != p.domain {
        return Err(invalid("entry is not a key-set entry of this domain"));
    }
    let path = proof
        .path
        .iter()
        .map(|h| decode_hash(h))
        .collect::<Result<Vec<_>>>()?;
    let leaf = leaf_hash(entry_bytes(e)?.as_bytes());
    let root = decode_hash(&proof.tree_head.root_hash)?;
    if !verify_inclusion(
        &leaf,
        proof.leaf_index,
        proof.tree_head.tree_size,
        &path,
        &root,
    ) {
        return Err(invalid(format!("inclusion proof for {} fails", log.url)));
    }
    // Active keys must be logged as active, retired ones with their window.
    let active = p.keys.iter().map(|k| Key {
        valid_from: None,
        valid_until: None,
        ..k.clone()
    });
    if let Some(k) = active
        .chain(p.retired.iter().cloned())
        .find(|k| !e.keys.iter().any(|l| same_key(k, l)))
    {
        return Err(invalid(format!(
            "key {} is not in the logged key set",
            k.kid
        )));
    }
    Ok(Some(log))
}

/// 12 §5: every proof from a listed log must verify, and valid proofs must
/// come from at least [`MIN_OPERATORS`] distinct operators.
pub fn check_policy(p: &Policy, list: &LogList, now: i64) -> Result<()> {
    let mut operators = BTreeSet::new();
    for proof in &p.transparency {
        if let Some(log) = verify_proof(proof, p, list, now)? {
            operators.insert(&log.operator);
        }
    }
    if operators.len() < MIN_OPERATORS {
        return Err(Error::new(
            Code::TransparencyMissing,
            format!(
                "{}: valid log proofs from {} operator(s), {MIN_OPERATORS} required",
                p.domain,
                operators.len()
            ),
        ));
    }
    Ok(())
}

/// 12 §7: two tree heads of the same log are consistent. Equal sizes need
/// equal roots; otherwise `path` proves the smaller tree is a prefix of the
/// larger one. A failure is evidence that the log forked.
pub fn check_consistency(
    a: &TreeHead,
    b: &TreeHead,
    path: &[String],
    list: &LogList,
    now: i64,
) -> Result<()> {
    if a.log != b.log {
        return Err(invalid("tree heads of different logs"));
    }
    if verify_tree_head(a, list, now)?.is_none() || verify_tree_head(b, list, now)?.is_none() {
        return Err(invalid("log not in the log list"));
    }
    let (old, new) = if a.tree_size <= b.tree_size {
        (a, b)
    } else {
        (b, a)
    };
    let path = path
        .iter()
        .map(|h| decode_hash(h))
        .collect::<Result<Vec<_>>>()?;
    if !verify_consistency(
        old.tree_size,
        new.tree_size,
        &decode_hash(&old.root_hash)?,
        &decode_hash(&new.root_hash)?,
        &path,
    ) {
        return Err(invalid(format!("log {} is inconsistent", a.log)));
    }
    Ok(())
}

/// Two signed tree heads of one log that prove a fork (12 §3.2, §7).
pub type Fork = (TreeHead, TreeHead);

/// The tree heads a verifier has seen per log (12 §7): the largest one, and
/// smaller ones whose consistency with it is not checked yet.
#[derive(Debug, Default)]
pub struct Witness {
    logs: std::collections::HashMap<String, (TreeHead, Vec<TreeHead>)>,
    forks: Vec<Fork>,
}

impl Witness {
    /// Records a tree head whose signature the caller verified. Returns the
    /// fork if the log signed another root for the same size.
    pub fn observe(&mut self, th: &TreeHead) -> Option<Fork> {
        let Some((largest, unchecked)) = self.logs.get_mut(&th.log) else {
            self.logs.insert(th.log.clone(), (th.clone(), vec![]));
            return None;
        };
        let fork = std::iter::once(&*largest)
            .chain(unchecked.iter())
            .find(|o| o.tree_size == th.tree_size && o.root_hash != th.root_hash)
            .map(|o| (o.clone(), th.clone()));
        if let Some(f) = &fork {
            self.forks.push(f.clone());
            return fork;
        }
        if th.tree_size > largest.tree_size {
            unchecked.push(std::mem::replace(largest, th.clone()));
        } else if th.tree_size < largest.tree_size
            && !unchecked.iter().any(|o| o.tree_size == th.tree_size)
        {
            unchecked.push(th.clone());
        }
        None
    }

    /// (smaller, largest) pairs that still need a consistency proof.
    pub fn unchecked(&self) -> Vec<(TreeHead, TreeHead)> {
        self.logs
            .values()
            .flat_map(|(l, u)| u.iter().map(|o| (o.clone(), l.clone())))
            .collect()
    }

    /// `old` is proven consistent with the largest head of its log.
    pub fn checked(&mut self, old: &TreeHead) {
        if let Some((_, u)) = self.logs.get_mut(&old.log) {
            u.retain(|o| o != old);
        }
    }

    /// A failed consistency proof between `a` and `b`.
    pub fn fork(&mut self, a: TreeHead, b: TreeHead) {
        self.checked(&a);
        self.forks.push((a, b));
    }

    /// The largest tree head per log, at most 64 (12 §7 `log-gossip`).
    pub fn largest(&self) -> Vec<TreeHead> {
        self.logs
            .values()
            .map(|(l, _)| l.clone())
            .take(64)
            .collect()
    }

    /// Fork evidence found so far, to publish (12 §7).
    pub fn forks(&self) -> &[Fork] {
        &self.forks
    }
}

/// A minimal in-memory log (12 §9): appends entries and signs tree heads.
/// For tests and vectors; [`crate::log::Log`] is the persistent log with
/// HTTP API and publication schedule.
pub struct MemoryLog {
    key: KeyPair,
    leaves: Vec<Hash>,
}

impl MemoryLog {
    pub fn new(key: KeyPair) -> MemoryLog {
        MemoryLog {
            key,
            leaves: vec![],
        }
    }

    pub fn id(&self) -> String {
        log_id(&self.key.pub_b64())
    }

    pub fn info(&self, operator: &str, url: &str) -> LogInfo {
        LogInfo {
            operator: operator.into(),
            url: url.into(),
            alg: crate::model::Alg::Ed25519,
            key: self.key.pub_b64(),
            state: LogState::Usable,
        }
    }

    /// Appends raw leaf data; returns its index.
    pub fn append(&mut self, data: &[u8]) -> u64 {
        self.leaves.push(leaf_hash(data));
        self.leaves.len() as u64 - 1
    }

    pub fn add(&mut self, e: &KeySet) -> Result<u64> {
        Ok(self.append(entry_bytes(e)?.as_bytes()))
    }

    /// Signed tree head over the first `size` leaves.
    pub fn tree_head(&self, size: usize, timestamp: i64) -> Result<TreeHead> {
        let mut th = TreeHead {
            log: self.id(),
            tree_size: size as u64,
            root_hash: b64u(&root(&self.leaves[..size])),
            timestamp: crate::format_time(timestamp),
            sig: String::new(),
        };
        th.sig = b64u(
            &self
                .key
                .sign_ctx(Context::TreeHead, tree_head_payload(&th)?.as_bytes()),
        );
        Ok(th)
    }

    /// Proof for entry `e` at `index` against the current tree.
    pub fn prove(&self, e: &KeySet, index: u64, timestamp: i64) -> Result<LogProof> {
        Ok(LogProof {
            entry: e.clone(),
            leaf_index: index,
            path: inclusion_path(&self.leaves, index as usize)
                .iter()
                .map(|h| b64u(h))
                .collect(),
            tree_head: self.tree_head(self.leaves.len(), timestamp)?,
        })
    }

    /// Appends any entry (its JCS) and proves it against the current tree.
    pub fn add_value(&mut self, entry: &serde_json::Value) -> Result<u64> {
        Ok(self.append(jcs::canonicalize(entry)?.as_bytes()))
    }

    pub fn prove_value(
        &self,
        entry: &serde_json::Value,
        index: u64,
        timestamp: i64,
    ) -> Result<EntryProof> {
        Ok(EntryProof {
            entry: entry.clone(),
            leaf_index: index,
            path: inclusion_path(&self.leaves, index as usize)
                .iter()
                .map(|h| b64u(h))
                .collect(),
            tree_head: self.tree_head(self.leaves.len(), timestamp)?,
        })
    }

    /// Consistency proof from the first `m` leaves to the current tree.
    pub fn consistency(&self, m: usize) -> Vec<String> {
        consistency_path(&self.leaves, m)
            .iter()
            .map(|h| b64u(h))
            .collect()
    }
}

// ------------------------------------------------------------ pin overrides (12 §5.1)

/// A pin override in a policy (12 §5.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PinOverride {
    /// Leaf hash (base64url) of the planted `key-set` entry.
    pub target: String,
    pub issued: String,
    pub kid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signer_proofs: Vec<LogProof>,
    pub proofs: Vec<EntryProof>,
    pub sig: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt_sigs: Option<Vec<crate::model::PolicySig>>,
}

impl PinOverride {
    fn value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("serializable")
    }

    /// `sha256:` of JCS without `proofs`: the `override` member of the
    /// `pin-override` log entry.
    pub fn hash(&self) -> Result<String> {
        Ok(crate::sha256_id(
            jcs::without(&self.value(), &["proofs"])?.as_bytes(),
        ))
    }

    /// The `pin-override` log entry.
    pub fn entry(&self, domain: &str) -> Result<serde_json::Value> {
        Ok(serde_json::json!({
            "omxp": 1, "type": "pin-override", "domain": domain,
            "override": self.hash()?, "issued": self.issued,
        }))
    }

    /// Signs in context `pin-override` (JCS without `sig`, `altSigs` and
    /// `proofs`): `sig` by `key`, `altSigs` by its ML-DSA-65 companion.
    pub fn sign(&mut self, key: &KeyPair) -> Result<()> {
        self.kid = key.kid.clone();
        let payload = jcs::without(&self.value(), &["sig", "altSigs", "proofs"])?;
        self.sig = b64u(&key.sign_ctx(Context::PinOverride, payload.as_bytes()));
        self.alt_sigs = key.pq.as_ref().map(|pq| {
            vec![crate::model::PolicySig {
                kid: pq.kid.clone(),
                sig: b64u(&pq.sign_ctx(Context::PinOverride, payload.as_bytes())),
            }]
        });
        Ok(())
    }
}

fn same_pub(a: &Key, b: &Key) -> bool {
    a.alg == b.alg && a.pub_ == b.pub_
}

/// 12 §5.1 rules 1 to 5 for `ov` in `new` over the pinned `old`. `dane`:
/// `new` was fetched with DANE and `old` was not (rule 3b).
/// `predecessor(log, index)` is the log's newest `key-set` entry of the
/// domain below `index` (`GET {url}/domains/{domain}/key-sets?before=`).
/// Returns the keys of the target entry, which the caller stops using.
/// Rule 6 (one override per 24 hours) is the caller's.
pub fn check_override(
    old: &Policy,
    new: &Policy,
    ov: &PinOverride,
    dane: bool,
    predecessor: &dyn Fn(&LogInfo, u64) -> Option<u64>,
    list: &LogList,
    now: i64,
) -> Result<Vec<Key>> {
    let fail = |m: &str| Error::new(Code::KeyChange, format!("pin override: {m}"));
    // Rule 1.
    check_policy(new, list, now)?;
    let targets: Vec<&LogProof> = old
        .transparency
        .iter()
        .filter(|p| {
            entry_bytes(&p.entry).is_ok_and(|b| b64u(&leaf_hash(b.as_bytes())) == ov.target)
        })
        .collect();
    let target = &targets
        .first()
        .ok_or_else(|| fail("the pin's proofs do not name the target"))?
        .entry;
    // Rule 2.
    let payload = jcs::without(&ov.value(), &["sig", "altSigs", "proofs"])?;
    let mut verified = vec![];
    for (kid, sig) in std::iter::once((&ov.kid, &ov.sig))
        .chain(ov.alt_sigs.iter().flatten().map(|s| (&s.kid, &s.sig)))
    {
        let k = crate::keys::find_key(
            new,
            kid,
            crate::model::KeyUse::Message,
            crate::keys::Purpose::Current,
        )?;
        crate::keys::verify_ctx(
            &k,
            Context::PinOverride,
            payload.as_bytes(),
            &b64u_decode(sig)?,
        )?;
        verified.push((new.domain.clone(), k.alg()));
    }
    crate::keys::check_algs(&verified, |_| crate::keys::pq_critical(new))?;
    if !dane {
        // Rule 3a.
        let signer = new
            .keys
            .iter()
            .find(|k| k.kid == ov.kid)
            .ok_or_else(|| fail("kid"))?;
        let mut operators = BTreeSet::new();
        for sp in &ov.signer_proofs {
            let as_entry = EntryProof {
                entry: serde_json::to_value(&sp.entry).expect("serializable"),
                leaf_index: sp.leaf_index,
                path: sp.path.clone(),
                tree_head: sp.tree_head.clone(),
            };
            let Some(log) = verify_entry_proof(&as_entry, list, now)? else {
                continue;
            };
            let in_log = targets.iter().find(|t| {
                verify_tree_head(&t.tree_head, list, now)
                    .ok()
                    .flatten()
                    .is_some_and(|l| l.url == log.url)
            });
            let Some(t) = in_log else { continue };
            let pred = &sp.entry;
            if sp.entry.domain != new.domain
                || predecessor(log, t.leaf_index) != Some(sp.leaf_index)
                || !pred.keys.iter().any(|k| {
                    same_pub(k, signer)
                        && k.valid_until.is_none()
                        && k.use_.contains(&crate::model::KeyUse::Message)
                })
                || target
                    .keys
                    .iter()
                    .any(|k| pred.keys.iter().any(|p| same_pub(p, k)))
            {
                return Err(fail("signerProofs do not show a key of the predecessor"));
            }
            operators.insert(&log.operator);
        }
        if operators.len() < MIN_OPERATORS {
            return Err(fail("predecessor proofs from fewer than two operators"));
        }
        // Rule 4.
        if target
            .keys
            .iter()
            .any(|k| new.keys.iter().chain(&new.retired).any(|n| same_pub(n, k)))
        {
            return Err(fail("the target shares a key with the new policy"));
        }
    }
    // Rule 5.
    if !entry_confirmed(&ov.proofs, &ov.entry(&new.domain)?, list, now) {
        return Err(fail("the override is not logged by two operators"));
    }
    Ok(target.keys.clone())
}
