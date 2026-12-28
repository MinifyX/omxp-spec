//! Transparency log server and its clients (12 §3, §8, §9): a persistent,
//! append-only log with the HTTP API of 12 §9.1 and the admission of 12 §9.2
//! ([`Log`], [`LogServer`]), and the domain side that logs its own key sets
//! like an ACME client and monitors the logs for its domain ([`Logger`]).

use crate::discovery::{Discovery, get_limited};
use crate::keys::{
    KeyPair, continuity, decode_key, sign_policy, verify_ctx, verify_policy_signatures,
};
use crate::model::{Key, KeyUse, Policy, PolicySig};
use crate::server::{ApiError, Server};
use crate::transparency::{
    EntryProof, Hash, KeySet, LogInfo, LogList, LogProof, LogState, TreeHead, check_entry,
    consistency_path, entry_bytes, inclusion_path, key_set, leaf_hash, log_id, root, same_key,
    tree_head_payload, verify_proof, verify_tree_head,
};
use crate::{
    Code, Context, Error, MAX_POLICY_SIZE, Result, b64u, b64u_decode, format_time, parse_time,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Largest merge delay (12 §9.1).
pub const MAX_MERGE_DELAY: i64 = 86_400;
/// A domain logs its current key set again after this long (12 §3.1).
pub const RELOG: i64 = 30 * 86_400;
/// At most this many entries per `entries` request (12 §9.1).
pub const MAX_ENTRIES: u64 = 1000;
/// An `entries` answer stops adding entries past this many bytes (it holds
/// at least one), so large entries cannot blow up an answer.
const MAX_ENTRIES_BYTES: usize = 1 << 20;
/// Rounds a monitor fails to read a log before it raises [`Alarm::Stalled`].
const STALL_ROUNDS: u32 = 3;
/// At most this many submitter signatures are checked.
const MAX_SIGNATURES: usize = 16;

/// `POST {url}/add-key-set` body (12 §9.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddKeySet {
    pub entry: KeySet,
    pub signatures: Vec<PolicySig>,
}

/// `POST {url}/add-entry` body (12 §9.1): a `user-keys` or `pin-override`
/// entry, signed like a key set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddEntry {
    pub entry: Value,
    pub signatures: Vec<PolicySig>,
}

/// A well-formed `user-keys` (13 §4.4) or `pin-override` (12 §5.1) entry:
/// exactly its members, the domain it names.
pub fn check_other_entry(e: &Value) -> Result<String> {
    let bad = || Error::new(Code::TransparencyInvalid, "malformed log entry");
    let o = e.as_object().ok_or_else(bad)?;
    let names: Vec<&str> = match o.get("type").and_then(Value::as_str) {
        Some("user-keys") => vec![
            "omxp", "type", "domain", "vrfKid", "label", "record", "issued",
        ],
        Some("pin-override") => vec!["omxp", "type", "domain", "override", "issued"],
        _ => return Err(bad()),
    };
    if o.len() != names.len() || !names.iter().all(|n| o.contains_key(*n)) || o["omxp"] != 1 {
        return Err(bad());
    }
    let s = |k: &str| o[k].as_str().ok_or_else(bad);
    crate::model::check_domain(s("domain")?)?;
    parse_time(s("issued")?)?;
    Ok(s("domain")?.to_string())
}

struct Store {
    /// Every entry as logged (JCS of each is the leaf data).
    entries: Vec<Value>,
    leaves: Vec<Hash>,
    index: HashMap<Hash, u64>,
    head: Option<TreeHead>,
    entries_file: File,
    heads_file: File,
}

/// A persistent append-only log (12 §3, §9). The directory holds
/// `entries.jsonl` (leaf data, one JCS entry per line) and `heads.jsonl`
/// (published tree heads); the tree is rebuilt from the entries on open.
/// Entries are durable before `add` returns; they enter the tree with the
/// next published tree head, so the merge delay is the publication interval.
/// shortcut: proofs hash the whole tree per request (O(n)) and the tree is
/// held in memory; a large log caches subtree hashes.
pub struct Log {
    key: KeyPair,
    interval: i64,
    st: Mutex<Store>,
}

fn io(e: std::io::Error) -> Error {
    Error::new(Code::Http, format!("log storage: {e}"))
}

/// Lines of an append-only file. A torn last line (crash during append) is
/// cut off, so later appends start on a fresh line.
fn open_lines(path: &Path) -> Result<(File, Vec<String>)> {
    let mut f = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .map_err(io)?;
    let mut buf = String::new();
    std::io::Read::read_to_string(&mut f, &mut buf).map_err(io)?;
    let keep = buf.rfind('\n').map_or(0, |i| i + 1);
    if keep < buf.len() {
        f.set_len(keep as u64).map_err(io)?;
    }
    let lines = buf[..keep].lines().map(str::to_string).collect();
    Ok((f, lines))
}

/// Appends one line durably; on failure the file is cut back, so no torn
/// line stays in the middle.
fn append_line(f: &mut File, line: &str) -> Result<()> {
    let len = f.metadata().map_err(io)?.len();
    let res = f
        .write_all(format!("{line}\n").as_bytes())
        .and_then(|_| f.sync_data());
    if let Err(e) = res {
        let _ = f.set_len(len);
        return Err(io(e));
    }
    Ok(())
}

impl Log {
    /// Opens or creates the log in `dir`, signing with `key` and publishing
    /// tree heads every `interval` seconds (at most [`MAX_MERGE_DELAY`];
    /// 12 §9.1 asks for at least 3600 in production).
    pub fn open(dir: &Path, key: KeyPair, interval: i64) -> Result<Log> {
        if !(1..=MAX_MERGE_DELAY).contains(&interval) {
            return Err(Error::new(Code::Schema, "interval must be 1 to 86400 s"));
        }
        std::fs::create_dir_all(dir).map_err(io)?;
        let (entries_file, lines) = open_lines(&dir.join("entries.jsonl"))?;
        let (heads_file, heads) = open_lines(&dir.join("heads.jsonl"))?;
        let corrupt = |m: &str| Error::new(Code::Schema, format!("log store: {m}"));
        let mut st = Store {
            entries: vec![],
            leaves: vec![],
            index: HashMap::new(),
            head: None,
            entries_file,
            heads_file,
        };
        for line in &lines {
            let e: Value = serde_json::from_str(line).map_err(|_| corrupt("bad entry"))?;
            let h = leaf_hash(line.as_bytes());
            st.index.entry(h).or_insert(st.leaves.len() as u64);
            st.leaves.push(h);
            st.entries.push(e);
        }
        if let Some(line) = heads.last() {
            let th: TreeHead = serde_json::from_str(line).map_err(|_| corrupt("bad head"))?;
            let size = th.tree_size as usize;
            if th.log != log_id(&key.pub_b64())
                || size > st.leaves.len()
                || th.root_hash != b64u(&root(&st.leaves[..size]))
            {
                return Err(corrupt("last tree head does not match the entries"));
            }
            st.head = Some(th);
        }
        Ok(Log {
            key,
            interval,
            st: Mutex::new(st),
        })
    }

    pub fn id(&self) -> String {
        log_id(&self.key.pub_b64())
    }

    /// This log as a log list entry (12 §6).
    pub fn info(&self, operator: &str, url: &str) -> LogInfo {
        LogInfo {
            operator: operator.into(),
            url: url.into(),
            alg: crate::model::Alg::Ed25519,
            key: self.key.pub_b64(),
            state: LogState::Usable,
        }
    }

    /// Appends a well-formed entry (no admission check, see
    /// [`LogServer`]). The same entry again returns its first leaf.
    pub fn add(&self, e: &KeySet) -> Result<Hash> {
        check_entry(e)?;
        self.append(&serde_json::to_value(e).expect("serializable"))
    }

    /// Appends a well-formed `user-keys` or `pin-override` entry.
    pub fn add_other(&self, e: &Value) -> Result<Hash> {
        check_other_entry(e)?;
        self.append(e)
    }

    fn append(&self, e: &Value) -> Result<Hash> {
        let line = crate::jcs::canonicalize(e)?;
        let h = leaf_hash(line.as_bytes());
        let mut st = self.st.lock().unwrap();
        if st.index.contains_key(&h) {
            return Ok(h);
        }
        append_line(&mut st.entries_file, &line)?;
        let i = st.leaves.len() as u64;
        st.index.insert(h, i);
        st.leaves.push(h);
        st.entries.push(e.clone());
        Ok(h)
    }

    /// Next time a tree head is due: the next multiple of the interval after
    /// the last head (fixed times, 12 §9.1).
    pub fn due(&self) -> Result<i64> {
        Ok(match &self.st.lock().unwrap().head {
            None => i64::MIN,
            Some(h) => {
                let t = parse_time(&h.timestamp)?;
                t - t.rem_euclid(self.interval) + self.interval
            }
        })
    }

    /// Publishes a tree head over every entry if one is due at `now`: when
    /// entries are waiting, or 24 hours after the last head (12 §9.1).
    /// Returns the new head.
    pub fn publish(&self, now: i64) -> Result<Option<TreeHead>> {
        let due = self.due()?;
        let mut st = self.st.lock().unwrap();
        let size = st.leaves.len();
        let last = st.head.as_ref().map(|h| parse_time(&h.timestamp));
        let (last_size, last_t) = match (&st.head, last) {
            (Some(h), Some(t)) => (h.tree_size as usize, t?),
            _ => (0, i64::MIN),
        };
        if size == 0 || now < due || (size == last_size && now < last_t + MAX_MERGE_DELAY) {
            return Ok(None);
        }
        let mut th = TreeHead {
            log: self.id(),
            tree_size: size as u64,
            root_hash: b64u(&root(&st.leaves)),
            // Timestamps never decrease (12 §3.2).
            timestamp: format_time(now.max(last_t)),
            sig: String::new(),
        };
        th.sig = b64u(
            &self
                .key
                .sign_ctx(Context::TreeHead, tree_head_payload(&th)?.as_bytes()),
        );
        append_line(
            &mut st.heads_file,
            &serde_json::to_string(&th).expect("serializable"),
        )?;
        st.head = Some(th.clone());
        Ok(Some(th))
    }

    /// The latest published tree head.
    pub fn tree_head(&self) -> Option<TreeHead> {
        self.st.lock().unwrap().head.clone()
    }

    /// Proof for a leaf against the latest published head; `None` while the
    /// entry is not in it (12 §9.1).
    pub fn proof(&self, leaf: &Hash) -> Option<LogProof> {
        let p = self.entry_proof(leaf)?;
        Some(LogProof {
            entry: serde_json::from_value(p.entry).ok()?,
            leaf_index: p.leaf_index,
            path: p.path,
            tree_head: p.tree_head,
        })
    }

    /// Proof for an entry of any type against the latest published head.
    pub fn entry_proof(&self, leaf: &Hash) -> Option<EntryProof> {
        let st = self.st.lock().unwrap();
        let head = st.head.clone()?;
        let i = *st.index.get(leaf)?;
        let size = head.tree_size as usize;
        (i < head.tree_size).then(|| EntryProof {
            entry: st.entries[i as usize].clone(),
            leaf_index: i,
            path: inclusion_path(&st.leaves[..size], i as usize)
                .iter()
                .map(|h| b64u(h))
                .collect(),
            tree_head: head,
        })
    }

    /// Published `user-keys` entries with `label`, oldest first, at most
    /// 1000 (12 §9.1 `labels`).
    pub fn labels(&self, label: &str) -> Vec<u64> {
        self.published(|e| e["type"] == "user-keys" && e["label"] == label, false)
    }

    /// Published `key-set` entries of `domain` below `before`, newest first,
    /// at most 1000 (12 §9.1 `key-sets`).
    pub fn key_sets(&self, domain: &str, before: Option<u64>) -> Vec<u64> {
        let before = before.unwrap_or(u64::MAX);
        let mut v = self.published(|e| e["type"] == "key-set" && e["domain"] == domain, true);
        v.retain(|i| *i < before);
        v.truncate(MAX_ENTRIES as usize);
        v
    }

    fn published(&self, f: impl Fn(&Value) -> bool, newest_first: bool) -> Vec<u64> {
        let st = self.st.lock().unwrap();
        let size = st.head.as_ref().map_or(0, |h| h.tree_size) as usize;
        let mut v: Vec<u64> = (0..size as u64)
            .filter(|i| f(&st.entries[*i as usize]))
            .collect();
        if newest_first {
            v.reverse();
        } else {
            v.truncate(MAX_ENTRIES as usize);
        }
        v
    }

    /// Consistency proof between sizes `first` and `second`, both within
    /// the latest published head.
    pub fn consistency(&self, first: u64, second: u64) -> Result<Vec<String>> {
        let st = self.st.lock().unwrap();
        let size = st.head.as_ref().map_or(0, |h| h.tree_size);
        if first == 0 || first > second || second > size {
            return Err(Error::new(
                Code::Schema,
                format!("need 0 < first <= second <= {size}"),
            ));
        }
        Ok(
            consistency_path(&st.leaves[..second as usize], first as usize)
                .iter()
                .map(|h| b64u(h))
                .collect(),
        )
    }

    /// Published entries `start` to `end` inclusive (12 §9.1).
    pub fn entries(&self, start: u64, end: u64) -> Result<Vec<Value>> {
        let st = self.st.lock().unwrap();
        let size = st.head.as_ref().map_or(0, |h| h.tree_size);
        if start > end || end >= size || end - start >= MAX_ENTRIES {
            return Err(Error::new(
                Code::Schema,
                format!("need start <= end < {size}, at most {MAX_ENTRIES} entries"),
            ));
        }
        let mut out = vec![];
        let mut bytes = 0;
        for e in &st.entries[start as usize..=end as usize] {
            bytes += serde_json::to_vec(e).map_or(0, |b| b.len());
            if !out.is_empty() && bytes > MAX_ENTRIES_BYTES {
                break;
            }
            out.push(e.clone());
        }
        Ok(out)
    }
}

/// The HTTP API of a log (12 §9.1) with admission (12 §9.2).
pub struct LogServer {
    pub log: Log,
    /// Fetches the submitter's policy from a second vantage point (12 §9.2).
    discovery: Arc<Discovery>,
}

impl LogServer {
    pub fn new(log: Log, discovery: Arc<Discovery>) -> LogServer {
        LogServer { log, discovery }
    }

    /// Routes under the path of the log's `url`, e.g. `/omxp-log/v1`.
    pub fn router(self: Arc<Self>, base: &str) -> Router {
        let api = Router::new()
            .route("/add-key-set", post(add_key_set))
            .route("/add-entry", post(add_entry))
            .route("/labels/{label}", get(labels))
            .route("/domains/{domain}/key-sets", get(key_sets))
            .route("/proof", get(proof))
            .route("/tree-head", get(tree_head))
            .route("/consistency", get(consistency))
            .route("/entries", get(entries))
            .with_state(self);
        if base.trim_matches('/').is_empty() {
            api
        } else {
            Router::new().nest(base.trim_end_matches('/'), api)
        }
    }

    /// 12 §9.2: a well-formed entry, signed in context `key-set` by an active
    /// `message` key of the domain's policy as this log fetches it, or, if it
    /// gets no policy, by a `message` key of the entry.
    /// shortcut: no rate limit per domain (SHOULD); add one before running
    /// a public log.
    pub async fn admit(&self, req: &AddKeySet, now: i64) -> Result<Hash> {
        check_entry(&req.entry)?;
        if req.signatures.len() > MAX_SIGNATURES {
            return Err(Error::new(Code::Schema, "too many signatures"));
        }
        let fetched = self.discovery.fetch(&req.entry.domain, now).await;
        let keys: Vec<&Key> = match &fetched {
            Ok((p, _)) => p.keys.iter().collect(),
            Err(_) => req.entry.keys.iter().collect(),
        };
        let payload = entry_bytes(&req.entry)?;
        // Each signature against the one key with its kid: at most
        // MAX_SIGNATURES verifications per request.
        let signed = req.signatures.iter().any(|s| {
            let Some(k) = keys.iter().find(|k| k.kid == s.kid) else {
                return false;
            };
            let (Ok(pk), Ok(sig)) = (decode_key(k), b64u_decode(&s.sig)) else {
                return false;
            };
            k.use_.contains(&KeyUse::Message)
                && verify_ctx(&pk, Context::KeySet, payload.as_bytes(), &sig).is_ok()
        });
        if !signed {
            return Err(Error::new(
                Code::Unauthorized,
                "no signature by a message key of the domain's policy",
            ));
        }
        self.log.add(&req.entry)
    }
}

impl LogServer {
    /// Admission of a `user-keys` or `pin-override` entry: signed in context
    /// `key-set` by an active `message` key of the domain's policy as this
    /// log fetches it (12 §9.2).
    pub async fn admit_other(&self, req: &AddEntry, now: i64) -> Result<Hash> {
        let domain = check_other_entry(&req.entry)?;
        if req.signatures.len() > MAX_SIGNATURES {
            return Err(Error::new(Code::Schema, "too many signatures"));
        }
        let (p, _) = self.discovery.fetch(&domain, now).await?;
        let payload = crate::jcs::canonicalize(&req.entry)?;
        let signed = req.signatures.iter().any(|s| {
            crate::keys::active_message_key(&p, &s.kid).is_some_and(|k| {
                b64u_decode(&s.sig).is_ok_and(|sig| {
                    verify_ctx(&k, Context::KeySet, payload.as_bytes(), &sig).is_ok()
                })
            })
        });
        if !signed {
            return Err(Error::new(
                Code::Unauthorized,
                "no signature by a message key of the domain's policy",
            ));
        }
        self.log.add_other(&req.entry)
    }
}

/// Submits `entry` (signed by `signers` in context `key-set`) to every
/// usable log of `list` and returns the proofs the logs already have. Call
/// again after the logs published a tree head (12 §9.1 merge delay).
pub async fn log_entry(
    d: &Discovery,
    list: &LogList,
    entry: &Value,
    signers: &[&KeyPair],
) -> Vec<EntryProof> {
    let Ok(payload) = crate::jcs::canonicalize(entry) else {
        return vec![];
    };
    let body = serde_json::to_vec(&AddEntry {
        entry: entry.clone(),
        signatures: signers
            .iter()
            .flat_map(|k| k.all())
            .map(|k| PolicySig {
                kid: k.kid.clone(),
                sig: b64u(&k.sign_ctx(Context::KeySet, payload.as_bytes())),
            })
            .collect(),
    })
    .expect("serializable");
    let leaf = b64u(&leaf_hash(payload.as_bytes()));
    let mut out = vec![];
    for log in list.logs.iter().filter(|l| l.state == LogState::Usable) {
        let url = format!("{}/add-entry", log.url);
        let Ok(http) = d.http_for(&url).await else {
            continue;
        };
        let sent = http
            .post(&url)
            .header("content-type", "application/json")
            .body(body.clone())
            .send()
            .await;
        if !sent.is_ok_and(|r| r.status() == StatusCode::ACCEPTED) {
            continue;
        }
        let url = format!("{}/proof?leafHash={leaf}", log.url);
        if let Ok(p) = fetch_json::<EntryProof>(d, &url, MAX_POLICY_SIZE).await
            && &p.entry == entry
        {
            out.push(p);
        }
    }
    out
}

/// `GET {url}/labels/{label}` (13 §4.4 owner monitoring).
pub async fn lookup_label(d: &Discovery, log: &LogInfo, label: &str) -> Result<Vec<u64>> {
    #[derive(Deserialize)]
    struct Leaves {
        leaves: Vec<u64>,
    }
    let url = format!("{}/labels/{label}", log.url);
    match fetch_json::<Leaves>(d, &url, MAX_POLICY_SIZE).await {
        Ok(l) => Ok(l.leaves),
        Err(e) if e.status == Some(404) || e.code == Code::NotFound => Ok(vec![]),
        Err(e) => Err(e),
    }
}

/// The domain's newest `key-set` entry below `before` in `log` (12 §9.1),
/// the predecessor that a pin override names (12 §5.1 rule 3a).
pub async fn predecessor(
    d: &Discovery,
    log: &LogInfo,
    domain: &str,
    before: u64,
) -> Result<Option<u64>> {
    #[derive(Deserialize)]
    struct Leaves {
        leaves: Vec<u64>,
    }
    let url = format!("{}/domains/{domain}/key-sets?before={before}", log.url);
    match fetch_json::<Leaves>(d, &url, MAX_POLICY_SIZE).await {
        Ok(l) => Ok(l.leaves.first().copied()),
        Err(e) if e.status == Some(404) || e.code == Code::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

type ApiResult = std::result::Result<Response, ApiError>;
type Params = Query<HashMap<String, String>>;

fn json(status: StatusCode, v: &Value) -> Response {
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        v.to_string(),
    )
        .into_response()
}

fn param(q: &HashMap<String, String>, name: &str) -> Result<String> {
    q.get(name)
        .cloned()
        .ok_or_else(|| Error::new(Code::Schema, format!("missing {name}")))
}

fn num(q: &HashMap<String, String>, name: &str) -> Result<u64> {
    param(q, name)?
        .parse()
        .map_err(|_| Error::new(Code::Schema, format!("{name} is not a number")))
}

async fn add_key_set(State(s): State<Arc<LogServer>>, body: Bytes) -> ApiResult {
    let req: AddKeySet = crate::ijson::parse(&body, MAX_POLICY_SIZE)?;
    let h = s.admit(&req, crate::now()).await?;
    Ok(json(StatusCode::ACCEPTED, &json!({ "leafHash": b64u(&h) })))
}

async fn add_entry(State(s): State<Arc<LogServer>>, body: Bytes) -> ApiResult {
    let req: AddEntry = crate::ijson::parse(&body, MAX_POLICY_SIZE)?;
    let h = s.admit_other(&req, crate::now()).await?;
    Ok(json(StatusCode::ACCEPTED, &json!({ "leafHash": b64u(&h) })))
}

fn leaves(v: Vec<u64>) -> ApiResult {
    if v.is_empty() {
        return Err(Error::new(Code::NotFound, "no entries").into());
    }
    Ok(json(StatusCode::OK, &json!({ "leaves": v })))
}

async fn labels(
    State(s): State<Arc<LogServer>>,
    axum::extract::Path(label): axum::extract::Path<String>,
) -> ApiResult {
    leaves(s.log.labels(&label))
}

async fn key_sets(
    State(s): State<Arc<LogServer>>,
    axum::extract::Path(domain): axum::extract::Path<String>,
    Query(q): Params,
) -> ApiResult {
    let before = q
        .contains_key("before")
        .then(|| num(&q, "before"))
        .transpose()?;
    leaves(s.log.key_sets(&domain, before))
}

async fn proof(State(s): State<Arc<LogServer>>, Query(q): Params) -> ApiResult {
    let leaf: Hash = b64u_decode(&param(&q, "leafHash")?)?
        .try_into()
        .map_err(|_| Error::new(Code::Schema, "leafHash is not 32 bytes"))?;
    let p = s
        .log
        .entry_proof(&leaf)
        .ok_or_else(|| Error::new(Code::NotFound, "entry not in the published tree"))?;
    Ok(json(StatusCode::OK, &serde_json::to_value(p).unwrap()))
}

async fn tree_head(State(s): State<Arc<LogServer>>) -> ApiResult {
    let th = s
        .log
        .tree_head()
        .ok_or_else(|| Error::new(Code::NotFound, "no tree head published yet"))?;
    Ok(json(StatusCode::OK, &serde_json::to_value(th).unwrap()))
}

async fn consistency(State(s): State<Arc<LogServer>>, Query(q): Params) -> ApiResult {
    let path = s.log.consistency(num(&q, "first")?, num(&q, "second")?)?;
    Ok(json(StatusCode::OK, &json!({ "path": path })))
}

async fn entries(State(s): State<Arc<LogServer>>, Query(q): Params) -> ApiResult {
    let e = s.log.entries(num(&q, "start")?, num(&q, "end")?)?;
    Ok(json(StatusCode::OK, &json!({ "entries": e })))
}

// ------------------------------------------------------------ domain side

/// Something a domain's monitor found (12 §7, §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alarm {
    /// A key set for the own domain with a key the domain never published:
    /// someone obtained or tried to obtain a policy for it (12 §8).
    ForeignKeySet {
        log: String,
        index: u64,
        entry: KeySet,
    },
    /// The log's entries, or the tree head of an own proof, do not match its
    /// signed tree head: the log forked (12 §7, §8).
    Fork { log: String, detail: String },
    /// The monitor could not read the log's entries from `index` on for
    /// several rounds, so it does not see key sets logged there (12 §8).
    Stalled { log: String, index: u64 },
}

#[derive(Default)]
struct LoggerState {
    /// The key set logged last and when.
    entry: Option<(KeySet, i64)>,
    /// Logs that accepted it: log ID → leaf hash.
    submitted: BTreeMap<String, Hash>,
    /// Proofs covering the published keys, by log ID.
    proofs: BTreeMap<String, LogProof>,
    /// Leaf hashes of the key sets this logger built for the domain.
    logged: HashSet<Hash>,
    /// First round of this logger.
    started: Option<i64>,
    /// Leaf hashes read per log by the monitor.
    leaves: HashMap<String, Vec<Hash>>,
    /// Rounds in a row the monitor did not finish reading a log.
    stalled: HashMap<String, u32>,
}

/// Logs a domain's own key sets and keeps the proofs in its policy, without
/// operator action (12 §3.1), and monitors the logs for the domain (12 §8).
/// Call [`Logger::run`] and [`Logger::monitor`] periodically, or
/// [`Logger::spawn`].
/// A key change the server holds as pending (`Server::pending`) is logged
/// first and published only with proofs that pass the transparency check
/// (12 §3.1, §5 rule 2); the published policy keeps its proofs meanwhile.
/// shortcut: state is in memory: after a restart the next run logs again.
pub struct Logger {
    pub logs: LogList,
    /// The domain's `message` keys, besides the server's own
    /// (`Server::own_keys`). Those that signed the published policy sign
    /// submissions and the republished policy (01 §3.4 rotation).
    signers: Vec<KeyPair>,
    st: Mutex<LoggerState>,
}

async fn fetch_json<T: serde::de::DeserializeOwned>(
    d: &Discovery,
    url: &str,
    limit: usize,
) -> Result<T> {
    let body = get_limited(&d.http_for(url).await?, url, limit).await?;
    crate::ijson::parse(&body, limit)
}

impl Logger {
    pub fn new(logs: LogList, signers: Vec<KeyPair>) -> Logger {
        Logger {
            logs,
            signers,
            st: Mutex::default(),
        }
    }

    /// One round: logs the pending key set, else the published one when it
    /// changed or after [`RELOG`], submits to usable logs that have not
    /// accepted it yet, collects proofs and republishes the policy when they
    /// changed (a pending one once they pass the transparency check).
    /// Returns whether the policy was republished.
    pub async fn run(&self, server: &Server, now: i64) -> Result<bool> {
        let d = &server.discovery;
        let published = server.policy();
        let pending = server.pending();
        let policy = pending.clone().unwrap_or_else(|| published.clone());
        // The server's own keys too, so a rotation needs no new logger.
        let own = server.own_keys();
        let mut keys: Vec<&KeyPair> = self
            .signers
            .iter()
            .chain(&own)
            .filter(|k| policy.signatures.iter().any(|s| s.kid == k.kid))
            .collect();
        let mut seen = HashSet::new();
        keys.retain(|k| seen.insert(k.kid.clone()));
        if keys.is_empty() {
            return Err(Error::new(
                Code::BadSignature,
                "the logger has no key that signed the published policy",
            ));
        }
        let fresh = key_set(&policy, &format_time(now));
        let fresh_leaf = leaf_hash(entry_bytes(&fresh)?.as_bytes());
        let entry = {
            let mut st = self.st.lock().unwrap();
            st.started.get_or_insert(now);
            // Proofs of an older key set stop covering the policy and are
            // dropped below (12 §3.1).
            let stale = st
                .entry
                .as_ref()
                .is_none_or(|(e, t)| e.keys != fresh.keys || now >= t + RELOG);
            // After a restart, the proofs already published still count.
            for proof in &policy.transparency {
                st.proofs
                    .entry(proof.tree_head.log.clone())
                    .or_insert_with(|| proof.clone());
            }
            if stale {
                st.logged.insert(fresh_leaf);
                st.entry = Some((fresh, now));
                st.submitted.clear();
            }
            st.entry.clone().expect("set").0
        };
        let payload = entry_bytes(&entry)?;
        let body = serde_json::to_vec(&AddKeySet {
            entry: entry.clone(),
            signatures: keys
                .iter()
                .flat_map(|k| k.all())
                .map(|k| PolicySig {
                    kid: k.kid.clone(),
                    sig: b64u(&k.sign_ctx(Context::KeySet, payload.as_bytes())),
                })
                .collect(),
        })
        .expect("serializable");
        let leaf = leaf_hash(payload.as_bytes());
        for log in self
            .logs
            .logs
            .iter()
            .filter(|l| l.state == LogState::Usable)
        {
            let id = log_id(&log.key);
            if self.st.lock().unwrap().submitted.contains_key(&id) {
                continue;
            }
            let url = format!("{}/add-key-set", log.url);
            let Ok(http) = d.http_for(&url).await else {
                continue;
            };
            let resp = http
                .post(&url)
                .header("content-type", "application/json")
                .body(body.clone())
                .send()
                .await;
            // A log that is down or refuses is retried next round (12 §9.4).
            if resp.is_ok_and(|r| r.status() == StatusCode::ACCEPTED) {
                self.st.lock().unwrap().submitted.insert(id, leaf);
            }
        }
        let submitted = self.st.lock().unwrap().submitted.clone();
        for (id, leaf) in submitted {
            let Some(log) = self.logs.find(&id) else {
                continue;
            };
            let url = format!("{}/proof?leafHash={}", log.url, b64u(&leaf));
            let Ok(proof) = fetch_json::<LogProof>(d, &url, MAX_POLICY_SIZE).await else {
                continue; // not merged yet
            };
            if matches!(verify_proof(&proof, &policy, &self.logs, now), Ok(Some(_))) {
                self.st.lock().unwrap().proofs.insert(id, proof);
            }
        }
        let proofs: Vec<LogProof> = {
            let mut st = self.st.lock().unwrap();
            st.proofs
                .retain(|_, p| matches!(verify_proof(p, &policy, &self.logs, now), Ok(Some(_))));
            st.proofs
                .values()
                .take(crate::transparency::MAX_PROOFS)
                .cloned()
                .collect()
        };
        if proofs == policy.transparency {
            return Ok(false);
        }
        let mut p = policy.clone();
        p.transparency = proofs;
        if pending.is_some() && crate::transparency::check_policy(&p, &self.logs, now).is_err() {
            return Ok(false); // the published policy and its proofs stay
        }
        p.issued = format_time(now.max(parse_time(&p.issued)? + 1));
        sign_policy(&mut p, &keys)?;
        // Never publish a policy that fails its own checks or that peers
        // holding the current one would refuse (01 §3.4).
        verify_policy_signatures(&p, &p)?;
        continuity(&published, &p)?;
        // A policy the operator published meanwhile wins; the next round
        // works on it.
        Ok(if pending.is_some() {
            server.publish_pending(&published, p)
        } else {
            server.replace_policy_if(&published, p)
        })
    }

    /// Reads every log's new entries (12 §8), checks them against its
    /// signed tree head and the tree heads of the own proofs, and reports
    /// key sets for the own domain with keys the domain never published.
    /// shortcut: every leaf hash is held in memory and a restart reads the
    /// logs from the start; keys dropped from the policy before a restart
    /// then count as foreign. A monitor for many domains stores its state.
    pub async fn monitor(&self, server: &Server, now: i64) -> Vec<Alarm> {
        let d = &server.discovery;
        let policy = server.policy();
        self.st.lock().unwrap().started.get_or_insert(now);
        let mut alarms = vec![];
        for log in self
            .logs
            .logs
            .iter()
            .filter(|l| l.state != LogState::Retired)
        {
            let id = log_id(&log.key);
            let url = format!("{}/tree-head", log.url);
            let Ok(head) = fetch_json::<TreeHead>(d, &url, MAX_POLICY_SIZE).await else {
                continue;
            };
            if !matches!(verify_tree_head(&head, &self.logs, now), Ok(Some(_))) || head.log != id {
                continue;
            }
            // Heads from the log itself feed the consistency checks (12 §7).
            d.observe_head(&head, now);
            let mut leaves = self
                .st
                .lock()
                .unwrap()
                .leaves
                .get(&id)
                .cloned()
                .unwrap_or_default();
            let size = head.tree_size as usize;
            let fork = |detail: String| Alarm::Fork {
                log: id.clone(),
                detail,
            };
            if size < leaves.len() {
                alarms.push(fork(format!("tree shrank to {size}")));
                continue;
            }
            let mut found = vec![];
            let mut span = MAX_ENTRIES;
            while leaves.len() < size {
                let start = leaves.len() as u64;
                let end = (start + span - 1).min(size as u64 - 1);
                let url = format!("{}/entries?start={start}&end={end}", log.url);
                let entries = match fetch_json::<EntriesBody>(d, &url, 16 << 20).await {
                    Ok(b) => b.entries,
                    // Too large an answer: ask for fewer entries.
                    Err(e) if e.code == Code::TooLarge && span > 1 => {
                        span /= 2;
                        continue;
                    }
                    Err(_) => break,
                };
                if entries.is_empty() || entries.len() as u64 > end - start + 1 {
                    break;
                }
                for v in entries {
                    let Ok(bytes) = crate::jcs::canonicalize(&v) else {
                        break;
                    };
                    let index = leaves.len() as u64;
                    let leaf = leaf_hash(bytes.as_bytes());
                    leaves.push(leaf);
                    // Other entry types are watched by their owners (13 §4.4).
                    let Ok(e) = serde_json::from_value::<KeySet>(v) else {
                        continue;
                    };
                    if e.domain == policy.domain && self.foreign(&policy, &e, &leaf) {
                        found.push(Alarm::ForeignKeySet {
                            log: id.clone(),
                            index,
                            entry: e,
                        });
                    }
                }
            }
            if leaves.len() < size {
                // The log did not answer; retried next round, an alarm once
                // it keeps failing.
                let mut st = self.st.lock().unwrap();
                let n = st.stalled.entry(id.clone()).or_default();
                *n += 1;
                if *n == STALL_ROUNDS {
                    alarms.push(Alarm::Stalled {
                        log: id.clone(),
                        index: leaves.len() as u64,
                    });
                }
                continue;
            }
            self.st.lock().unwrap().stalled.remove(&id);
            if b64u(&root(&leaves[..size])) != head.root_hash {
                alarms.push(fork(format!("entries do not match tree head {size}")));
                continue;
            }
            let own = policy.transparency.iter().map(|p| &p.tree_head);
            if let Some(th) = own.filter(|th| th.log == id).find(|th| {
                let n = th.tree_size as usize;
                n <= size && th.root_hash != b64u(&root(&leaves[..n]))
            }) {
                alarms.push(fork(format!(
                    "own proof's tree head {} is not in the log",
                    th.tree_size
                )));
            }
            alarms.extend(found);
            self.st.lock().unwrap().leaves.insert(id, leaves);
        }
        alarms
    }

    /// A key set for the domain it did not log (12 §8): not one this logger
    /// built. One issued before the logger started (a restart) counts as own
    /// only if every key has a state the policy gives it: active without a
    /// window, retired with its window or active inside it, or revoked and
    /// logged before `compromisedSince`.
    /// shortcut: the logged set is in memory, so an own key set from before
    /// a restart whose keys left the policy is reported; persist it if that
    /// matters.
    fn foreign(&self, p: &Policy, e: &KeySet, leaf: &Hash) -> bool {
        let st = self.st.lock().unwrap();
        if st.logged.contains(leaf) {
            return false;
        }
        let Ok(issued) = parse_time(&e.issued) else {
            return true;
        };
        if st.started.is_none_or(|s| issued >= s) {
            return true;
        }
        let current = key_set(p, &e.issued);
        let no_window = |k: &Key| Key {
            valid_from: None,
            valid_until: None,
            ..k.clone()
        };
        let at = |t: &Option<String>| t.as_deref().and_then(|t| parse_time(t).ok());
        !e.keys.iter().all(|k| {
            current.keys.iter().any(|o| same_key(k, o))
                // Logged while active, retired since (a rotation).
                || p.retired.iter().any(|o| {
                    same_key(k, &no_window(o))
                        && at(&o.valid_from).is_some_and(|f| f <= issued)
                        && at(&o.valid_until).is_some_and(|u| issued <= u)
                })
                || p.revoked.iter().any(|o| {
                    same_key(&no_window(k), &no_window(o))
                        && o.compromised_since
                            .as_deref()
                            .and_then(|c| parse_time(c).ok())
                            .is_some_and(|c| issued < c)
                })
        })
    }

    /// Runs [`Logger::run`], [`Logger::monitor`] and the consistency checks
    /// of the server's discovery (12 §7) every `every`; alarms go to stderr.
    pub fn spawn(
        self: Arc<Self>,
        server: Arc<Server>,
        every: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            loop {
                tick.tick().await;
                let now = crate::now();
                if let Err(e) = self.run(&server, now).await {
                    eprintln!("omxp: logging key set: {e}");
                }
                for a in self.monitor(&server, now).await {
                    eprintln!("omxp: transparency alarm: {a:?}");
                }
                for f in server.discovery.check_logs(now).await {
                    eprintln!("omxp: log fork: {f:?}");
                }
            }
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntriesBody {
    entries: Vec<Value>,
}
