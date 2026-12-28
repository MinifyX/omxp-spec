//! Delivery API receiver (01 §4) with in-memory storage, served by axum over
//! TLS 1.3. One server serves one domain.

use crate::authz::{check_fresh, may_deliver};
use crate::discovery::Discovery;
use crate::hopsig;
use crate::keys::{KeyPair, Purpose};
use crate::model::KeyUse;
use crate::model::{
    Envelope, Limits, Message, Policy, Provenance, Reason, ReceiptStatus, domain_of,
};
use crate::msgsig;
use crate::receipt::sign_receipt;
use crate::{Code, Error, FAST_PATH_LIMIT, HOP_SKEW, MAX_MESSAGE_SIZE, Result, now, sha256_id};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

/// A message stored for a recipient, with the recipient binding evidence
/// (01 §3.7 rule 2): envelope digest and hop signature.
#[derive(Debug, Clone)]
pub struct Stored {
    pub id: String,
    pub bytes: Vec<u8>,
    pub signature: String,
    pub provenance: Provenance,
    pub delivering: String,
    pub envelope_digest: String,
    pub hop_signature: String,
    /// One result per wrapped original, outermost first (01 §5.5.1).
    pub layers: Vec<crate::wrapped::Layer>,
    /// The author's policy was log-confirmed when the message arrived;
    /// `false` is the warning `not-log-confirmed` (12 §5, 05 §4).
    pub log_confirmed: bool,
    /// A sealed message (13 §5): `bytes` and `signature` are the outer
    /// object and its `sealed` signature.
    pub sealed: Option<crate::e2ee::server::SealedStored>,
}

pub(crate) struct Delivery {
    delivering: String,
    /// The author domain lists `pq-sig` as critical: every hop request of
    /// this delivery needs an ML-DSA-65 signature (01 §3.5).
    pq: bool,
    env: Envelope,
    env_digest: String,
    hop_signature: String,
    pub(crate) ok: Vec<String>,
    missing: BTreeSet<String>,
    partial: HashMap<String, Vec<u8>>,
    message: Option<(Vec<u8>, String, Message)>,
    /// Policies of the author and of every signer of `message` were
    /// log-confirmed at upload (12 §5); `false` until then.
    pub(crate) log_confirmed: bool,
    receipts: Option<Value>,
    expires: i64,
    /// The exact create request, kept for sealed envelopes (13 §5.3).
    pub(crate) raw: Option<crate::e2ee::server::RawRequest>,
    /// A sealed upload: outer bytes, `sealed` signature and, in server
    /// mode, the decrypted inner message (13 §5.6).
    pub(crate) sealed: Option<crate::e2ee::server::SealedUpload>,
}

#[derive(Default)]
pub(crate) struct StateInner {
    pub(crate) mailboxes: HashMap<String, Vec<Stored>>,
    receipts: HashMap<(String, String), Value>,
    blobs: HashMap<String, Bytes>,
    /// (delivering, author, blob): the dedup scope of 01 §4.2.
    blob_seen: HashSet<(String, String, String)>,
    deliveries: HashMap<String, Delivery>,
    /// (delivering, Idempotency-Key) → (envelope hash, response).
    idem: HashMap<(String, String), (Vec<u8>, Value)>,
    hop_replay: HashMap<Vec<u8>, i64>,
    /// Read receipts and status updates, stored durably (`status`).
    pub(crate) book: crate::status::Book,
    /// End-to-end encryption (13): user keys, contacts, pins.
    pub(crate) e2ee: crate::e2ee::server::State,
}

pub struct Server {
    pub domain: String,
    /// Public base URL of the API (policy `endpoint`).
    pub endpoint: String,
    /// Own active `message`/`hop` keys (see [`Server::hop_key`]).
    keys: Mutex<OwnKeys>,
    pub receipt_key: KeyPair,
    pub discovery: Arc<Discovery>,
    policy: Mutex<Policy>,
    /// A key change waiting for its log proofs before it is published
    /// (12 §3.1: log first, then publish).
    pending: Mutex<Option<Policy>>,
    pub(crate) state: Mutex<StateInner>,
    /// One flush of the status-update queue at a time.
    pub(crate) flushing: tokio::sync::Mutex<()>,
}

/// The private keys behind the active `message`/`hop` keys of the policy,
/// oldest first, and the kid that signs messages and hop requests.
struct OwnKeys {
    held: Vec<KeyPair>,
    current: String,
}

/// API error rendered as `application/problem+json` (RFC 9457).
#[derive(Debug)]
pub struct ApiError(pub Error, pub Option<Value>);

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        ApiError(e, None)
    }
}

pub fn status_for(code: Code) -> StatusCode {
    use Code::*;
    match code {
        BadSignature | MissingSignature | UnknownKey | RetiredKey | RevokedKey | WrongKeyUse
        | HopClockSkew | HopReplay | DigestMismatch => StatusCode::UNAUTHORIZED,
        Unauthorized | NoOmxp | MlsAuth => StatusCode::FORBIDDEN,
        NotFound | NoKeys | MlsUnknownGroup => StatusCode::NOT_FOUND,
        Conflict | MlsEpoch => StatusCode::CONFLICT,
        SealedMismatch => StatusCode::UNPROCESSABLE_ENTITY,
        Size | TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        Stale | Future | Loop | AllRejected | BlobMismatch | UnsupportedExtension | Incomplete
        | Idempotency | MessageIdMismatch => StatusCode::UNPROCESSABLE_ENTITY,
        KeyChange | TransparencyMissing | TransparencyInvalid | PolicyFetch | Dnssec
        | PolicyInvalid | Ssrf | Http => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = status_for(self.0.code);
        let mut body = json!({
            "type": "about:blank",
            "title": self.0.code.as_str(),
            "status": status.as_u16(),
            "detail": self.0.detail,
            "omxp": self.0.code.as_str(),
        });
        if let Some(Value::Object(extra)) = self.1 {
            body.as_object_mut().unwrap().extend(extra);
        }
        let mut r = (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            body.to_string(),
        )
            .into_response();
        if status == StatusCode::SERVICE_UNAVAILABLE {
            r.headers_mut()
                .insert(header::RETRY_AFTER, "300".parse().unwrap());
        }
        r
    }
}

pub(crate) type ApiResult = std::result::Result<Response, ApiError>;

fn json_response(status: StatusCode, v: &Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        v.to_string(),
    )
        .into_response()
}

async fn read_body(body: Body, limit: usize) -> Result<Bytes> {
    axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| Error::new(Code::Size, format!("body larger than {limit} bytes")))
}

impl Server {
    pub fn new(
        policy: Policy,
        hop_key: KeyPair,
        receipt_key: KeyPair,
        discovery: Arc<Discovery>,
    ) -> Server {
        Server {
            domain: policy.domain.clone(),
            endpoint: policy.endpoint.clone(),
            keys: Mutex::new(OwnKeys {
                current: hop_key.kid.clone(),
                held: vec![hop_key],
            }),
            receipt_key,
            discovery,
            policy: Mutex::new(policy),
            pending: Mutex::default(),
            state: Mutex::default(),
            flushing: tokio::sync::Mutex::new(()),
        }
    }

    /// As `new`, with read-receipt state and status updates kept in the
    /// SQLite database at `path` (created if missing), so requests and their
    /// drawn `declined` times survive a restart (01 §4.6.1 rule 2). Messages,
    /// deliveries and replay caches stay in memory.
    pub fn open(
        policy: Policy,
        hop_key: KeyPair,
        receipt_key: KeyPair,
        discovery: Arc<Discovery>,
        path: &std::path::Path,
    ) -> Result<Server> {
        let s = Server::new(policy, hop_key, receipt_key, discovery);
        s.state.lock().unwrap().book = crate::status::Book::load(crate::store::Store::open(path)?)?;
        Ok(s)
    }

    /// The key that signs messages and hop requests now. A key added by
    /// [`Server::rotate_key`] takes over once the published policy lists it
    /// and passes the transparency check (12 §5 rule 2: proofs from two
    /// operators), or at once without a log list: peers holding a pin with
    /// proofs would refuse it before.
    pub fn hop_key(&self) -> KeyPair {
        let mut k = self.keys.lock().unwrap();
        self.current(&mut k).clone()
    }

    fn current<'a>(&self, k: &'a mut OwnKeys) -> &'a KeyPair {
        let newest = k.held.last().expect("one key").kid.clone();
        if newest != k.current {
            let p = self.policy();
            let list = self.discovery.log_list();
            if p.keys.iter().any(|x| x.kid == newest)
                && (list.logs.is_empty()
                    || crate::transparency::check_policy(&p, &list, crate::now()).is_ok())
            {
                k.current = newest;
            }
        }
        let i = k.held.iter().position(|h| h.kid == k.current);
        // A missing current key (never expected) falls back to the newest.
        &k.held[i.unwrap_or(k.held.len() - 1)]
    }

    /// Replaces the own keys (a server started from a saved policy after a
    /// rotation); the last one signs.
    /// shortcut: also when its key set is not logged yet (a restart right
    /// after `rotate_key`); keep the pending state if restarts get frequent.
    pub fn set_own_keys(&self, held: Vec<KeyPair>) {
        let mut k = self.keys.lock().unwrap();
        k.current = held.last().expect("one key").kid.clone();
        k.held = held;
    }

    /// All own active `message` keys (the `Logger` signs with them).
    pub fn own_keys(&self) -> Vec<KeyPair> {
        self.keys.lock().unwrap().held.clone()
    }

    /// Key rotation, first step (01 §3.4): publishes `new` (Ed25519, use
    /// `message` and `hop`) endorsed by the current key, signed by every
    /// held key. The new key set has no log proofs yet; `hop_key` switches
    /// to `new` once the `Logger` has put them in.
    /// shortcut: no hybrid (pq-sig) keys; add the ML-DSA companion here when
    /// a pq domain needs rotation.
    pub fn rotate_key(&self, new: KeyPair, now: i64) -> Result<Policy> {
        let mut k = self.keys.lock().unwrap();
        if k.held.iter().any(|h| h.pq.is_some()) {
            return Err(Error::new(Code::Conflict, "rotation of hybrid keys"));
        }
        let cur = self.current(&mut k).clone();
        let mut p = self.unpending()?;
        let taken = p.keys.iter().chain(&p.retired).chain(&p.revoked);
        if taken.into_iter().any(|x| x.kid == new.kid) {
            return Err(Error::new(
                Code::Conflict,
                format!("kid {} in use", new.kid),
            ));
        }
        let mut pk = new.policy_key(&[KeyUse::Message, KeyUse::Hop]);
        crate::keys::endorse(&mut pk, &cur)?;
        p.keys.push(pk);
        // The proofs cover the old key set only (12 §3.1).
        p.transparency.clear();
        k.held.push(new);
        self.republish(p, &k.held, now)
    }

    /// Key rotation, last step: moves the own key `kid` to `retired` with
    /// `validFrom` and `validUntil = now` and signs with the rest. Refused
    /// for the key in use (rotate first) and the last key. Peers that never
    /// fetched a policy with the new key reject this one until their cached
    /// copy expires, so retire a key only `maxAge` after the rotation.
    pub fn retire_key(&self, kid: &str, valid_from: i64, now: i64) -> Result<Policy> {
        let mut k = self.keys.lock().unwrap();
        let current = self.current(&mut k).kid.clone();
        let mut p = self.unpending()?;
        if kid == current || !k.held.iter().any(|h| h.kid == kid) {
            return Err(Error::new(
                Code::Conflict,
                format!("{kid} is in use or not an own active key"),
            ));
        }
        let i = p
            .keys
            .iter()
            .position(|x| x.kid == kid)
            .ok_or_else(|| Error::new(Code::NotFound, format!("{kid} is not in the policy")))?;
        let mut old = p.keys.remove(i);
        old.endorsement = None;
        old.valid_from = Some(crate::format_time(valid_from));
        old.valid_until = Some(crate::format_time(now));
        p.retired.push(old);
        p.transparency.clear();
        k.held.retain(|h| h.kid != kid);
        self.republish(p, &k.held, now)
    }

    /// The published policy, refused while a key change waits for its proofs.
    fn unpending(&self) -> Result<Policy> {
        if self.pending.lock().unwrap().is_some() {
            return Err(Error::new(
                Code::Conflict,
                "a key change is still waiting for its log proofs",
            ));
        }
        Ok(self.policy())
    }

    /// Signs `p` with the held keys it lists, checks it like a peer would
    /// (01 §3.4) and publishes it, or with a log list stages it as pending:
    /// the `Logger` logs its key set and publishes it with the proofs.
    /// shortcut: a pending policy lives in memory, a restart drops it (the
    /// operator rotates again); store it if restarts during rotation matter.
    fn republish(&self, mut p: Policy, held: &[KeyPair], now: i64) -> Result<Policy> {
        let old = self.policy();
        p.issued = crate::format_time(now.max(crate::parse_time(&old.issued)? + 1));
        let signers: Vec<&KeyPair> = held
            .iter()
            .filter(|h| p.keys.iter().any(|x| x.kid == h.kid))
            .collect();
        crate::keys::sign_policy(&mut p, &signers)?;
        p.validate(&self.domain)?;
        crate::keys::verify_policy_signatures(&p, &p)?;
        crate::keys::continuity(&old, &p)?;
        if self.discovery.log_list().logs.is_empty() {
            self.set_policy(p.clone());
        } else {
            *self.pending.lock().unwrap() = Some(p.clone());
        }
        Ok(p)
    }

    pub fn policy(&self) -> Policy {
        self.policy.lock().unwrap().clone()
    }

    /// The key change waiting for its log proofs, if any.
    pub fn pending(&self) -> Option<Policy> {
        self.pending.lock().unwrap().clone()
    }

    /// Publishes `p` (the pending policy with its proofs) while the
    /// published one is still `old`, and clears the pending one.
    pub fn publish_pending(&self, old: &Policy, p: Policy) -> bool {
        let mut pending = self.pending.lock().unwrap();
        if !self.replace_policy_if(old, p) {
            return false;
        }
        *pending = None;
        true
    }

    /// Replaces the published policy as is (callers sign it, see
    /// `keys::sign_policy`).
    pub fn set_policy(&self, p: Policy) {
        *self.policy.lock().unwrap() = p;
    }

    /// Replaces the policy only while it is still `old` (same `issued` and
    /// signatures), so a policy published in the meantime is not lost.
    pub fn replace_policy_if(&self, old: &Policy, p: Policy) -> bool {
        let mut cur = self.policy.lock().unwrap();
        if cur.issued != old.issued || cur.signatures != old.signatures {
            return false;
        }
        *cur = p;
        true
    }

    pub fn add_mailbox(&self, address: &str) {
        self.state
            .lock()
            .unwrap()
            .mailboxes
            .entry(address.into())
            .or_default();
    }

    pub fn mailbox(&self, address: &str) -> Vec<Stored> {
        self.state
            .lock()
            .unwrap()
            .mailboxes
            .get(address)
            .cloned()
            .unwrap_or_default()
    }

    pub fn blob(&self, id: &str) -> Option<Bytes> {
        self.state.lock().unwrap().blobs.get(id).cloned()
    }

    fn limits(&self) -> Limits {
        self.policy
            .lock()
            .unwrap()
            .limits
            .clone()
            .unwrap_or_default()
    }

    /// The `scheme://authority` part of `endpoint`, used to rebuild `@target-uri`.
    fn origin(&self) -> &str {
        let after = self.endpoint.find("://").map_or(0, |i| i + 3);
        let end = self.endpoint[after..]
            .find('/')
            .map_or(self.endpoint.len(), |i| after + i);
        &self.endpoint[..end]
    }

    pub fn router(self: Arc<Self>) -> Router {
        let base = self.endpoint[self.origin().len()..].to_string();
        let api = Router::new()
            .route("/deliveries", post(create))
            .route("/deliveries/{id}/message", put(upload_message))
            .route(
                "/deliveries/{id}/blobs/{hash}",
                put(put_blob).head(head_blob).patch(patch_blob),
            )
            .route("/deliveries/{id}/commit", post(commit))
            .route("/receipts", post(crate::status::post_receipts))
            .route("/tree-heads", axum::routing::get(tree_heads))
            .merge(crate::e2ee::server::routes())
            .layer(axum::middleware::map_response(add_supports));
        Router::new()
            .route("/.well-known/omxp", axum::routing::get(policy_doc))
            .nest(&base, api)
            .with_state(self)
    }

    /// Hop authentication (01 §3.2) of a request with its (already
    /// size-limited) body.
    async fn authenticate(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<Hop> {
        let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("");
        let sigs = hopsig::parse(h("signature-input"), h("signature"))?;
        let t = now();
        let mut policies = HashMap::new();
        for s in &sigs {
            let p = self
                .discovery
                .policy_for(&s.domain, Some(&s.kid), t)
                .await?;
            policies.insert(s.domain.clone(), p);
        }
        // API routes are nested under the endpoint path, so axum hands us the
        // path relative to `endpoint`.
        let target = format!(
            "{}{}",
            self.endpoint.trim_end_matches('/'),
            uri.path_and_query().map_or("", |p| p.as_str())
        );
        let domain = hopsig::verify_request(
            method.as_str(),
            &target,
            headers,
            !body.is_empty(),
            &sigs,
            t,
            &|d| {
                policies
                    .get(d)
                    .cloned()
                    .ok_or_else(|| Error::new(Code::UnknownKey, d.to_string()))
            },
            crate::keys::pq_critical(&self.policy.lock().unwrap()),
        )?;
        let mut st = self.state.lock().unwrap();
        st.hop_replay.retain(|_, exp| *exp > t);
        for s in &sigs {
            if st
                .hop_replay
                .insert(s.sig.clone(), t + 2 * HOP_SKEW)
                .is_some()
            {
                return Err(Error::new(Code::HopReplay, "hop signature already seen"));
            }
        }
        drop(st);
        if !body.is_empty() || headers.contains_key("content-digest") {
            hopsig::check_digest(header_str(headers, "content-digest"), body)?;
        }
        // Every present signature verified, so presence is enough.
        let pq = sigs.iter().any(|s| s.alg == crate::model::Alg::MlDsa65);
        Ok(Hop { domain, pq })
    }

    pub(crate) async fn authenticated_body(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Body,
        limit: usize,
    ) -> Result<(Hop, Bytes)> {
        let bytes = read_body(body, limit).await?;
        let hop = self.authenticate(method, uri, headers, &bytes).await?;
        Ok((hop, bytes))
    }

    /// Create delivery (01 §4.2). Returns the response body.
    async fn create_delivery(
        &self,
        hop: &Hop,
        idem: &str,
        env_bytes: &[u8],
        hop_sig: &str,
        raw: crate::e2ee::server::RawRequest,
    ) -> Result<Value> {
        let delivering = hop.domain.as_str();
        let t = now();
        let env_hash = Sha256::digest(env_bytes).to_vec();
        if let Some((h, resp)) = self
            .state
            .lock()
            .unwrap()
            .idem
            .get(&(delivering.into(), idem.into()))
        {
            return if *h == env_hash {
                Ok(resp.clone())
            } else {
                Err(Error::new(
                    Code::Idempotency,
                    "Idempotency-Key reused with a different body",
                ))
            };
        }
        let env = Envelope::parse(env_bytes)?;
        if env.tunnels.is_some() {
            return Err(Error::new(
                Code::Schema,
                "tunnels are only for bridge operators; this server is none",
            ));
        }
        let author = domain_of(&env.from).to_string();
        let author_policy = self.discovery.policy_for(&author, None, t).await?;
        match env.class {
            Some(class) => may_deliver(&author_policy, delivering, &env.from, class, t)?,
            None => self.may_deliver_sealed(&author_policy, delivering)?,
        }
        let pq = crate::keys::pq_critical(&author_policy);
        check_hop_pq(pq, hop)?;
        let author_e2ee = author_policy
            .extensions
            .iter()
            .flatten()
            .any(|x| x == crate::e2ee::E2EE);

        let limits = self.limits();
        if limits
            .max_recipients
            .is_some_and(|m| env.rcpt.len() as u64 > m)
        {
            return Err(Error::new(Code::Size, "too many recipients"));
        }
        let max_blob = env.blobs.iter().map(|b| b.size).max().unwrap_or(0);
        let size_limit = [
            limits.max_message_size.filter(|&m| env.total_size() > m),
            limits.max_blob_size.filter(|&m| max_blob > m),
            limits.max_blobs.filter(|&m| env.blobs.len() as u64 > m),
        ]
        .into_iter()
        .flatten()
        .next();
        let mut recipients = serde_json::Map::new();
        let mut ok = Vec::new();
        {
            let st = self.state.lock().unwrap();
            for r in &env.rcpt {
                let v = if domain_of(r) != self.domain || !st.mailboxes.contains_key(r) {
                    json!({"status": "rejected", "reason": "unknown-recipient"})
                } else if let Some(limit) = size_limit {
                    json!({"status": "rejected", "reason": "size", "limit": limit})
                } else if !st.e2ee.admits(&env, r, author_e2ee) {
                    json!({"status": "rejected", "reason": "e2ee"})
                } else {
                    ok.push(r.clone());
                    match st.e2ee.epochs.get(r) {
                        Some(e) => json!({"status": "ok", "epoch": e}),
                        None => json!({"status": "ok"}),
                    }
                };
                recipients.insert(r.clone(), v);
            }
        }
        if ok.is_empty() {
            return Err(Error::new(
                Code::AllRejected,
                Value::Object(recipients).to_string(),
            ));
        }
        let mut st = self.state.lock().unwrap();
        // Dedup only within the same delivering and author domain (01 §4.2, 07).
        let missing: BTreeSet<String> = env
            .blobs
            .iter()
            .filter(|b| {
                !st.blob_seen
                    .contains(&(delivering.into(), author.clone(), b.id.clone()))
            })
            .map(|b| b.id.clone())
            .collect();
        let id = format!("d_{}", crate::hex(&crate::random_bytes::<10>()));
        let expires = t + 86400;
        let raw = env.sealed.is_some().then_some(raw);
        let resp = json!({
            "delivery": id,
            "expires": crate::format_time(expires),
            "recipients": recipients,
            "missingBlobs": missing,
        });
        st.deliveries.insert(
            id,
            Delivery {
                delivering: delivering.into(),
                pq,
                env,
                env_digest: hopsig::content_digest(env_bytes),
                hop_signature: hop_sig.into(),
                ok,
                missing,
                partial: HashMap::new(),
                message: None,
                log_confirmed: false,
                receipts: None,
                expires,
                raw,
                sealed: None,
            },
        );
        st.idem
            .insert((delivering.into(), idem.into()), (env_hash, resp.clone()));
        Ok(resp)
    }

    /// Runs `f` on delivery `id` after checking that `hop` may act on it:
    /// same delivering domain, hybrid if the author requires it (01 §3.5).
    pub(crate) fn with_delivery<T>(
        &self,
        id: &str,
        hop: &Hop,
        f: impl FnOnce(&mut Delivery) -> Result<T>,
    ) -> Result<T> {
        let mut st = self.state.lock().unwrap();
        let t = now();
        st.deliveries
            .retain(|_, d| d.expires > t || d.receipts.is_some());
        let d = st
            .deliveries
            .get_mut(id)
            .ok_or_else(|| Error::new(Code::NotFound, format!("no delivery {id}")))?;
        check_owner(d, hop)?;
        f(d)
    }

    /// Upload message (01 §4.3): length, alignment with the envelope, declared
    /// blobs, freshness and message signatures.
    async fn accept_message(
        &self,
        id: &str,
        hop: &Hop,
        bytes: &[u8],
        sig_header: &str,
    ) -> Result<()> {
        let t = now();
        let delivering = hop.domain.as_str();
        let env = self.with_delivery(id, hop, |d| Ok(d.env.clone()))?;
        if sha256_id(bytes) != env.message {
            return Err(Error::new(
                Code::MessageIdMismatch,
                "message does not hash to the envelope's message",
            ));
        }
        if bytes.len() as u64 != env.message_size {
            return Err(Error::new(
                Code::Mismatch,
                "message length differs from messageSize",
            ));
        }
        if env.sealed.is_some() {
            return self.accept_sealed(id, hop, &env, bytes, sig_header).await;
        }
        let msg = Message::parse(bytes)?;
        if msg.from.address != env.from || Some(msg.class) != env.class {
            return Err(Error::new(
                Code::Unauthorized,
                "message from/class differ from the envelope",
            ));
        }
        let declared: BTreeMap<&str, u64> =
            env.blobs.iter().map(|b| (b.id.as_str(), b.size)).collect();
        let referenced = msg.referenced_blobs();
        if let Some(b) = referenced
            .iter()
            .find(|b| !declared.contains_key(b.as_str()))
        {
            return Err(Error::new(
                Code::UndeclaredBlob,
                format!("{b} not declared in the envelope"),
            ));
        }
        // Declared == referenced; blobs below a wrapped original are accepted
        // without parsing it (01 §4.3).
        if msg.forwarded.is_none() && declared.len() != referenced.len() {
            return Err(Error::new(
                Code::UndeclaredBlob,
                "envelope declares blobs the message does not reference",
            ));
        }
        if msg
            .attachments
            .iter()
            .flatten()
            .any(|a| declared.get(a.blob.as_str()) != Some(&a.size))
        {
            return Err(Error::new(
                Code::Mismatch,
                "attachment size differs from the envelope",
            ));
        }
        check_fresh(&msg.date, t)?;
        // Policy and log-confirmed flag of each domain from one cache entry.
        let mut policies = HashMap::new();
        let author = msg.author_domain().to_string();
        policies.insert(
            author.clone(),
            self.discovery.policy_entry(&author, None, t).await?,
        );
        for s in msgsig::parse(sig_header)? {
            let p = self
                .discovery
                .policy_entry(&s.domain, Some(&s.kid), t)
                .await?;
            policies.insert(s.domain, p);
        }
        let signers = msgsig::verify_message(bytes, sig_header, &msg, t, Purpose::Current, &|d| {
            policies.get(d).map(|c| c.policy.clone())
        })?;
        // Rule 1: a delegate delivers only messages it signed itself.
        let author_policy = &policies[&author].policy;
        if delivering != author
            && author_policy.operator.as_deref() != Some(delivering)
            && !signers.iter().any(|s| s == delivering)
        {
            return Err(Error::new(
                Code::Unauthorized,
                "a delegate may only deliver messages it signed",
            ));
        }
        // 12 §5: the author's policy authorizes delegates, a signer's keys
        // verified the signature.
        let log_confirmed = std::iter::once(&author)
            .chain(&signers)
            .all(|d| policies.get(d).is_some_and(|c| c.log_confirmed));
        self.with_delivery(id, hop, |d| match &d.message {
            Some((b, _, _)) if b == bytes => Ok(()),
            Some(_) => Err(Error::new(
                Code::Conflict,
                "a different message was already uploaded",
            )),
            None => {
                d.message = Some((bytes.to_vec(), sig_header.into(), msg));
                d.log_confirmed = log_confirmed;
                Ok(())
            }
        })
    }

    /// Stores a complete blob after checking hash and declared size.
    fn finish_blob(
        &self,
        d: &mut Delivery,
        hash: &str,
        data: Vec<u8>,
    ) -> Result<Option<(String, String, Bytes)>> {
        if sha256_id(&data) != hash {
            d.partial.remove(hash);
            return Err(Error::new(
                Code::BlobMismatch,
                format!("bytes do not hash to {hash}"),
            ));
        }
        d.partial.remove(hash);
        d.missing.remove(hash);
        Ok(Some((
            domain_of(&d.env.from).to_string(),
            d.delivering.clone(),
            Bytes::from(data),
        )))
    }

    fn store_blob(&self, hash: &str, stored: Option<(String, String, Bytes)>) {
        if let Some((author, delivering, bytes)) = stored {
            let mut st = self.state.lock().unwrap();
            st.blobs.insert(hash.into(), bytes);
            st.blob_seen.insert((delivering, author, hash.into()));
        }
    }

    /// Body limit for a delivery's upload before authentication: the
    /// message size, or the declared size of blob `hash`.
    fn delivery_size(&self, id: &str, hash: Option<&str>) -> Result<u64> {
        let st = self.state.lock().unwrap();
        let d = st
            .deliveries
            .get(id)
            .ok_or_else(|| Error::new(Code::NotFound, format!("no delivery {id}")))?;
        match hash {
            None => Ok(d.env.message_size),
            Some(h) => Server::declared_size(d, h),
        }
    }

    fn declared_size(d: &Delivery, hash: &str) -> Result<u64> {
        d.env
            .blobs
            .iter()
            .find(|b| b.id == hash)
            .map(|b| b.size)
            .ok_or_else(|| Error::new(Code::NotFound, format!("{hash} not declared")))
    }

    /// Verified read-consent statements of the uploaded message (01 §4.6.2).
    async fn consents(
        &self,
        id: &str,
        hop: &Hop,
    ) -> Result<Vec<(crate::model::ReadConsent, Value)>> {
        let m = self.with_delivery(id, hop, |d| Ok(d.message.as_ref().map(|m| m.2.clone())))?;
        Ok(match m {
            Some(m) => self.message_consents(&m).await,
            None => vec![],
        })
    }

    /// Verifies the wrapped originals of an uploaded, not yet committed
    /// message (01 §5.5.1); empty otherwise.
    async fn layers(&self, id: &str, hop: &Hop) -> Result<Vec<crate::wrapped::Layer>> {
        let found = self.with_delivery(id, hop, |d| {
            let declared: std::collections::HashSet<String> =
                d.env.blobs.iter().map(|b| b.id.clone()).collect();
            Ok(d.message
                .as_ref()
                .filter(|_| d.receipts.is_none())
                .map(|m| (m.2.clone(), declared)))
        })?;
        let Some((msg, declared)) = found.filter(|(m, _)| m.forwarded.is_some()) else {
            return Ok(Vec::new());
        };
        let t = now();
        Ok(crate::wrapped::verify_layers(
            &msg,
            crate::wrapped::LayerLimits::default(),
            // Only blobs of this delivery (01 §5.5.1), never another sender's.
            |b| {
                declared
                    .contains(b)
                    .then(|| self.blob(b))
                    .flatten()
                    .map(|b| b.to_vec())
            },
            |d, kid| {
                let disc = self.discovery.clone();
                async move {
                    let c = disc.policy_entry(&d, kid.as_deref(), t).await.ok()?;
                    Some((c.policy, c.log_confirmed))
                }
            },
        )
        .await)
    }

    /// Commit (01 §4.5): idempotent, stores per accepted recipient, signs receipts.
    fn commit_delivery(
        &self,
        id: &str,
        hop: &Hop,
        layers: Vec<crate::wrapped::Layer>,
        consents: &[(crate::model::ReadConsent, Value)],
    ) -> Result<Value> {
        let t = now();
        let delivering = hop.domain.as_str();
        let mut st = self.state.lock().unwrap();
        let d = st
            .deliveries
            .get(id)
            .ok_or_else(|| Error::new(Code::NotFound, format!("no delivery {id}")))?;
        check_owner(d, hop)?;
        if let Some(r) = &d.receipts {
            return Ok(r.clone());
        }
        let sealed = d.sealed.clone();
        let (bytes, sig, msg) = match (&d.message, &sealed) {
            (Some(m), _) => (m.0.clone(), m.1.clone(), Some(m.2.clone())),
            (None, Some(s)) => (
                s.outer.clone(),
                s.sig.clone(),
                s.inner.as_ref().map(|i| i.2.clone()),
            ),
            (None, None) => return Err(Error::new(Code::Incomplete, "no message uploaded")),
        };
        if !d.missing.is_empty() {
            return Err(Error::new(
                Code::Incomplete,
                format!("missing blobs: {:?}", d.missing),
            ));
        }
        let (ok, env_digest, hop_sig) =
            (d.ok.clone(), d.env_digest.clone(), d.hop_signature.clone());
        let author = d.env.from.clone();
        let msg_id = sha256_id(&bytes);
        let log_confirmed = d.log_confirmed;
        let stored_sealed = sealed.map(|s| s.stored(d.raw.clone()));
        let chain: Vec<String> = msg
            .iter()
            .flat_map(|m| m.forwarded.iter())
            .flat_map(|f| f.chain.clone())
            .collect();
        let mut receipts = Vec::new();
        for rcpt in ok {
            // Rule 4: a message ID already stored for this recipient gets the same receipt.
            if let Some(r) = st.receipts.get(&(rcpt.clone(), msg_id.clone())) {
                receipts.push(r.clone());
                continue;
            }
            let duplicate_of = st
                .mailboxes
                .get(&rcpt)
                .and_then(|m| m.iter().find(|s| chain.contains(&s.id)))
                .map(|s| s.id.clone());
            if duplicate_of.is_none() {
                st.mailboxes
                    .get_mut(&rcpt)
                    .expect("checked at create")
                    .push(Stored {
                        id: msg_id.clone(),
                        bytes: bytes.clone(),
                        signature: sig.clone(),
                        provenance: Provenance::Omxp,
                        delivering: delivering.into(),
                        envelope_digest: env_digest.clone(),
                        hop_signature: hop_sig.clone(),
                        layers: layers.clone(),
                        log_confirmed,
                        sealed: stored_sealed.clone(),
                    });
            }
            let r = crate::receipt::sign_receipt_epoch(
                &msg_id,
                &rcpt,
                ReceiptStatus::Delivered,
                None,
                duplicate_of,
                t,
                st.e2ee.epochs.get(&rcpt).copied(),
                &self.receipt_key,
            )?;
            // 13 §10.2: every direct `hpke` and MLS application delivery
            // gets one `declined` drawn now, whatever the mode, unless a
            // request the server can read is answered below instead.
            if let (None, Some(s)) = (&r.duplicate_of, &stored_sealed) {
                let request = msg.as_ref().is_some_and(|m| m.read_receipt.is_some());
                // List posts arrive as wrappers, not as sealed deliveries.
                let app = || crate::e2ee::Outer::parse(&bytes).is_ok_and(|o| o.inner.is_some());
                let direct = s.kind == "hpke" || (s.kind == "mls" && app());
                if direct && !request {
                    let random = u64::from_le_bytes(crate::random_bytes());
                    st.book.sealed_delivered(&msg_id, &rcpt, &author, t, random);
                }
            }
            // shortcut: in device mode the server cannot read the message,
            // so mutual read receipts and threads of sealed mail are left to
            // the devices (13 §10.2), which this implementation does not model.
            if let (None, Some(msg)) = (&r.duplicate_of, &msg) {
                let random = u64::from_le_bytes(crate::random_bytes());
                let (id, bytes) = match &stored_sealed {
                    Some(s) => {
                        let i = s.inner.as_ref().expect("server mode");
                        (sha256_id(&i.0), i.0.clone())
                    }
                    None => (msg_id.clone(), bytes.clone()),
                };
                st.book
                    .delivered(&id, &bytes, msg, &rcpt, t, consents, random);
            }
            let v = serde_json::to_value(&r).expect("serializable");
            st.receipts.insert((rcpt, msg_id.clone()), v.clone());
            receipts.push(v);
        }
        // Requests are stored before the receipts that open them go out.
        st.book.save()?;
        let resp = json!({ "receipts": receipts });
        st.deliveries.get_mut(id).expect("present").receipts = Some(resp.clone());
        Ok(resp)
    }
}

/// The authenticated sender of one hop request.
pub(crate) struct Hop {
    pub(crate) domain: String,
    /// The request carried a (verified) ML-DSA-65 hop signature.
    pq: bool,
}

/// 01 §3.5: hop requests delivering mail of a `pq-sig` critical author
/// domain are hybrid, also when a delegate or operator delivers.
fn check_hop_pq(required: bool, hop: &Hop) -> Result<()> {
    if required && !hop.pq {
        return Err(Error::new(
            Code::MissingSignature,
            "author lists pq-sig as critical; ML-DSA-65 hop signature missing",
        ));
    }
    Ok(())
}

fn check_owner(d: &Delivery, hop: &Hop) -> Result<()> {
    if d.delivering != hop.domain {
        return Err(Error::new(
            Code::Unauthorized,
            "delivery belongs to another delivering domain",
        ));
    }
    check_hop_pq(d.pq, hop)
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

async fn policy_doc(State(s): State<Arc<Server>>) -> ApiResult {
    Ok(json_response(StatusCode::OK, &s.policy().value()))
}

/// `GET /tree-heads` (12 §7, extension `log-gossip`): the largest tree head
/// this server holds per log, for a hop-authenticated peer.
async fn tree_heads(
    State(s): State<Arc<Server>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ApiResult {
    let gossip = crate::transparency::LOG_GOSSIP;
    if !s
        .policy()
        .extensions
        .is_some_and(|e| e.iter().any(|x| x == gossip))
    {
        return Err(Error::new(Code::NotFound, "extension log-gossip not offered").into());
    }
    s.authenticate(&method, &uri, &headers, b"").await?;
    let heads = s.discovery.tree_heads();
    Ok(json_response(
        StatusCode::OK,
        &json!({ "treeHeads": heads }),
    ))
}

#[derive(serde::Deserialize)]
struct CreateQuery {
    commit: Option<String>,
}

async fn create(
    State(s): State<Arc<Server>>,
    Query(q): Query<CreateQuery>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let fast = q.commit.as_deref() == Some("1");
    let limit = if fast {
        FAST_PATH_LIMIT + 16 * 1024
    } else {
        MAX_MESSAGE_SIZE
    };
    let (hop, bytes) = s
        .authenticated_body(&method, &uri, &headers, body, limit)
        .await?;
    let idem = header_str(&headers, "idempotency-key")
        .map(|k| k.trim_matches('"').to_string())
        .filter(|k| !k.is_empty())
        .ok_or_else(|| Error::new(Code::Idempotency, "Idempotency-Key is required"))?;
    let hop_sig = header_str(&headers, "signature").unwrap_or("").to_string();
    let raw = crate::e2ee::server::RawRequest::new(&s.endpoint, &method, &uri, &headers, &bytes);
    if !fast {
        let resp = s
            .create_delivery(&hop, &idem, &bytes, &hop_sig, raw)
            .await
            .map_err(all_rejected)?;
        return Ok(json_response(StatusCode::CREATED, &resp));
    }
    // Fast path (01 §4.5): multipart/mixed with envelope and message.
    let ct = header_str(&headers, "content-type").unwrap_or("");
    let parts = multipart_parse(ct, &bytes)?;
    let [(_, env_bytes), (msg_headers, msg_bytes)] = parts.as_slice() else {
        return Err(Error::new(Code::Schema, "fast path needs exactly two parts").into());
    };
    let sig = msg_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("omxp-signature"))
        .map(|(_, v)| v.clone())
        .ok_or_else(|| {
            Error::new(
                Code::MissingSignature,
                "message part without OMXP-Signature",
            )
        })?;
    if msg_bytes.len() >= FAST_PATH_LIMIT {
        return Err(Error::new(Code::Size, "fast path message must be smaller than 64 KiB").into());
    }
    let resp = s
        .create_delivery(&hop, &idem, env_bytes, &hop_sig, raw)
        .await
        .map_err(all_rejected)?;
    let id = resp["delivery"].as_str().unwrap_or_default().to_string();
    if !resp["missingBlobs"].as_array().is_none_or(Vec::is_empty) {
        return Err(
            Error::new(Code::Schema, "fast path is only for messages without blobs").into(),
        );
    }
    s.accept_message(&id, &hop, msg_bytes, &sig).await?;
    let layers = s.layers(&id, &hop).await?;
    let consents = s.consents(&id, &hop).await?;
    let mut out = s.commit_delivery(&id, &hop, layers, &consents)?;
    // Recipients rejected at envelope time get signed `rejected` receipts here,
    // since the fast path has no separate create response.
    let msg_id = sha256_id(msg_bytes);
    for (rcpt, st) in resp["recipients"].as_object().into_iter().flatten() {
        if st["status"] == "rejected" {
            let reason: Reason =
                serde_json::from_value(st["reason"].clone()).unwrap_or(Reason::Policy);
            let r = sign_receipt(
                &msg_id,
                rcpt,
                ReceiptStatus::Rejected,
                Some(reason),
                None,
                now(),
                &s.receipt_key,
            )?;
            out["receipts"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::to_value(r).unwrap());
        }
    }
    Ok(json_response(StatusCode::OK, &out))
}

fn all_rejected(e: Error) -> ApiError {
    if e.code == Code::AllRejected {
        let recipients: Value = serde_json::from_str(&e.detail).unwrap_or(Value::Null);
        ApiError(
            Error::new(Code::AllRejected, "all recipients rejected"),
            Some(json!({ "recipients": recipients })),
        )
    } else {
        e.into()
    }
}

async fn upload_message(
    State(s): State<Arc<Server>>,
    Path(id): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let size = s.delivery_size(&id, None)?;
    let bytes = read_body(body, size as usize).await?;
    let hop = s.authenticate(&method, &uri, &headers, &bytes).await?;
    let sig = header_str(&headers, "omxp-signature")
        .ok_or_else(|| Error::new(Code::MissingSignature, "OMXP-Signature is required"))?;
    s.accept_message(&id, &hop, &bytes, sig).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn put_blob(
    State(s): State<Arc<Server>>,
    Path((id, hash)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    // to_bytes aborts as soon as the declared size is exceeded (01 §4.4).
    let size = s.delivery_size(&id, Some(&hash))?;
    let bytes = read_body(body, size as usize).await?;
    let hop = s.authenticate(&method, &uri, &headers, &bytes).await?;
    if !s.with_delivery(&id, &hop, |d| Ok(d.missing.contains(&hash)))? {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let stored = s.with_delivery(&id, &hop, |d| {
        // A short PUT starts a chunked upload; the hash is checked once complete (01 §4.4).
        if (bytes.len() as u64) < Server::declared_size(d, &hash)? {
            d.partial.insert(hash.clone(), bytes.to_vec());
            return Ok(None);
        }
        s.finish_blob(d, &hash, bytes.to_vec())
    })?;
    s.store_blob(&hash, stored);
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `HEAD`: current `Upload-Offset` of a blob (resumable uploads).
async fn head_blob(
    State(s): State<Arc<Server>>,
    Path((id, hash)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ApiResult {
    let hop = s.authenticate(&method, &uri, &headers, b"").await?;
    let offset = s.with_delivery(&id, &hop, |d| {
        let size = Server::declared_size(d, &hash)?;
        Ok(if d.missing.contains(&hash) {
            d.partial.get(&hash).map_or(0, |p| p.len() as u64)
        } else {
            size
        })
    })?;
    Ok((StatusCode::OK, [("upload-offset", offset.to_string())]).into_response())
}

/// `PATCH` with `Upload-Offset`: appends one chunk. Resumption granularity is
/// one completed, digest-checked PATCH request.
async fn patch_blob(
    State(s): State<Arc<Server>>,
    Path((id, hash)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let size = s.delivery_size(&id, Some(&hash))?;
    let bytes = read_body(body, size as usize).await?;
    let hop = s.authenticate(&method, &uri, &headers, &bytes).await?;
    let offset: u64 = header_str(&headers, "upload-offset")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| Error::new(Code::Schema, "Upload-Offset required"))?;
    let (size, have) = s.with_delivery(&id, &hop, |d| {
        Ok((
            Server::declared_size(d, &hash)?,
            d.partial.get(&hash).map_or(0, |p| p.len() as u64),
        ))
    })?;
    if offset != have {
        return Err(Error::new(Code::Conflict, format!("Upload-Offset {offset} != {have}")).into());
    }
    if bytes.len() as u64 > size - have {
        return Err(Error::new(Code::Size, "chunk exceeds the declared blob size").into());
    }
    let (stored, new_offset) = s.with_delivery(&id, &hop, |d| {
        let p = d.partial.entry(hash.clone()).or_default();
        if p.len() as u64 != offset {
            return Err(Error::new(Code::Conflict, "concurrent upload"));
        }
        p.extend_from_slice(&bytes);
        let len = p.len() as u64;
        if len == size {
            let data = d.partial.remove(&hash).unwrap_or_default();
            Ok((s.finish_blob(d, &hash, data)?, len))
        } else {
            Ok((None, len))
        }
    })?;
    s.store_blob(&hash, stored);
    Ok((
        StatusCode::NO_CONTENT,
        [("upload-offset", new_offset.to_string())],
    )
        .into_response())
}

async fn commit(
    State(s): State<Arc<Server>>,
    Path(id): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let (hop, _) = s
        .authenticated_body(&method, &uri, &headers, body, 1024)
        .await?;
    let layers = s.layers(&id, &hop).await?;
    let consents = s.consents(&id, &hop).await?;
    let resp = s.commit_delivery(&id, &hop, layers, &consents)?;
    Ok(json_response(StatusCode::OK, &resp))
}

// ---------------------------------------------------------------- multipart (fast path)

/// One outgoing multipart part: headers and body.
pub type PartRef<'a> = (Vec<(&'a str, &'a str)>, &'a [u8]);

/// Builds a `multipart/mixed` body.
pub fn multipart_build(boundary: &str, parts: &[PartRef<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (headers, body) in parts {
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        for (k, v) in headers {
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

type Part = (Vec<(String, String)>, Vec<u8>);

/// Splits a `multipart/mixed` body into (headers, body) parts.
pub fn multipart_parse(content_type: &str, body: &[u8]) -> Result<Vec<Part>> {
    let bad = |m: &str| Error::new(Code::Schema, format!("multipart: {m}"));
    let ct = content_type.to_ascii_lowercase();
    if !ct.starts_with("multipart/mixed") {
        return Err(bad("not multipart/mixed"));
    }
    let boundary = content_type
        .split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| k.eq_ignore_ascii_case("boundary"))
        .map(|(_, v)| v.trim_matches('"').to_string())
        .ok_or_else(|| bad("no boundary"))?;
    let delim = format!("\r\n--{boundary}").into_bytes();
    let first = format!("--{boundary}\r\n").into_bytes();
    let mut rest = body
        .strip_prefix(first.as_slice())
        .ok_or_else(|| bad("does not start with boundary"))?;
    let mut parts = Vec::new();
    loop {
        let end = find(rest, &delim).ok_or_else(|| bad("unterminated part"))?;
        let part = &rest[..end];
        let head_end = find(part, b"\r\n\r\n")
            .map(|i| (i, i + 4))
            .unwrap_or((0, 2));
        let head =
            std::str::from_utf8(&part[..head_end.0]).map_err(|_| bad("non-UTF-8 headers"))?;
        let headers = head
            .split("\r\n")
            .filter(|l| !l.is_empty())
            .map(|l| {
                l.split_once(':')
                    .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bad("malformed header"))?;
        parts.push((headers, part[head_end.1.min(part.len())..].to_vec()));
        rest = &rest[end + delim.len()..];
        if rest.starts_with(b"--") {
            return Ok(parts);
        }
        rest = rest
            .strip_prefix(b"\r\n")
            .ok_or_else(|| bad("bad delimiter"))?;
        if parts.len() > 8 {
            return Err(bad("too many parts"));
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------- TLS serving

/// rustls config: TLS 1.3 only, ALPN h2 and http/1.1.
// ring keeps the build free of cmake/aws-lc; rustls deprecates it only for
// lacking post-quantum key exchange, which the reference does not need.
#[allow(deprecated)]
pub fn tls_config(cert_chain: Vec<Vec<u8>>, key_pkcs8: Vec<u8>) -> rustls::ServerConfig {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let certs = cert_chain.into_iter().map(CertificateDer::from).collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8));
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .expect("valid certificate");
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg
}

/// Serves `app` over TLS on `listener` until the task is aborted.
pub async fn serve(listener: tokio::net::TcpListener, tls: rustls::ServerConfig, app: Router) {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    loop {
        let Ok((tcp, _)) = listener.accept().await else {
            continue;
        };
        let (acceptor, app) = (acceptor.clone(), app.clone());
        tokio::spawn(async move {
            let Ok(stream) = acceptor.accept(tcp).await else {
                return;
            };
            let svc = hyper_util::service::TowerToHyperService::new(app);
            let _ =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    // HTTP/2 defaults to 16 KiB; 01 §3.5 requires at least
                    // 16 KiB of headers (hybrid hop signatures). HTTP/1.1
                    // allows ~400 KiB by default.
                    .http2()
                    .max_header_list_size(64 * 1024)
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
        });
    }
}

/// 01 §8.2: every API response says which extensions this instance implements.
async fn add_supports(mut r: Response) -> Response {
    let exts = crate::model::SUPPORTED_EXTENSIONS;
    let v = if exts.is_empty() {
        "none".to_string()
    } else {
        exts.join(", ")
    };
    if let Ok(v) = header::HeaderValue::from_str(&v) {
        r.headers_mut().insert("omxp-supports", v);
    }
    r
}
