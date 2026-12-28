//! Server side of end-to-end encryption (13): user key records and their
//! labels, the key directory with its first-contact gate (§4.5), sealing
//! for its own users in server mode (§5.5), and the receiving rules at the
//! door and after decryption (§5.6).

use super::record::{Mode, Pin, Seen, UserKeys, Verdict, check, vrf_label, vrf_public};
use super::{E2EE, Outer, Rand, Wrap, XWingKey, unwrap_cek, wrap_cek};
use crate::authz::check_fresh;
use crate::client::Client;
use crate::keys::Purpose;
use crate::model::{Class, Envelope, Message, Policy, SealedEnvelope, domain_of};
use crate::server::{ApiError, Hop, Server};
use crate::{Code, Context, Error, Result, b64u, b64u_decode, msgsig, now, sha256_id};
use axum::Router;
use axum::body::Body;
use axum::extract::{Query, State as AxState};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// Header fields a hop signature may cover (01 §3.2), kept with a sealed
/// envelope so a device can re-verify it (13 §5.3).
const KEPT_HEADERS: [&str; 5] = [
    "signature",
    "signature-input",
    "content-digest",
    "content-type",
    "idempotency-key",
];

/// The exact create-delivery request: method, target URI, the header
/// fields of the hop signature and the body (13 §5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawRequest {
    pub(crate) fn new(
        endpoint: &str,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
    ) -> RawRequest {
        RawRequest {
            method: method.as_str().into(),
            target: format!(
                "{}{}",
                endpoint.trim_end_matches('/'),
                uri.path_and_query().map_or("", |p| p.as_str())
            ),
            headers: KEPT_HEADERS
                .iter()
                .filter_map(|n| {
                    let v = headers.get(*n)?.to_str().ok()?;
                    Some((n.to_string(), v.to_string()))
                })
                .collect(),
            body: body.to_vec(),
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn header_map(&self) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in &self.headers {
            if let (Ok(k), Ok(v)) = (HeaderName::try_from(k), HeaderValue::from_str(v)) {
                h.insert(k, v);
            }
        }
        h
    }

    /// The envelope bytes: the body, or the first part of a fast-path body.
    pub fn envelope_bytes(&self) -> Result<Vec<u8>> {
        let ct = self.header("content-type").unwrap_or("");
        if !ct.starts_with("multipart/") {
            return Ok(self.body.clone());
        }
        let parts = crate::server::multipart_parse(ct, &self.body)?;
        parts
            .into_iter()
            .next()
            .map(|p| p.1)
            .ok_or_else(|| Error::new(Code::Schema, "empty multipart body"))
    }
}

/// A sealed upload before commit.
#[derive(Clone)]
pub(crate) struct SealedUpload {
    pub(crate) kind: String,
    pub(crate) outer: Vec<u8>,
    pub(crate) sig: String,
    /// Server mode: inner bytes, `sealed-inner` signature, parsed message.
    pub(crate) inner: Option<(Vec<u8>, String, Message)>,
}

impl SealedUpload {
    pub(crate) fn stored(&self, raw: Option<RawRequest>) -> SealedStored {
        SealedStored {
            kind: self.kind.clone(),
            inner: self.inner.as_ref().map(|i| (i.0.clone(), i.1.clone())),
            raw: raw.expect("kept at create for sealed envelopes"),
        }
    }
}

/// What a server stores with a sealed message (13 §5.3).
#[derive(Debug, Clone)]
pub struct SealedStored {
    pub kind: String,
    /// Server mode: the decrypted inner message and its signature.
    pub inner: Option<(Vec<u8>, String)>,
    /// The signed create request with the wraps.
    pub raw: RawRequest,
}

/// One user's keys as the server holds them.
pub struct User {
    pub record: UserKeys,
    pub vrf_kid: String,
    pub vrf_proof: Vec<u8>,
    /// Private keys, server mode only.
    pub keys: Vec<XWingKey>,
    /// Every `kid` any of the user's records listed: a device-mode server
    /// accepts wraps to these (13 §5.6 rule 2).
    pub kids: BTreeSet<String>,
}

/// E2EE state of a server.
#[derive(Default)]
pub struct State {
    /// The domain's `vrf` key (kid, seed).
    pub vrf: Option<(String, [u8; 32])>,
    pub users: HashMap<String, User>,
    /// (user, correspondent) → the correspondent's epoch when accepted
    /// (`None`: not stated, the same as 1). 04 §1.1, keyed by address and
    /// epoch (01 §5.6.1).
    pub known: HashMap<(String, String), Option<u64>>,
    pub blocked: BTreeSet<(String, String)>,
    /// Address epochs this domain states (01 §5.6.1).
    pub epochs: HashMap<String, u64>,
    /// Users that require sealed mail from known e2ee authors (13 §10.6).
    pub require_sealed: BTreeSet<String>,
    /// Server-mode sender pins: (author, address) → pin (13 §4.6).
    pub pins: HashMap<(String, String), Pin>,
    /// The record each pin was last advanced with, for the grace period
    /// after its `expires` (13 §4.6).
    pub pinned: HashMap<(String, String), UserKeys>,
    /// MLS groups (hex group ID) each user is a member of (13 §5.6 rule 3).
    pub groups: BTreeSet<(String, String)>,
    /// Commit order of groups this domain is home for (13 §6.4).
    pub home: super::home::Home,
}

impl State {
    /// Known at exactly this epoch; absent is the same as 1 (01 §5.6.1).
    pub fn is_known(&self, user: &str, addr: &str, epoch: Option<u64>) -> bool {
        self.knows(user, addr)
            && self
                .known
                .get(&(user.into(), addr.into()))
                .is_some_and(|e| e.unwrap_or(1) == epoch.unwrap_or(1))
    }

    /// Known at some epoch: the door, where the envelope carries no epoch;
    /// the epoch follows at upload (13 §5.6 rule 3).
    fn knows(&self, user: &str, addr: &str) -> bool {
        !self.blocked.contains(&(user.into(), addr.into()))
            && self.known.contains_key(&(user.into(), addr.into()))
    }

    /// Door checks per recipient that need only the envelope (13 §5.6
    /// rules 2 to 4). `false` is `rejected` with reason `e2ee`.
    pub(crate) fn admits(&self, env: &Envelope, r: &str, author_e2ee: bool) -> bool {
        let Some(s) = &env.sealed else {
            // Rule 4: plaintext from a known author that could have sealed.
            return !(author_e2ee && self.require_sealed.contains(r) && self.knows(r, &env.from));
        };
        let Some(u) = self.users.get(r) else {
            return false;
        };
        match s.kind.as_str() {
            "hpke" => {
                let wraps = s.wraps.as_ref().and_then(|w| w.get(r));
                let usable = |w: &Wrap| {
                    if u.record.mode == Mode::Server {
                        u.keys.iter().any(|k| k.kid == w.kid)
                    } else {
                        u.kids.contains(&w.kid)
                    }
                };
                wraps.is_some_and(|ws| ws.iter().any(usable)) && self.knows(r, &env.from)
            }
            "mls-welcome" => self.knows(r, &env.from),
            // The group ID is in the outer object; checked at upload.
            _ => true,
        }
    }
}

impl Server {
    pub fn e2ee_on(&self) -> bool {
        self.policy().extensions.iter().flatten().any(|x| x == E2EE)
    }

    /// Sets the domain's `vrf` key; the policy must list it with `use:
    /// ["vrf"]` and `e2ee` in `extensions` (13 §4.1, §13).
    pub fn set_vrf_key(&self, kid: &str, seed: [u8; 32]) {
        self.state.lock().unwrap().e2ee.vrf = Some((kid.into(), seed));
    }

    pub fn set_epoch(&self, address: &str, epoch: u64) {
        let mut st = self.state.lock().unwrap();
        st.e2ee.epochs.insert(address.into(), epoch);
    }

    pub fn epoch_of(&self, address: &str) -> Option<u64> {
        self.state.lock().unwrap().e2ee.epochs.get(address).copied()
    }

    /// `user` counts `addr` (at `epoch`, `None`: any) as known (04 §1.1).
    pub fn accept_contact(&self, user: &str, addr: &str, epoch: Option<u64>) {
        let mut st = self.state.lock().unwrap();
        st.e2ee.known.insert((user.into(), addr.into()), epoch);
    }

    pub fn block(&self, user: &str, addr: &str) {
        let mut st = self.state.lock().unwrap();
        st.e2ee.blocked.insert((user.into(), addr.into()));
    }

    pub fn require_sealed(&self, user: &str) {
        let mut st = self.state.lock().unwrap();
        st.e2ee.require_sealed.insert(user.into());
    }

    /// A user's devices registered an MLS group (05 `MlsGroup/set`).
    pub fn join_group(&self, user: &str, group_id: &[u8]) {
        let mut st = self.state.lock().unwrap();
        st.e2ee.groups.insert((user.into(), crate::hex(group_id)));
    }

    pub fn user_keys(&self, address: &str) -> Option<UserKeys> {
        let st = self.state.lock().unwrap();
        st.e2ee.users.get(address).map(|u| u.record.clone())
    }

    /// The author confirmed that `address` now belongs to someone else at
    /// `epoch` (13 §4.6, higher epochs): the old epoch's pin and record are
    /// replaced by the confirmed epoch alone, so that epoch starts with
    /// trust on first use and any other epoch stays unconfirmed.
    /// Relationships stay keyed by epoch and are never carried over.
    pub fn confirm_new_owner(&self, author: &str, address: &str, epoch: u64, now: i64) {
        let mut st = self.state.lock().unwrap();
        let k = (author.to_string(), address.to_string());
        st.e2ee
            .pins
            .insert(k.clone(), Pin::confirmed_epoch(epoch, now));
        st.e2ee.pinned.remove(&k);
    }

    /// The pin this server holds as author `author` for `address`.
    pub fn pin(&self, author: &str, address: &str) -> Option<Pin> {
        let st = self.state.lock().unwrap();
        st.e2ee.pins.get(&(author.into(), address.into())).cloned()
    }

    /// Generates a server-mode key for `address` and publishes its record,
    /// signed with the domain's message keys (13 §4.2, §4.3).
    pub fn create_server_keys(&self, address: &str, now: i64) -> Result<UserKeys> {
        let k = XWingKey::generate(&format!("x{}", crate::hex(&crate::random_bytes::<4>())));
        let epoch = self.epoch_of(address).unwrap_or(1);
        let r = UserKeys::new(address, epoch, Mode::Server, now, 30 * 86_400, &[&k]);
        self.publish(r, vec![k])
    }

    /// Publishes a record made and account-signed by the user's devices
    /// (device mode): the server adds its signature and serves it, holding
    /// no private key (13 §4.2).
    pub fn publish_device_record(&self, r: UserKeys) -> Result<UserKeys> {
        if r.mode != Mode::Device {
            return Err(Error::new(Code::Schema, "not a device-mode record"));
        }
        self.publish(r, vec![])
    }

    fn publish(&self, mut r: UserKeys, keys: Vec<XWingKey>) -> Result<UserKeys> {
        if !self
            .state
            .lock()
            .unwrap()
            .mailboxes
            .contains_key(&r.address)
        {
            return Err(Error::new(Code::NotFound, "no such mailbox"));
        }
        r.sign_domain(&[&self.hop_key()]);
        r.verify(&self.policy(), now())?;
        let (kid, seed) = self
            .state
            .lock()
            .unwrap()
            .e2ee
            .vrf
            .clone()
            .ok_or_else(|| Error::new(Code::UnsupportedExtension, "no vrf key"))?;
        let (_, proof) = vrf_label(&seed, &r.address, r.epoch)?;
        let mut st = self.state.lock().unwrap();
        let old = st.e2ee.users.remove(&r.address);
        let mut kids: BTreeSet<String> = old.map(|u| u.kids).unwrap_or_default();
        kids.extend(r.keys.iter().map(|k| k.kid.clone()));
        st.e2ee.users.insert(
            r.address.clone(),
            User {
                record: r.clone(),
                vrf_kid: kid,
                vrf_proof: proof,
                keys,
                kids,
            },
        );
        Ok(r)
    }

    /// The log entry of the current record of `address` (13 §4.4).
    pub fn user_log_entry(&self, address: &str) -> Result<Value> {
        let st = self.state.lock().unwrap();
        let u = st
            .e2ee
            .users
            .get(address)
            .ok_or_else(|| Error::new(Code::NotFound, "no record"))?;
        let (kid, seed) = st.e2ee.vrf.clone().expect("set with the record");
        let (label, _) = vrf_label(&seed, address, u.record.epoch)?;
        Ok(u.record.log_entry(&kid, &label))
    }

    /// Sets the log proofs of the current record of `address`.
    pub fn set_user_proofs(&self, address: &str, proofs: Vec<crate::transparency::EntryProof>) {
        let mut st = self.state.lock().unwrap();
        if let Some(u) = st.e2ee.users.get_mut(address) {
            u.record.transparency = proofs;
        }
    }

    /// Stops serving keys for `address` (13 §4.7).
    pub fn delete_user_keys(&self, address: &str) {
        self.state.lock().unwrap().e2ee.users.remove(address);
    }

    /// Logs the current record of `address` in the discovery's log list
    /// (13 §4.4) and adds the proofs the logs already have. Returns how
    /// many proofs the record now carries; call again after the logs
    /// published a tree head.
    pub async fn log_user_keys(&self, address: &str) -> Result<usize> {
        let entry = self.user_log_entry(address)?;
        let list = self.discovery.log_list();
        let proofs =
            crate::log::log_entry(&self.discovery, &list, &entry, &[&self.hop_key()]).await;
        let n = proofs.len();
        if self.user_log_entry(address)? == entry {
            self.set_user_proofs(address, proofs);
        }
        Ok(n)
    }

    /// Who may deliver a sealed message: the author domain or its
    /// `operator` (13 §5.6 rule 1).
    // shortcut: delegates (01 §3.6) do not deliver sealed mail here; their
    // sealed-inner signatures are not supported either (msgsig::verify_domain).
    pub(crate) fn may_deliver_sealed(&self, author: &Policy, delivering: &str) -> Result<()> {
        if !self.e2ee_on() {
            return Err(Error::new(
                Code::UnsupportedExtension,
                "this server does not implement e2ee",
            ));
        }
        if delivering != author.domain && author.operator.as_deref() != Some(delivering) {
            return Err(Error::new(
                Code::Unauthorized,
                format!(
                    "{delivering} may not deliver sealed mail for {}",
                    author.domain
                ),
            ));
        }
        Ok(())
    }

    /// Upload of a sealed outer object (13 §5.6 rules 1, 3 and, in server
    /// mode, 5). Any failure fails the whole delivery.
    pub(crate) async fn accept_sealed(
        &self,
        id: &str,
        hop: &Hop,
        env: &Envelope,
        bytes: &[u8],
        sig: &str,
    ) -> Result<()> {
        let t = now();
        let s = env.sealed.as_ref().expect("sealed envelope");
        let outer = Outer::parse(bytes)?;
        if outer.sealed != s.kind || outer.from != env.from {
            return Err(Error::new(
                Code::Mismatch,
                "outer object differs from the envelope",
            ));
        }
        check_fresh(&outer.date, t)?;
        let author = domain_of(&outer.from).to_string();
        let entry = self.discovery.policy_entry(&author, None, t).await?;
        msgsig::verify_domain(Context::Sealed, bytes, sig, &entry.policy, Purpose::Current)?;
        if !env.blobs.is_empty() && s.kind != "hpke" {
            return Err(Error::new(
                Code::UndeclaredBlob,
                "MLS messages carry no blobs here",
            ));
        }
        let ok = self.with_delivery(id, hop, |d| Ok(d.ok.clone()))?;
        let mismatch = |m: &str| Error::new(Code::SealedMismatch, m.to_string());
        let keys = {
            let st = self.state.lock().unwrap();
            let group = super::home::group_id_of(&outer)
                .ok()
                .map(|g| crate::hex(&g));
            for r in &ok {
                // Rule 3 with the outer epoch.
                // shortcut: checked per delivery at upload, not as a
                // per-recipient `rejected` at create (the epoch and group ID
                // are only in the outer object); MLS deliveries skip the
                // `unknownSender` limits and `deferred`.
                let fine = match s.kind.as_str() {
                    "mls" => group
                        .as_ref()
                        .is_some_and(|g| st.e2ee.groups.contains(&(r.clone(), g.clone()))),
                    _ => st.e2ee.is_known(r, &outer.from, outer.from_epoch),
                };
                if !fine {
                    return Err(mismatch(&format!(
                        "{r} does not accept this sealed message"
                    )));
                }
            }
            let keys: Vec<(String, Vec<XWingKey>)> = ok
                .iter()
                .filter_map(|r| {
                    let u = st.e2ee.users.get(r)?;
                    (u.record.mode == Mode::Server && s.kind == "hpke")
                        .then(|| (r.clone(), u.keys.clone()))
                })
                .collect();
            keys
        };
        // Rule 5 in server mode, before the commit answer (01 §4.5).
        let mut inner = None;
        let mut cek: Option<[u8; 32]> = None;
        for (r, held) in &keys {
            let wraps = s
                .wraps
                .as_ref()
                .and_then(|w| w.get(r))
                .cloned()
                .unwrap_or_default();
            let k = open_wraps(&wraps, held, &env.message, r)?;
            if cek.is_some_and(|c| c != k) {
                return Err(mismatch("recipients got different content keys"));
            }
            cek = Some(k);
        }
        if let Some(cek) = cek {
            let (isig, ibytes) = super::open(&outer, &cek)?;
            let msg = super::verify_inner(
                &outer,
                &isig,
                &ibytes,
                &entry.policy,
                &env.blobs,
                Purpose::Current,
            )?;
            inner = Some((ibytes, isig, msg));
        }
        let up = SealedUpload {
            kind: s.kind.clone(),
            outer: bytes.to_vec(),
            sig: sig.into(),
            inner,
        };
        self.with_delivery(id, hop, |d| match &d.sealed {
            Some(old) if old.outer == bytes => Ok(()),
            Some(_) => Err(Error::new(
                Code::Conflict,
                "a different message was already uploaded",
            )),
            None => {
                d.sealed = Some(up);
                d.log_confirmed = entry.log_confirmed;
                Ok(())
            }
        })
    }

    /// The key directory as asking domain (13 §4.5): the record of `addr`
    /// for `author`, checked (§4.3, §4.4).
    pub async fn fetch_keys(&self, author: &str, addr: &str, t: i64) -> Result<Fetched> {
        let domain = domain_of(addr);
        if domain == self.domain {
            // Own users come from the own store (13 §5.5 rule 2).
            return Ok(match self.user_keys(addr) {
                Some(r) => {
                    let c = !r.transparency.is_empty();
                    Fetched::Record(r, c)
                }
                None => Fetched::NoKeys,
            });
        }
        let entry = self.discovery.policy_entry(domain, None, t).await?;
        if !entry.policy.extensions.iter().flatten().any(|x| x == E2EE) {
            return Ok(Fetched::Dropped);
        }
        let mut url = format!(
            "{}/keys?address={}&for={}",
            entry.policy.endpoint.trim_end_matches('/'),
            pct(addr),
            pct(author)
        );
        if let Some(e) = self.epoch_of(author) {
            url.push_str(&format!("&forEpoch={e}"));
        }
        let key = self.hop_key();
        let client = Client::new(key.clone(), self.discovery.clone());
        let raw = client
            .send_signed(reqwest::Method::GET, &url, vec![], &[], &key, now())
            .await?;
        if raw.status == 404 {
            return Ok(Fetched::NoKeys);
        }
        let v = raw.ok()?.json();
        let r = UserKeys::parse(&v["record"])?;
        if r.address != addr {
            return Err(Error::new(Code::Mismatch, "record for another address"));
        }
        r.verify(&entry.policy, t)?;
        let kid = v["vrfKid"].as_str().unwrap_or_default();
        let proof = b64u_decode(v["vrf"].as_str().unwrap_or_default())?;
        let confirmed = entry.log_confirmed
            && r.log_confirmed(&entry.policy, kid, &proof, &self.discovery.log_list(), t)?;
        Ok(Fetched::Record(r, confirmed))
    }

    /// The sender's decision for each recipient (13 §5.5 rules 1 to 3):
    /// the record to seal to, or nothing (plaintext). Any unconfirmed key
    /// change stops the whole message with `key-change`.
    pub(crate) async fn seal_plan(
        &self,
        author: &str,
        rcpts: &[String],
        t: i64,
    ) -> Result<BTreeMap<String, UserKeys>> {
        let mut plan = BTreeMap::new();
        for r in rcpts {
            let fetched = self.fetch_keys(author, r, t).await?;
            let seen = match &fetched {
                Fetched::Record(rec, c) => Seen::Record(rec, *c),
                Fetched::NoKeys => Seen::NoKeys,
                Fetched::Dropped => Seen::Dropped,
            };
            match check(self.pin(author, r).as_ref(), seen, t) {
                Verdict::Seal { pin, .. } => {
                    let Fetched::Record(rec, _) = fetched else {
                        unreachable!("Seal comes only from a record")
                    };
                    if let Some(p) = pin {
                        let mut st = self.state.lock().unwrap();
                        let k = (author.to_string(), r.clone());
                        st.e2ee.pins.insert(k.clone(), p);
                        st.e2ee.pinned.insert(k, rec.clone());
                    }
                    plan.insert(r.clone(), rec);
                }
                Verdict::Grace => {
                    // shortcut: the "keys not confirmed for a while" notice
                    // is left to clients; the server seals to the pinned record.
                    let st = self.state.lock().unwrap();
                    let Some(rec) = st.e2ee.pinned.get(&(author.to_string(), r.clone())) else {
                        return Err(Error::new(
                            Code::KeyChange,
                            format!("{r}: no pinned record"),
                        ));
                    };
                    plan.insert(r.clone(), rec.clone());
                }
                Verdict::Plain => {}
                Verdict::Unconfirmed(why) => {
                    return Err(Error::new(Code::KeyChange, format!("{r}: {why}")));
                }
            }
        }
        Ok(plan)
    }

    /// Seals `m` (with `blobs`) for the recipients in `plan` and delivers
    /// one delivery per domain (13 §5.5 rules 4 to 7). Returns the outer ID
    /// and the deliveries.
    pub(crate) async fn send_sealed(
        &self,
        m: &Message,
        blobs: &[Vec<u8>],
        plan: &BTreeMap<String, UserKeys>,
    ) -> Result<(String, Vec<crate::client::Delivered>)> {
        if m.forwarded.is_some() {
            // shortcut: sealed forwarding (13 §10.3) is not implemented.
            return Err(Error::new(
                Code::UnsupportedExtension,
                "sealed forwarding of wrapped originals is not implemented",
            ));
        }
        let key = self.hop_key();
        let (inner, enc_blobs) = seal_blobs(m, blobs)?;
        let inner_bytes = inner.to_bytes();
        let isig = msgsig::sign_in(
            Context::SealedInner,
            &super::inner_payload(&inner.from.address, &sha256_id(&inner_bytes)),
            &[&key],
        );
        let (outer, cek) = super::seal(
            &inner_bytes,
            &isig,
            &inner.from.address,
            inner.from.epoch,
            &inner.date,
            &mut Rand::Os,
        );
        let outer_bytes = outer.to_bytes();
        let outer_id = sha256_id(&outer_bytes);
        let osig = msgsig::sign_in(Context::Sealed, &outer_bytes, &[&key]);
        let mut by: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for r in plan.keys() {
            by.entry(domain_of(r)).or_default().push(r.clone());
        }
        let client = Client::new(key, self.discovery.clone());
        let mut out = Vec::new();
        for rcpt in by.values() {
            let mut wraps = BTreeMap::new();
            let mut epochs = BTreeMap::new();
            for r in rcpt {
                let k = plan[r].first_key();
                let w = wrap_cek(
                    &k.kid,
                    &b64u_decode(&k.pub_)?,
                    &cek,
                    &outer_id,
                    r,
                    &mut Rand::Os,
                )?;
                wraps.insert(r.clone(), vec![w]);
                epochs.insert(r.clone(), plan[r].epoch);
            }
            let sealed = SealedEnvelope {
                kind: "hpke".into(),
                wraps: Some(wraps),
            };
            let d = client
                .deliver_sealed(&outer_bytes, &osig, rcpt, &enc_blobs, sealed, &epochs)
                .await?;
            out.push(d);
        }
        Ok((outer_id, out))
    }
}

/// What the key directory gave.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)] // rare, short-lived value
pub enum Fetched {
    /// A verified record and whether it is log-confirmed.
    Record(UserKeys, bool),
    /// `404` `no-keys`.
    NoKeys,
    /// The domain's policy no longer lists `e2ee`.
    Dropped,
}

/// Opens the wrap among `wraps` whose `kid` one of `keys` holds.
pub fn open_wraps(
    wraps: &[Wrap],
    keys: &[XWingKey],
    message: &str,
    rcpt: &str,
) -> Result<[u8; 32]> {
    let w = wraps
        .iter()
        .find_map(|w| keys.iter().find(|k| k.kid == w.kid).map(|k| (w, k)));
    let (w, k) = w.ok_or_else(|| {
        Error::new(
            Code::SealedMismatch,
            format!("no wrap for a held key of {rcpt}"),
        )
    })?;
    unwrap_cek(k, w, message, rcpt)
}

/// Encrypts every blob of `m` (13 §5.4) and returns the inner message
/// (attachments and blob body parts with `key`, pointing at the encrypted
/// blobs) and the encrypted blobs.
pub fn seal_blobs(m: &Message, blobs: &[Vec<u8>]) -> Result<(Message, Vec<Vec<u8>>)> {
    let mut inner = m.clone();
    let mut map = HashMap::new();
    let mut enc = Vec::new();
    for b in blobs {
        let s = super::seal_blob(b, &mut Rand::Os);
        map.insert(
            sha256_id(b),
            (sha256_id(&s.bytes), s.bytes.len() as u64, s.key),
        );
        enc.push(s.bytes);
    }
    let get = |id: &str| {
        map.get(id)
            .cloned()
            .ok_or_else(|| Error::new(Code::UndeclaredBlob, format!("{id} not given")))
    };
    for a in inner.attachments.iter_mut().flatten() {
        let (id, size, key) = get(&a.blob)?;
        (a.blob, a.size, a.key) = (id, size, Some(key));
    }
    for p in &mut inner.body {
        if let Some(b) = &p.blob {
            let (id, _, key) = get(b)?;
            (p.blob, p.key) = (Some(id), Some(key));
        }
    }
    Ok((inner, enc))
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

// ------------------------------------------------------------ routes

type ApiResult = std::result::Result<Response, ApiError>;

pub(crate) fn routes() -> Router<Arc<Server>> {
    Router::new()
        .route("/keys", axum::routing::get(get_keys))
        .route("/mls/commits", axum::routing::post(post_commit))
        .route("/mls/commits/fetch", axum::routing::post(fetch_commit))
}

/// `GET /keys` (13 §4.5): the record only through the first-contact gate.
// shortcut: no timing equalization or per-`for` rate limits (SHOULD).
async fn get_keys(
    AxState(s): AxState<Arc<Server>>,
    Query(q): Query<HashMap<String, String>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let (hop, _) = s
        .authenticated_body(&method, &uri, &headers, body, 0)
        .await?;
    let no_keys =
        || -> ApiResult { Err(Error::new(Code::NoKeys, "no keys for this address").into()) };
    let (Some(addr), Some(for_)) = (q.get("address"), q.get("for")) else {
        return Err(Error::new(Code::Schema, "address and for are required").into());
    };
    let for_epoch = match q.get("forEpoch") {
        Some(e) => Some(
            e.parse::<u64>()
                .map_err(|_| Error::new(Code::Schema, "forEpoch"))?,
        ),
        None => None,
    };
    // Gate 1: the hop signer speaks for `for`.
    let for_domain = domain_of(for_);
    if hop.domain != for_domain {
        let p = s.discovery.policy_for(for_domain, None, now()).await;
        if p.ok().and_then(|p| p.operator.clone()).as_deref() != Some(hop.domain.as_str()) {
            return no_keys();
        }
    }
    let st = s.state.lock().unwrap();
    let Some(u) = st.e2ee.users.get(addr) else {
        return no_keys();
    };
    if !st.e2ee.is_known(addr, for_, for_epoch) {
        return no_keys();
    }
    let v = json!({
        "record": u.record,
        "vrfKid": u.vrf_kid,
        "vrf": b64u(&u.vrf_proof),
    });
    Ok((
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        v.to_string(),
    )
        .into_response())
}

/// `POST /mls/commits` (13 §6.4), hop-signed.
async fn post_commit(
    AxState(s): AxState<Arc<Server>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let (_, bytes) = s
        .authenticated_body(&method, &uri, &headers, body, crate::MAX_MESSAGE_SIZE)
        .await?;
    let req = crate::model::parse_value(&bytes, crate::MAX_MESSAGE_SIZE)?;
    let at = crate::format_time(now());
    let r = s
        .state
        .lock()
        .unwrap()
        .e2ee
        .home
        .submit(&req, &s.receipt_key, &at);
    match r {
        Ok(acc) => Ok(json_ok(&acc)),
        Err(super::home::Refused(e, acc)) => {
            Err(ApiError(e, acc.map(|a| json!({ "acceptance": a }))))
        }
    }
}

/// `POST /mls/commits/fetch` (13 §6.4), hop-signed.
async fn fetch_commit(
    AxState(s): AxState<Arc<Server>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let (_, bytes) = s
        .authenticated_body(&method, &uri, &headers, body, 64 * 1024)
        .await?;
    let req = crate::model::parse_value(&bytes, 64 * 1024)?;
    let (acc, commit) = s.state.lock().unwrap().e2ee.home.fetch(&req)?;
    Ok(json_ok(
        &json!({ "acceptance": acc, "commit": b64u(&commit) }),
    ))
}

fn json_ok(v: &serde_json::Value) -> Response {
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        v.to_string(),
    )
        .into_response()
}

/// The policy key entry for a `vrf` seed (13 §4.1).
pub fn vrf_policy_key(kid: &str, seed: &[u8; 32]) -> crate::model::Key {
    crate::model::Key {
        kid: kid.into(),
        alg: crate::model::Alg::Ed25519,
        pub_: b64u(&vrf_public(seed)),
        use_: vec![crate::model::KeyUse::Vrf],
        endorsement: None,
        valid_from: None,
        valid_until: None,
        compromised_since: None,
    }
}

/// Whether a message must not be sealed (13 §5.5 rule 1).
pub fn never_sealed(m: &Message) -> bool {
    m.class == Class::Verification
}
