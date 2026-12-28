//! Later status (01 §4.6): the route `POST <endpoint>/receipts`, the queue of
//! outgoing status updates, and the server side of read receipts
//! (01 §4.6.1) and mutual read receipts (01 §4.6.2) for the server's users.
//! `read_receipt` holds the rules; this module wires them to messages,
//! signed statements, settings, HTTP and the `Store`.
//!
//! Time: every operation takes `now` for scheduling and windows, so tests
//! drive it with `Server::tick(now)`; hop signatures always use the real
//! clock. `Server::spawn_status_task` runs `tick` in the background.

use crate::client::{Client, Delivered, Outgoing};
use crate::discovery::Route;
use crate::error::backoff;
use crate::keys::{KeyPair, Purpose};
use crate::model::{
    Class, ConsentState, Message, ReadConsent, Receipt, ReceiptStatus, domain_of, typed,
};
use crate::read_receipt::{
    ANSWER_AFTER_DATE, Inbox, Mutual, Outbox, ReadState, sign_consent, verify_consent,
};
use crate::receipt::verify_receipt;
use crate::server::{ApiResult, Server};
use crate::store::Store;
use crate::{Code, Error, Result, msgsig, sha256_id};
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// Limits of a `POST .../receipts` body (01 §4.6 Size): bytes, receipts and
/// statements in `readConsents`. Larger bodies get `too-large`; this server
/// splits what it sends to stay within them.
pub const MAX_BODY: usize = 1024 * 1024;
pub const MAX_BODY_RECEIPTS: usize = 200;
pub const MAX_BODY_CONSENTS: usize = 40;
/// Serialized size of the receipts and statements this server puts in one
/// body: half the limit leaves room for a peer with a smaller one.
pub const MAX_BUNDLE: usize = MAX_BODY / 2;
/// Distinct `by` domains in one body (01 §4.6 Size): each costs a policy
/// fetch. This server sends receipts of its own domain only.
pub const MAX_BODY_DOMAINS: usize = 8;
/// Senders give up 5 days after the first attempt (01 §4.7).
const RETRY_WINDOW: i64 = 5 * 86_400;

/// A recipient's settings (01 §4.6.1 rule 5, 05 §2.3 `ReadReceiptSettings`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadSettings {
    /// `mode: decline`: every request ends in `declined`.
    pub decline_all: bool,
    /// Addresses or domains whose requests always end in `declined`.
    pub decline: Vec<String>,
    /// Automatic agreement: addresses or domains answered `displayed` on
    /// first display, each with the time it was added; it applies only to
    /// requests delivered after that time and never issues `on`.
    pub agree: Vec<(String, i64)>,
}

fn matches(entry: &str, author: &str) -> bool {
    entry == author || entry == domain_of(author)
}

/// One pending `POST .../receipts` to `domain`.
#[derive(Clone, Serialize, Deserialize)]
struct Item {
    domain: String,
    receipts: Vec<Value>,
    consents: Vec<Value>,
    first: i64,
    next: i64,
    attempts: u32,
}

/// A message a user sent or got in a thread with read receipts: needed to
/// check answers to it and to sign statements for its thread.
#[derive(Clone, Serialize, Deserialize)]
struct Kept {
    bytes: String,
    date: i64,
    users: BTreeSet<String>,
}

/// Store keys.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum K {
    Inbox(String),
    Outbox(String),
    Mutual(String, String),
    Msg(String),
    Stmts(String),
    Settings(String),
    ServerDeclines,
    Queue(u64),
}

/// The read-receipt and status-update state of one server.
pub(crate) struct Book {
    store: Store,
    /// Requests to each user (recipient side).
    inbox: HashMap<String, Inbox>,
    /// Requests and relayed deliveries of each user (author side).
    outbox: HashMap<String, Outbox>,
    /// Each user's view of each thread.
    mutual: HashMap<(String, String), Mutual>,
    /// Users with a view of each thread (index into `mutual`).
    threads: HashMap<String, BTreeSet<String>>,
    msgs: HashMap<String, Kept>,
    /// Verified statements by thread, one per (round, participant, state).
    stmts: HashMap<String, Vec<Value>>,
    settings: HashMap<String, ReadSettings>,
    server_declines: bool,
    queue: BTreeMap<u64, Item>,
    dirty: BTreeSet<K>,
}

impl Default for Book {
    fn default() -> Self {
        Book {
            store: Store::memory(),
            inbox: HashMap::new(),
            outbox: HashMap::new(),
            mutual: HashMap::new(),
            threads: HashMap::new(),
            msgs: HashMap::new(),
            stmts: HashMap::new(),
            settings: HashMap::new(),
            server_declines: false,
            queue: BTreeMap::new(),
            dirty: BTreeSet::new(),
        }
    }
}

fn bad_store(e: serde_json::Error) -> Error {
    Error::new(Code::Http, format!("store: {e}"))
}

fn to_json<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("serializable")
}

fn stmt_key(v: &Value) -> (&Value, &Value, &Value) {
    (&v["round"], &v["participant"], &v["state"])
}

/// Distinct domains of `addresses`, without `except`.
fn domains<'a>(addresses: impl IntoIterator<Item = &'a String>, except: &str) -> BTreeSet<String> {
    addresses
        .into_iter()
        .filter(|a| *a != except)
        .map(|a| domain_of(a).to_string())
        .collect()
}

impl Book {
    pub(crate) fn load(store: Store) -> Result<Book> {
        let mut b = Book::default();
        for (k, v) in store.all()? {
            let k: K = serde_json::from_str(&k).map_err(bad_store)?;
            let e = bad_store;
            match k {
                K::Inbox(u) => {
                    b.inbox.insert(u, serde_json::from_str(&v).map_err(e)?);
                }
                K::Outbox(u) => {
                    b.outbox.insert(u, serde_json::from_str(&v).map_err(e)?);
                }
                K::Mutual(u, t) => {
                    b.threads.entry(t.clone()).or_default().insert(u.clone());
                    b.mutual
                        .insert((u, t), serde_json::from_str(&v).map_err(e)?);
                }
                K::Msg(id) => {
                    b.msgs.insert(id, serde_json::from_str(&v).map_err(e)?);
                }
                K::Stmts(t) => {
                    b.stmts.insert(t, serde_json::from_str(&v).map_err(e)?);
                }
                K::Settings(u) => {
                    b.settings.insert(u, serde_json::from_str(&v).map_err(e)?);
                }
                K::ServerDeclines => b.server_declines = serde_json::from_str(&v).map_err(e)?,
                K::Queue(n) => {
                    b.queue.insert(n, serde_json::from_str(&v).map_err(e)?);
                }
            }
        }
        b.store = store;
        Ok(b)
    }

    /// Writes every changed entry in one transaction; after a failed write
    /// they stay marked and go with the next save.
    pub(crate) fn save(&mut self) -> Result<()> {
        if self.dirty.is_empty() {
            return Ok(());
        }
        let changes = self
            .dirty
            .iter()
            .map(|k| {
                let v = match &k {
                    K::Inbox(u) => self.inbox.get(u).map(to_json),
                    K::Outbox(u) => self.outbox.get(u).map(to_json),
                    K::Mutual(u, t) => self.mutual.get(&(u.clone(), t.clone())).map(to_json),
                    K::Msg(id) => self.msgs.get(id).map(to_json),
                    K::Stmts(t) => self.stmts.get(t).map(to_json),
                    K::Settings(u) => self.settings.get(u).map(to_json),
                    K::ServerDeclines => Some(to_json(&self.server_declines)),
                    K::Queue(n) => self.queue.get(n).map(to_json),
                };
                (to_json(k), v)
            })
            .collect();
        self.store.write(changes)?;
        self.dirty.clear();
        Ok(())
    }

    /// `user`'s view of `thread`, created if missing.
    fn view(&mut self, user: &str, thread: &str) -> &mut Mutual {
        self.threads
            .entry(thread.into())
            .or_default()
            .insert(user.into());
        self.mutual
            .entry((user.into(), thread.into()))
            .or_insert_with(|| Mutual::new(thread, user))
    }

    fn keep(&mut self, user: &str, id: &str, bytes: &[u8], m: &Message) {
        let k = self.msgs.entry(id.into()).or_insert_with(|| Kept {
            bytes: String::from_utf8_lossy(bytes).into_owned(),
            date: crate::parse_time(&m.date).unwrap_or(i64::MAX),
            users: BTreeSet::new(),
        });
        k.users.insert(user.into());
        self.dirty.insert(K::Msg(id.into()));
    }

    /// The message `id` as `user` holds it.
    pub(crate) fn message(&self, user: &str, id: &str) -> Option<Message> {
        let k = self.msgs.get(id).filter(|k| k.users.contains(user))?;
        Message::parse(k.bytes.as_bytes()).ok()
    }

    fn add_stmt(&mut self, v: &Value) {
        let thread = v["thread"].as_str().unwrap_or_default().to_string();
        let list = self.stmts.entry(thread.clone()).or_default();
        if !list.iter().any(|s| stmt_key(s) == stmt_key(v)) {
            list.push(v.clone());
            self.dirty.insert(K::Stmts(thread));
        }
    }

    fn enqueue(&mut self, domain: String, receipts: Vec<Value>, consents: Vec<Value>, now: i64) {
        let n = self.queue.keys().next_back().map_or(0, |n| n + 1);
        self.queue.insert(
            n,
            Item {
                domain,
                receipts,
                consents,
                first: now,
                next: now,
                attempts: 0,
            },
        );
        self.dirty.insert(K::Queue(n));
    }

    fn declines(&self, user: &str, author: &str) -> bool {
        let s = self.settings.get(user);
        self.server_declines
            || s.is_some_and(|s| s.decline_all || s.decline.iter().any(|e| matches(e, author)))
    }

    /// Queues `user`'s answer `r` to whoever gets it: the author, or the
    /// audience of a mutual request with the user's `on` for its round.
    fn dispatch(
        &mut self,
        user: &str,
        r: &Receipt,
        mut consents: Vec<Value>,
        now: i64,
        key: &KeyPair,
    ) -> Result<()> {
        let inbox = self.inbox.get(user).expect("answer comes from the inbox");
        let to = inbox.answer_to(&r.message, user).to_vec();
        if let Some(round) = inbox.mutual_round(&r.message, user).map(String::from) {
            let m = self
                .message(user, &r.message)
                .ok_or_else(|| Error::new(Code::NotFound, "message of a mutual request"))?;
            let on = sign_consent(&m.thread, &round, user, ConsentState::On, key)?;
            self.add_stmt(&on);
            if !consents.iter().any(|c| stmt_key(c) == stmt_key(&on)) {
                consents.push(on);
            }
        }
        let rv = serde_json::to_value(r).expect("serializable");
        for d in domains(&to, user) {
            self.enqueue(d, vec![rv.clone()], consents.clone(), now);
        }
        self.dirty.insert(K::Inbox(user.into()));
        Ok(())
    }

    /// Commit of message `m` with ID `id` for `rcpt` at `t` (a `delivered`
    /// receipt without `duplicateOf`): opens its request or mutual request
    /// and takes its verified statements.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn delivered(
        &mut self,
        id: &str,
        bytes: &[u8],
        m: &Message,
        rcpt: &str,
        t: i64,
        consents: &[(ReadConsent, Value)],
        random: u64,
    ) {
        let requested = m.read_receipt.is_some();
        let key = (rcpt.to_string(), m.thread.clone());
        let thread = m.class == Class::Personal
            && m.actor.is_none()
            && (requested || self.mutual.contains_key(&key));
        if thread || requested {
            self.keep(rcpt, id, bytes, m);
        }
        // A setting that declines the author also declines mutual answers
        // to them: the request falls back to one-way and ends in `declined`.
        let declines = self.declines(rcpt, &m.from.address);
        if thread {
            self.view(rcpt, &m.thread);
        }
        let inbox = self.inbox.entry(rcpt.into()).or_default();
        self.dirty.insert(K::Inbox(rcpt.into()));
        let mut opened = false;
        if thread {
            let view = self.mutual.get_mut(&key).expect("created above");
            view.on_message(id, m);
            let was_ended = view.ended();
            for (c, _) in consents {
                let _ = view.on_consent(c);
            }
            if !was_ended && view.ended() {
                inbox.end_round(view.round().expect("ended round"));
            }
            opened = !declines && inbox.open_mutual(id, rcpt, m, t, random, view);
            self.dirty.insert(K::Mutual(key.0, key.1));
            for (_, v) in consents {
                self.add_stmt(v);
            }
        }
        if !opened && requested {
            let inbox = self.inbox.get_mut(rcpt).expect("created above");
            inbox.on_delivered(id, rcpt, &m.from.address, t, random);
        }
    }

    /// A sealed delivery to `rcpt` (13 §10.2): one `declined` drawn now.
    pub(crate) fn sealed_delivered(
        &mut self,
        id: &str,
        rcpt: &str,
        author: &str,
        t: i64,
        random: u64,
    ) {
        self.inbox
            .entry(rcpt.into())
            .or_default()
            .on_sealed(id, rcpt, author, t, random);
        self.dirty.insert(K::Inbox(rcpt.into()));
    }

    /// Statements the author's server puts into `m` (01 §4.6.2,
    /// Distribution): the counting ones of the author's current round for
    /// the addresses `m` names, and for a request in a running round the
    /// author's own `on`. `None` for a request that starts a round.
    fn consents_for(&mut self, m: &Message, key: &KeyPair) -> Result<Option<Vec<Value>>> {
        let from = &m.from.address;
        let Some(view) = self.mutual.get(&(from.clone(), m.thread.clone())) else {
            return Ok(None);
        };
        let round = if m.read_receipt.is_some() {
            view.asking()
        } else {
            view.round()
        };
        let Some(round) = round.map(String::from) else {
            return Ok(None);
        };
        let members = view.members();
        let named = m.named();
        let mut out: Vec<Value> = self
            .stmts
            .get(&m.thread)
            .into_iter()
            .flatten()
            .filter(|v| v["round"] == round.as_str())
            .filter(|v| {
                let p = v["participant"].as_str().unwrap_or_default();
                named.contains(p) && members.contains(p)
            })
            .cloned()
            .collect();
        if m.read_receipt.is_some() {
            let on = sign_consent(&m.thread, &round, from, ConsentState::On, key)?;
            if !out.iter().any(|c| stmt_key(c) == stmt_key(&on)) {
                out.push(on.clone());
            }
            self.add_stmt(&on);
        }
        Ok((!out.is_empty()).then_some(out))
    }

    /// The user's own message `m` with ID `id`, before delivery.
    fn sent(&mut self, id: &str, bytes: &[u8], m: &Message) {
        let from = m.from.address.clone();
        let key = (from.clone(), m.thread.clone());
        let thread = m.class == Class::Personal
            && m.actor.is_none()
            && (m.read_receipt.is_some() || self.mutual.contains_key(&key));
        if !thread {
            return;
        }
        self.keep(&from, id, bytes, m);
        let view = self.view(&from, &m.thread);
        view.on_message(id, m);
        for v in m.read_consents.iter().flatten() {
            if let Ok(c) = typed::<ReadConsent>(v.clone()) {
                let _ = view.on_consent(&c);
            }
        }
        self.dirty.insert(K::Mutual(key.0, key.1));
    }

    /// Verified commit receipts of the user's own message `m`.
    fn commit_receipts(&mut self, m: &Message, receipts: &[Receipt]) -> Result<()> {
        let from = &m.from.address;
        let out = self.outbox.entry(from.clone()).or_default();
        for r in receipts {
            if m.read_receipt.is_some() {
                out.on_delivered(r)?;
            }
            out.on_relayed(r)?;
        }
        self.dirty.insert(K::Outbox(from.clone()));
        Ok(())
    }

    /// The owner agrees by hand (01 §4.6.1 rule 5, 05 §2.3).
    fn agree(&mut self, user: &str, id: &str, now: i64, key: &KeyPair) -> Result<Receipt> {
        let closed = || Error::new(Code::NotFound, "requestClosed");
        let m = self.message(user, id).ok_or_else(closed)?;
        if self.declines(user, &m.from.address)
            || !self
                .inbox
                .get(user)
                .is_some_and(|i| i.can_agree(id, user, now))
        {
            return Err(closed());
        }
        let mut consents = vec![];
        let vk = (user.to_string(), m.thread.clone());
        if let Some(view) = self.mutual.get_mut(&vk) {
            let left = view.asking().map(String::from);
            let parts = view.participant_list();
            if let Some(round) = view.agree(id) {
                consents.push(sign_consent(
                    &m.thread,
                    &round,
                    user,
                    ConsentState::On,
                    key,
                )?);
                if let Some(old) = left.filter(|o| *o != round) {
                    // A lone round never blocks: leave it with an `off`, at once.
                    let off = sign_consent(&m.thread, &old, user, ConsentState::Off, key)?;
                    for d in domains(&parts, user) {
                        self.enqueue(d, vec![], vec![off.clone()], now);
                    }
                    self.add_stmt(&off);
                }
            }
            self.dirty.insert(K::Mutual(vk.0, vk.1));
        }
        for c in &consents {
            self.add_stmt(c);
        }
        let inbox = self.inbox.get_mut(user).expect("checked");
        let r = inbox.agree(id, user, now, key)?;
        self.dispatch(user, &r, consents, now, key)?;
        Ok(r)
    }

    /// A client of `user` first displays message `id` at `now`.
    fn display(
        &mut self,
        user: &str,
        id: &str,
        now: i64,
        key: &KeyPair,
    ) -> Result<Option<Receipt>> {
        if self
            .message(user, id)
            .is_some_and(|m| self.declines(user, &m.from.address))
        {
            return Ok(None);
        }
        let Some(inbox) = self.inbox.get_mut(user) else {
            return Ok(None);
        };
        if let Some(r) = inbox.display(id, user, now, key)? {
            self.dispatch(user, &r, vec![], now, key)?;
            return Ok(Some(r));
        }
        let (Some(d), Some(m)) = (inbox.delivered_at(id, user), self.message(user, id)) else {
            return Ok(None);
        };
        let author = &m.from.address;
        let auto = self.settings.get(user).is_some_and(|s| {
            s.agree
                .iter()
                .any(|(e, since)| matches(e, author) && *since <= d)
        });
        let auto = auto && !self.declines(user, author);
        let inbox = self.inbox.get_mut(user).expect("present");
        if !auto || !inbox.can_agree(id, user, now) {
            return Ok(None);
        }
        // Automatic agreement answers the one request and issues no `on`.
        let r = inbox.agree(id, user, now, key)?;
        self.dispatch(user, &r, vec![], now, key)?;
        Ok(Some(r))
    }

    /// The owner ends mutual read receipts in `thread` (01 §4.6.2, Ending).
    fn end(&mut self, user: &str, thread: &str, now: i64, key: &KeyPair) -> Result<()> {
        let vk = (user.to_string(), thread.to_string());
        let view = self
            .mutual
            .get_mut(&vk)
            .filter(|v| !v.ended() && v.members().contains(user))
            .ok_or_else(|| Error::new(Code::NotFound, "notMember"))?;
        let round = view.round().expect("member of a round").to_string();
        let others: Vec<String> = view.members().into_iter().map(String::from).collect();
        let off = sign_consent(thread, &round, user, ConsentState::Off, key)?;
        let _ = view.on_consent(&typed::<ReadConsent>(off.clone())?);
        self.dirty.insert(K::Mutual(vk.0, vk.1));
        self.inbox.entry(user.into()).or_default().end_round(&round);
        self.dirty.insert(K::Inbox(user.into()));
        self.add_stmt(&off);
        for d in domains(&others, user) {
            self.enqueue(d, vec![], vec![off.clone()], now);
        }
        Ok(())
    }

    /// Takes the body of an accepted `POST .../receipts`. Updates the rules
    /// say to ignore are dropped here without an error.
    fn on_body(&mut self, receipts: &[Receipt], consents: &[(ReadConsent, Value)]) {
        let mut seen = BTreeSet::new();
        for (c, v) in consents {
            let users = self.threads.get(&c.thread).cloned().unwrap_or_default();
            let mut taken = false;
            for u in users {
                let key = (u, c.thread.clone());
                let view = self.mutual.get_mut(&key).expect("indexed view");
                // Statements no local view can count are dropped (MAY).
                if !view.knows_round(&c.round) {
                    continue;
                }
                taken = true;
                seen.insert(key.clone());
                let (u, t) = key;
                let was_ended = view.ended();
                let _ = view.on_body_consent(c);
                if !was_ended && view.ended() {
                    let inbox = self.inbox.entry(u.clone()).or_default();
                    inbox.end_round(view.round().expect("ended round"));
                    self.dirty.insert(K::Inbox(u.clone()));
                }
                self.dirty.insert(K::Mutual(u, t));
            }
            if taken {
                self.add_stmt(v);
            }
        }
        for r in receipts {
            self.on_update(r);
        }
        for k in seen {
            self.mutual.get_mut(&k).expect("indexed view").end_body();
        }
    }

    fn on_update(&mut self, r: &Receipt) {
        let by = r.by.split('#').next().unwrap_or_default();
        match r.status {
            ReceiptStatus::Delivered | ReceiptStatus::Rejected => {
                for (u, o) in &mut self.outbox {
                    if o.on_bridge_update(r).is_ok() {
                        self.dirty.insert(K::Outbox(u.clone()));
                        return;
                    }
                }
            }
            // Only the recipient's domain answers (01 §4.6).
            ReceiptStatus::Displayed | ReceiptStatus::Declined if by == domain_of(&r.rcpt) => {
                let author = self
                    .outbox
                    .iter_mut()
                    .find(|(_, o)| o.asked(&r.message, &r.rcpt));
                let author = author.map(|(u, o)| {
                    let _ = o.on_update(r);
                    u.clone()
                });
                if let Some(u) = &author {
                    self.dirty.insert(K::Outbox(u.clone()));
                }
                let users = self.msgs.get(&r.message).map(|k| k.users.clone());
                // The author of a request checks by 01 §4.6.1, the others as
                // mutual answers.
                for u in users
                    .into_iter()
                    .flatten()
                    .filter(|u| Some(u) != author.as_ref())
                {
                    let Some(m) = self.message(&u, &r.message) else {
                        continue;
                    };
                    let vk = (u, m.thread.clone());
                    if let Some(view) = self.mutual.get_mut(&vk)
                        && view.on_answer(&r.message, &m, r).is_ok()
                    {
                        self.dirty.insert(K::Mutual(vk.0, vk.1));
                    }
                }
            }
            _ => {}
        }
    }

    /// Drops what no rule needs at `now`, then queues every `declined` due.
    fn tick(&mut self, now: i64, key: &KeyPair) -> Result<()> {
        let mut gone = Vec::new();
        for (u, i) in &mut self.inbox {
            if i.prune(now) {
                gone.push(K::Inbox(u.clone()));
            }
        }
        for (u, o) in &mut self.outbox {
            if o.prune(now) {
                gone.push(K::Outbox(u.clone()));
            }
        }
        for ((u, t), v) in &mut self.mutual {
            if v.prune(now) {
                gone.push(K::Mutual(u.clone(), t.clone()));
            }
        }
        self.inbox.retain(|_, i| !i.is_empty());
        self.outbox.retain(|_, o| !o.is_empty());
        self.mutual.retain(|_, v| !v.is_empty());
        self.threads.clear();
        for (u, t) in self.mutual.keys() {
            self.threads.entry(t.clone()).or_default().insert(u.clone());
        }
        let (mutual, threads) = (&self.mutual, &self.threads);
        self.stmts.retain(|t, list| {
            let n = list.len();
            list.retain(|v| {
                let r = v["round"].as_str().unwrap_or_default();
                threads.get(t).into_iter().flatten().any(|u| {
                    mutual
                        .get(&(u.clone(), t.clone()))
                        .is_some_and(|m| m.knows_round(r))
                })
            });
            if list.len() != n {
                gone.push(K::Stmts(t.clone()));
            }
            !list.is_empty()
        });
        // Answers carry an `at` up to the message's `date` plus 12 days and
        // may arrive by retry up to 5 days later; a `declined` is due within
        // that too (delivered at most 7 days after `date`).
        self.msgs.retain(|id, k| {
            let keep = k.date.saturating_add(ANSWER_AFTER_DATE + RETRY_WINDOW) >= now;
            if !keep {
                gone.push(K::Msg(id.clone()));
            }
            keep
        });
        self.dirty.extend(gone);
        let due: Vec<(String, Vec<Receipt>)> = self
            .inbox
            .iter_mut()
            .map(|(u, i)| Ok((u.clone(), i.due(now, key)?)))
            .collect::<Result<_>>()?;
        for (u, rs) in due {
            for r in rs {
                self.dispatch(&u, &r, vec![], now, key)?;
            }
        }
        Ok(())
    }

    /// Bundles queue items due at `now` per target domain (01 §4.6.1 rule 6:
    /// SHOULD bundle; bundling never changes `at`). Queued `on` statements of
    /// a round that ended since are dropped first, except next to a
    /// `declined` (01 §4.6.2 Distribution).
    fn take_due(&mut self, now: i64) -> Vec<(String, Vec<u64>, Value)> {
        let mutual = &self.mutual;
        let stale = |v: &Value| {
            let (Some(p), Some(t), Some(r)) = (
                v["participant"].as_str(),
                v["thread"].as_str(),
                v["round"].as_str(),
            ) else {
                return false;
            };
            v["state"] == "on"
                && mutual
                    .get(&(p.to_string(), t.to_string()))
                    .is_some_and(|m| m.round() != Some(r) || m.ended())
        };
        for (n, i) in &mut self.queue {
            // Rule-3 `declined` after the end keep their `on` (01 §4.6.2).
            if i.receipts.iter().any(|r| r["status"] == "declined") {
                continue;
            }
            let before = i.consents.len();
            i.consents.retain(|v| !stale(v));
            if i.consents.len() != before {
                self.dirty.insert(K::Queue(*n));
            }
        }
        let mut by: BTreeMap<&str, Vec<(u64, &Item)>> = BTreeMap::new();
        for (n, i) in self.queue.iter().filter(|(_, i)| i.next <= now) {
            by.entry(&i.domain).or_default().push((*n, i));
        }
        let mut out = Vec::new();
        for (domain, items) in by {
            // Statements shared by items count once per item: an upper bound.
            let sizes: Vec<(usize, usize, usize)> = items
                .iter()
                .map(|(_, i)| {
                    let len = to_json(&i.receipts).len() + to_json(&i.consents).len();
                    (i.receipts.len(), i.consents.len(), len)
                })
                .collect();
            for r in chunks(&sizes) {
                out.push(bundle(domain, &items[r]));
            }
        }
        out
    }

    /// Outcome of one bundle: `Err((retryable, retry_after))`.
    fn finish(&mut self, ids: &[u64], res: std::result::Result<(), (bool, i64)>, now: i64) {
        for n in ids {
            self.dirty.insert(K::Queue(*n));
            let Some(i) = self.queue.get_mut(n) else {
                continue;
            };
            let next = match res {
                Err((true, after)) => retry_at(i.first, i.attempts, now, after),
                _ => None,
            };
            match next {
                Some(t) => {
                    i.next = t;
                    i.attempts += 1;
                }
                // Sent, permanently refused, or past the retry window.
                None => {
                    self.queue.remove(n);
                }
            }
        }
    }
}

/// Splits items given as (receipts, statements, serialized bytes) into
/// consecutive bundles of at most `MAX_BODY_RECEIPTS` receipts,
/// `MAX_BODY_CONSENTS` statements and `MAX_BUNDLE` bytes; an item over a
/// limit goes alone.
pub fn chunks(items: &[(usize, usize, usize)]) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let (mut start, mut count, mut stmts, mut size) = (0, 0, 0, 0);
    for (n, (r, c, len)) in items.iter().enumerate() {
        if n > start
            && (count + r > MAX_BODY_RECEIPTS
                || stmts + c > MAX_BODY_CONSENTS
                || size + len > MAX_BUNDLE)
        {
            out.push(start..n);
            (start, count, stmts, size) = (n, 0, 0, 0);
        }
        count += r;
        stmts += c;
        size += len;
    }
    if start < items.len() {
        out.push(start..items.len());
    }
    out
}

/// When to try an item again after a retryable failure at `now`, or `None`
/// to give up: the peer's `Retry-After` (seconds) can lengthen the backoff
/// but never past the retry window that began at `first`.
pub fn retry_at(first: i64, attempts: u32, now: i64, retry_after: i64) -> Option<i64> {
    let wait = (backoff(attempts).as_secs() as i64).max(retry_after.clamp(0, RETRY_WINDOW));
    Some(now.saturating_add(wait)).filter(|t| *t <= first.saturating_add(RETRY_WINDOW))
}

/// The body for queue item `n` alone.
fn single(b: &Book, n: u64) -> Option<(String, Vec<u64>, Value)> {
    b.queue.get(&n).map(|i| bundle(&i.domain, &[(n, i)]))
}

fn bundle(domain: &str, items: &[(u64, &Item)]) -> (String, Vec<u64>, Value) {
    let receipts: Vec<&Value> = items.iter().flat_map(|(_, i)| &i.receipts).collect();
    let mut consents: Vec<&Value> = Vec::new();
    for c in items.iter().flat_map(|(_, i)| &i.consents) {
        if !consents.iter().any(|x| stmt_key(x) == stmt_key(c)) {
            consents.push(c);
        }
    }
    let mut body = json!({ "receipts": receipts });
    if !consents.is_empty() {
        body["readConsents"] = json!(consents);
    }
    (
        domain.to_string(),
        items.iter().map(|(n, _)| *n).collect(),
        body,
    )
}

/// Body of `POST .../receipts` (01 §4.6).
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReceiptsBody {
    receipts: Vec<Value>,
    read_consents: Option<Vec<Value>>,
}

impl Server {
    /// Sends `m` for its owner: adds the statements of 01 §4.6.2
    /// (Distribution), signs it with the server's message key and delivers
    /// it to every recipient in `to` and `cc`. Returns its ID and the
    /// verified receipts per domain. Only the owner in person may submit a
    /// message with `readReceipt` (05 §2.2); the caller checks that.
    // shortcut: no bcc, no retry of failed deliveries (stops at the first
    // failing domain); a real server queues submissions like status updates.
    pub async fn send(&self, m: Message) -> Result<(String, Vec<Delivered>)> {
        self.send_with_blobs(m, &[]).await
    }

    /// As [`Server::send`], uploading `blobs` (attachments, wrapped
    /// originals) with every delivery; each domain gets all of them.
    pub async fn send_with_blobs(
        &self,
        mut m: Message,
        blobs: &[Vec<u8>],
    ) -> Result<(String, Vec<Delivered>)> {
        if domain_of(&m.from.address) != self.domain {
            return Err(Error::new(Code::Unauthorized, "author of another domain"));
        }
        if m.from.epoch.is_none() {
            m.from.epoch = self.epoch_of(&m.from.address);
        }
        let bytes = self.with_book(|b| {
            if m.class == Class::Personal && m.actor.is_none() {
                m.read_consents = b.consents_for(&m, &self.receipt_key)?;
            }
            let bytes = m.to_bytes();
            b.sent(&sha256_id(&bytes), &bytes, &m);
            Ok(bytes)
        })?;
        let id = sha256_id(&bytes);
        let key = self.hop_key();
        let sig = msgsig::sign(&bytes, &[&key]);
        let mut by: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for r in m.visible_recipients() {
            let v = by.entry(domain_of(r)).or_default();
            if !v.iter().any(|x| x == r) {
                v.push(r.to_string());
            }
        }
        // 13 §5.5: sealed to every recipient with keys, the rest in plaintext.
        let plan = if self.e2ee_on() && !crate::e2ee::server::never_sealed(&m) {
            let all: Vec<String> = by.values().flatten().cloned().collect();
            self.seal_plan(&m.from.address, &all, crate::now()).await?
        } else {
            BTreeMap::new()
        };
        let mut out = Vec::new();
        if !plan.is_empty() {
            // shortcut: read receipts and outbox status of sealed mail are
            // left to the clients (13 §10.2); the receipts name the outer ID.
            out.extend(self.send_sealed(&m, blobs, &plan).await?.1);
        }
        let client = Client::new(key, self.discovery.clone());
        for rcpt in by.values() {
            let rcpt: Vec<String> = rcpt
                .iter()
                .filter(|r| !plan.contains_key(*r))
                .cloned()
                .collect();
            if rcpt.is_empty() {
                continue;
            }
            let d = client
                .deliver(&Outgoing {
                    message: &bytes,
                    signature: &sig,
                    rcpt: &rcpt,
                    blobs,
                })
                .await?;
            self.with_book(|b| b.commit_receipts(&m, &d.receipts))?;
            out.push(d);
        }
        // 04 §1.1: whom the author writes to counts as known.
        for r in by.values().flatten() {
            if self.e2ee_on()
                && !self
                    .state
                    .lock()
                    .unwrap()
                    .e2ee
                    .known
                    .contains_key(&(m.from.address.clone(), r.clone()))
            {
                self.accept_contact(&m.from.address, r, None);
            }
        }
        Ok((id, out))
    }

    fn with_book<T>(&self, f: impl FnOnce(&mut Book) -> Result<T>) -> Result<T> {
        let mut st = self.state.lock().unwrap();
        let r = f(&mut st.book);
        st.book.save()?;
        r
    }

    /// The owner of `rcpt` agrees by hand (05 `Email/agreeReadReceipt`):
    /// `displayed` goes out at once, with the owner's `on` unless the
    /// agreement is one-way. `not-found` (`requestClosed`) when the request
    /// is not open, over the cap, or declined by a setting.
    pub async fn agree_read_receipt(&self, message: &str, rcpt: &str, now: i64) -> Result<Receipt> {
        let r = self.with_book(|b| b.agree(rcpt, message, now, &self.receipt_key))?;
        self.flush(now).await;
        Ok(r)
    }

    /// A client of `rcpt` first displays `message` at `now`: the answer of a
    /// mutual request or of automatic agreement, sent at once; `None` if
    /// nothing is owed. Fetches by agents or the server are not displays.
    pub async fn display(&self, message: &str, rcpt: &str, now: i64) -> Result<Option<Receipt>> {
        let r = self.with_book(|b| b.display(rcpt, message, now, &self.receipt_key))?;
        if r.is_some() {
            self.flush(now).await;
        }
        Ok(r)
    }

    /// The drawn time of `declined` still open for `message` to `rcpt`.
    pub fn decline_at(&self, message: &str, rcpt: &str) -> Option<i64> {
        let st = self.state.lock().unwrap();
        st.book.inbox.get(rcpt)?.decline_at(message, rcpt)
    }

    /// The owner of `user` ends mutual read receipts in `thread`
    /// (05 `Email/endMutualReadReceipts`); `not-found` (`notMember`) unless
    /// the user is in the consent set of a running round.
    pub async fn end_mutual(&self, user: &str, thread: &str, now: i64) -> Result<()> {
        self.with_book(|b| b.end(user, thread, now, &self.receipt_key))?;
        self.flush(now).await;
        Ok(())
    }

    pub fn read_settings(&self, user: &str) -> ReadSettings {
        let st = self.state.lock().unwrap();
        st.book.settings.get(user).cloned().unwrap_or_default()
    }

    /// Replaces the owner's settings (05 `ReadReceiptSettings/set`); new
    /// `agree` entries apply from `now` on, whatever time they carry.
    pub fn set_read_settings(&self, user: &str, mut s: ReadSettings, now: i64) -> Result<()> {
        self.with_book(|b| {
            let old = b.settings.get(user).cloned().unwrap_or_default();
            for (e, since) in &mut s.agree {
                *since = old.agree.iter().find(|(o, _)| o == e).map_or(now, |o| o.1);
            }
            b.settings.insert(user.into(), s);
            b.dirty.insert(K::Settings(user.into()));
            Ok(())
        })
    }

    /// The administrator declines all requests (05 `serverDeclines`).
    pub fn set_server_declines(&self, on: bool) -> Result<()> {
        self.with_book(|b| {
            b.server_declines = on;
            b.dirty.insert(K::ServerDeclines);
            Ok(())
        })
    }

    /// The author's view of the request in `message` to `rcpt`.
    pub fn read_state(
        &self,
        author: &str,
        message: &str,
        rcpt: &str,
        now: i64,
    ) -> Option<ReadState> {
        let st = self.state.lock().unwrap();
        st.book.outbox.get(author)?.state(message, rcpt, now)
    }

    /// SMTP outcome after `relayed` (`Relayed` while pending).
    pub fn bridge_status(&self, author: &str, message: &str, rcpt: &str) -> Option<ReceiptStatus> {
        let st = self.state.lock().unwrap();
        st.book.outbox.get(author)?.bridge_status(message, rcpt)
    }

    /// "Read by" for `user` (05 `omxpReadBy`): accepted `displayed` answers
    /// to `message`, from the user's request and as mutual answers.
    pub fn read_by(&self, user: &str, message: &str) -> Vec<(String, i64)> {
        let st = self.state.lock().unwrap();
        let b = &st.book;
        let mut v = b
            .outbox
            .get(user)
            .map(|o| o.read_by(message))
            .unwrap_or_default();
        if let Some(m) = b.message(user, message)
            && let Some(view) = b.mutual.get(&(user.to_string(), m.thread))
        {
            v.extend(view.read_by(message));
        }
        v.sort();
        v.dedup_by(|a, b| a.0 == b.0);
        v
    }

    /// The consent set of `user`'s current round in `thread` (05
    /// `omxpMutualReadReceipts.members`), empty without one.
    pub fn mutual_members(&self, user: &str, thread: &str) -> Vec<String> {
        let st = self.state.lock().unwrap();
        st.book
            .mutual
            .get(&(user.to_string(), thread.to_string()))
            .map(|v| v.members().into_iter().map(String::from).collect())
            .unwrap_or_default()
    }

    /// Queues a status update this server signed for another domain, such as
    /// a bridge operator's `delivered`/`rejected` after `relayed`; it goes
    /// out with the next `tick`.
    pub fn queue_update(&self, author_domain: &str, r: &Receipt, now: i64) -> Result<()> {
        let v = serde_json::to_value(r).expect("serializable");
        self.with_book(|b| {
            b.enqueue(author_domain.into(), vec![v], vec![], now);
            Ok(())
        })
    }

    /// Queues every `declined` due at `now` and sends all updates due,
    /// bundled per domain, retrying with backoff (01 §4.7). Also drops state
    /// that no rule needs any more.
    pub async fn tick(&self, now: i64) -> Result<()> {
        self.with_book(|b| b.tick(now, &self.receipt_key))?;
        self.flush(now).await;
        Ok(())
    }

    /// Runs `tick` with the real clock every `every` until aborted.
    pub fn spawn_status_task(
        self: &Arc<Self>,
        every: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        let s = self.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(every);
            loop {
                iv.tick().await;
                let _ = s.tick(crate::now()).await;
            }
        })
    }

    async fn flush(&self, now: i64) {
        let _one = self.flushing.lock().await;
        let bundles = self.state.lock().unwrap().book.take_due(now);
        for (domain, ids, body) in bundles {
            let res = self.post_receipts(&domain, &body).await;
            if matches!(res, Err((false, _))) && ids.len() > 1 {
                // A refused bundle (too large for the peer, one receipt it
                // does not take) must not take the other items with it.
                for n in ids {
                    let one = single(&self.state.lock().unwrap().book, n);
                    if let Some((d, ids, body)) = one {
                        let res = self.post_receipts(&d, &body).await;
                        self.finished(&ids, res, now);
                    }
                }
                continue;
            }
            self.finished(&ids, res, now);
        }
    }

    /// Records a bundle's outcome. A failed save keeps the change marked in
    /// memory; it is written with the next save.
    fn finished(&self, ids: &[u64], res: std::result::Result<(), (bool, i64)>, now: i64) {
        let _ = self.with_book(|b| {
            b.finish(ids, res, now);
            Ok(())
        });
    }

    async fn post_receipts(
        &self,
        domain: &str,
        body: &Value,
    ) -> std::result::Result<(), (bool, i64)> {
        let url = match self.discovery.route(domain, crate::now()).await {
            Route::Omxp(p) => format!("{}/receipts", p.endpoint.trim_end_matches('/')),
            Route::Smtp => return Err((false, 0)),
            Route::Retry(_) => return Err((true, 0)),
        };
        let key = self.hop_key();
        let client = Client::new(key.clone(), self.discovery.clone());
        let raw = client
            .send_signed(
                Method::POST,
                &url,
                body.to_string().into_bytes(),
                &[("content-type", "application/json")],
                &key,
                crate::now(),
            )
            .await
            .map_err(|e| (e.retryable(), 0))?;
        let after = raw
            .headers
            .get("retry-after")
            .and_then(|v| v.to_str().ok()?.parse().ok())
            .unwrap_or(0);
        raw.ok().map(drop).map_err(|e| (e.retryable(), after))
    }

    /// Verified statements of an uploaded message (01 §4.6.2): those whose
    /// signature checks against the participant's domain. Others are
    /// dropped; they would not count anyway.
    pub(crate) async fn message_consents(&self, m: &Message) -> Vec<(ReadConsent, Value)> {
        let mut out = Vec::new();
        if m.class != Class::Personal || m.actor.is_some() {
            return out;
        }
        for v in m.read_consents.iter().flatten() {
            let Ok(c) = typed::<ReadConsent>(v.clone()) else {
                continue;
            };
            let kid = c.by.split_once('#').map(|x| x.1);
            let Ok(p) = self
                .discovery
                .policy_for(domain_of(&c.participant), kid, crate::now())
                .await
            else {
                continue;
            };
            if let Ok(c) = verify_consent(v, &p) {
                out.push((c, v.clone()));
            }
        }
        out
    }
}

fn by_of(v: &Value) -> Result<(&str, &str)> {
    v["by"]
        .as_str()
        .and_then(|b| b.split_once('#'))
        .ok_or_else(|| Error::new(Code::Schema, "receipt without by"))
}

/// `POST <endpoint>/receipts` (01 §4.6): hop-signed later status updates and
/// read-consent statements, within the body limits (`too-large`). Every
/// receipt must verify against its `by` domain, which must be the sending
/// domain or name it as `operator` (else `unauthorized`, nothing taken);
/// statements count only when their participant's domain is the sending
/// domain, others are ignored. Answers the rules say to ignore are dropped
/// without failing the request (01 §4.6.1, §4.6.2).
// shortcut: statements sent by the participant domain's operator are
// ignored (01 §4.6 allows them; that loses read receipts, never privacy);
// accept them once a server can act as operator for other domains.
pub(crate) async fn post_receipts(
    State(s): State<Arc<Server>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let too_large = |e: Error| match e.code {
        Code::Size => Error::new(Code::TooLarge, e.detail),
        _ => e,
    };
    let (hop, bytes) = s
        .authenticated_body(&method, &uri, &headers, body, MAX_BODY)
        .await
        .map_err(too_large)?;
    let b: ReceiptsBody = typed(crate::model::parse_value(&bytes, MAX_BODY)?)?;
    let over = || Error::new(Code::TooLarge, "receipts body over its limits");
    if b.receipts.len() > MAX_BODY_RECEIPTS
        || b.read_consents.as_ref().map_or(0, Vec::len) > MAX_BODY_CONSENTS
    {
        return Err(over().into());
    }
    // Checked before any policy fetch.
    let doms = b
        .receipts
        .iter()
        .map(|v| by_of(v).map(|x| x.0))
        .collect::<Result<BTreeSet<_>>>()?;
    if doms.len() > MAX_BODY_DOMAINS {
        return Err(over().into());
    }
    let t = crate::now();
    let mut receipts = Vec::new();
    for v in &b.receipts {
        let (by, kid) = by_of(v)?;
        let p = s.discovery.policy_for(by, Some(kid), t).await?;
        if by != hop.domain && p.operator.as_deref() != Some(hop.domain.as_str()) {
            return Err(Error::new(Code::Unauthorized, "receipt of another domain").into());
        }
        receipts.push(verify_receipt(v, &p, Purpose::Current)?);
    }
    let mut consents = Vec::new();
    for v in b.read_consents.iter().flatten() {
        let c: ReadConsent = typed(v.clone())?;
        if domain_of(&c.participant) != hop.domain {
            continue;
        }
        let kid = c.by.split_once('#').map(|x| x.1);
        let p = s.discovery.policy_for(&hop.domain, kid, t).await?;
        consents.push((verify_consent(v, &p)?, v.clone()));
    }
    s.with_book(|b| {
        b.on_body(&receipts, &consents);
        Ok(())
    })?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
