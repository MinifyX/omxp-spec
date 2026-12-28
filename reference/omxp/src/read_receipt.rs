//! Read receipts on request (01 §4.6.1). The recipient side (`Inbox`) gives
//! every open request exactly one answer: `displayed` at once on agreement
//! inside the decision window, otherwise `declined` at a time drawn at
//! delivery. The author side (`Outbox`) accepts at most one answer per
//! request and only inside its window. Both take the time as an argument.
//!
//! Mutual read receipts in a thread (01 §4.6.2): `Mutual` holds one user's
//! view of a thread (rounds, participants, signed consent set, end), decides
//! who gets that user's answers (`audience`) and checks answers from others
//! (`on_answer`). `Inbox::open_mutual` schedules those answers.

use crate::keys::{KeyPair, Purpose};
use crate::model::{
    Class, ConsentState, KeyUse, Message, Policy, ReadConsent, Receipt, ReceiptStatus,
    check_address, check_hash, check_thread, domain_of, typed,
};
use crate::receipt::{sign_object, sign_receipt, verify_object};
use crate::{Code, Context, Error, Result, parse_time};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};

/// The recipient can agree from `D` to `D` + 3 days, end excluded.
pub const DECISION_WINDOW: i64 = 259_200;
/// `declined` goes out in [`D` + 3 days, `D` + 5 days].
pub const DECLINE_END: i64 = 432_000;
/// Requests per recipient and author address with `D` in the last 5 days
/// that the recipient can agree to; further ones still get `declined`.
pub const MAX_OPEN: usize = 100;
/// The author waits this long after `D` for an answer: answer window plus the
/// 5-day retry window of 01 §4.7. Unanswered requests then count as declined.
pub const AUTHOR_WAIT: i64 = DECLINE_END + 432_000;

/// Mutual read receipts apply only to messages naming at most this many
/// addresses in `from`, `to` and `cc`: one answer reaches at most 19 others.
pub const MAX_NAMED: usize = 20;
/// Others accept a mutual answer with `at` from the message's `date` minus
/// one day (future `date`, 01 §3.7) ...
pub const ANSWER_BEFORE_DATE: i64 = 86_400;
/// ... to `date` plus 7 days of freshness plus the 5-day answer window.
pub const ANSWER_AFTER_DATE: i64 = 604_800 + DECLINE_END;

type Key = (String, String);

/// Serde for maps keyed by a pair: JSON object keys must be strings, so the
/// map is stored as a list of `[key, value]` (`server` persists these types).
mod pairs {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::HashMap;

    pub fn serialize<V: Serialize, S: Serializer>(
        m: &HashMap<super::Key, V>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        s.collect_seq(m.iter())
    }

    pub fn deserialize<'de, V: Deserialize<'de>, D: Deserializer<'de>>(
        d: D,
    ) -> Result<HashMap<super::Key, V>, D::Error> {
        Ok(Vec::<(super::Key, V)>::deserialize(d)?
            .into_iter()
            .collect())
    }
}

#[derive(Serialize, Deserialize)]
struct Open {
    delivered: i64,
    decline_at: i64,
    /// `false` over the cap or after the thread ended: `declined` only.
    agreeable: bool,
    /// Mutual request: `displayed` goes out on first display.
    auto: bool,
    /// Round and author for mutual requests, to end them.
    round: Option<(String, String)>,
    /// The message carried `readReceipt`: survives the end, for the author.
    requested: bool,
}

/// Who gets the answer to one request.
#[derive(Serialize, Deserialize)]
struct Answer {
    to: Vec<String>,
    /// The round of a mutual request while it is not ended: the answer
    /// carries the recipient's `on` for it (01 §4.6.2, Distribution).
    round: Option<String>,
}

/// Recipient side: open requests and the requests counted for the cap.
/// `server` stores it durably, apart from the message (01 §4.6.1 rule 2);
/// `prune` drops what no rule needs any more.
#[derive(Default, Serialize, Deserialize)]
pub struct Inbox {
    #[serde(with = "pairs")]
    open: HashMap<Key, Open>,
    #[serde(with = "pairs")]
    recent: HashMap<Key, Vec<i64>>,
    /// Who gets the answer, kept after it is sent until `prune`.
    #[serde(with = "pairs")]
    to: HashMap<Key, Answer>,
}

impl Inbox {
    /// Registers a request when its `delivered` receipt (without
    /// `duplicateOf`) is issued at `delivered`. `random` must come from a
    /// CSPRNG; it alone fixes the time of `declined`, so nothing the
    /// recipient does later can move it. Every request gets `declined` unless
    /// agreed to; returns `false` over the cap, where agreement is not offered.
    pub fn on_delivered(
        &mut self,
        message: &str,
        rcpt: &str,
        author: &str,
        delivered: i64,
        random: u64,
    ) -> bool {
        let answer = Answer {
            to: vec![author.into()],
            round: None,
        };
        self.to.insert((message.into(), rcpt.into()), answer);
        self.open_request(message, rcpt, author, delivered, random, None, true)
    }

    /// Registers a sealed delivery (13 §10.2) whose request, if any, the
    /// server cannot see: it gets `declined` at a time drawn now, unless the
    /// recipient's client reports agreement. Not counted towards the cap.
    // shortcut: the cap of 01 §4.6.1 rule 6 is not applied to requests
    // inside sealed mail; the device would have to count them.
    pub fn on_sealed(
        &mut self,
        message: &str,
        rcpt: &str,
        author: &str,
        delivered: i64,
        random: u64,
    ) {
        let answer = Answer {
            to: vec![author.into()],
            round: None,
        };
        self.to.insert((message.into(), rcpt.into()), answer);
        let span = (DECLINE_END - DECISION_WINDOW + 1) as u64;
        self.open.insert(
            (message.into(), rcpt.into()),
            Open {
                delivered,
                decline_at: delivered + DECISION_WINDOW + (random % span) as i64,
                agreeable: true,
                auto: false,
                round: None,
                requested: false,
            },
        );
    }

    /// The drawn time of `declined` for an open request, if any.
    pub fn decline_at(&self, message: &str, rcpt: &str) -> Option<i64> {
        self.open
            .get(&(message.to_string(), rcpt.to_string()))
            .map(|o| o.decline_at)
    }

    /// Registers a mutual request (01 §4.6.2) for message `m` with ID
    /// `message`, delivered to `rcpt` at `delivered`. The audience comes from
    /// `view` (`rcpt`'s view of the thread, after `on_message(m)`); with
    /// `readReceipt` the author joins it. Returns `false` and opens nothing if
    /// the audience is empty or the author is over the cap; a message with
    /// `readReceipt` then goes through `on_delivered`.
    pub fn open_mutual(
        &mut self,
        message: &str,
        rcpt: &str,
        m: &Message,
        delivered: i64,
        random: u64,
        view: &Mutual,
    ) -> bool {
        let author = &m.from.address;
        let mut audience = view.audience(message, m);
        // Over the cap no fan-out: it depends on the author's sending only.
        let Some(round) = view.round().filter(|_| !audience.is_empty()) else {
            return false;
        };
        if !self.under_cap(rcpt, author, delivered) {
            return false;
        }
        let requested = m.read_receipt.is_some();
        if requested && !audience.contains(author) {
            audience.push(author.clone());
        }
        audience.sort();
        let answer = Answer {
            to: audience,
            round: Some(round.to_string()),
        };
        self.to.insert((message.into(), rcpt.into()), answer);
        let round = Some((round.to_string(), author.clone()));
        self.open_request(message, rcpt, author, delivered, random, round, requested)
    }

    /// Who gets the answer for `message` and `rcpt`: the author, or the
    /// audience of a mutual request.
    pub fn answer_to(&self, message: &str, rcpt: &str) -> &[String] {
        self.to
            .get(&(message.to_string(), rcpt.to_string()))
            .map_or(&[], |a| a.to.as_slice())
    }

    /// The round whose `on` of `rcpt` goes with the answer: set for a mutual
    /// request until its round ends.
    pub fn mutual_round(&self, message: &str, rcpt: &str) -> Option<&str> {
        self.to
            .get(&(message.to_string(), rcpt.to_string()))
            .and_then(|a| a.round.as_deref())
    }

    /// `D` of an open request.
    pub fn delivered_at(&self, message: &str, rcpt: &str) -> Option<i64> {
        self.open
            .get(&(message.to_string(), rcpt.to_string()))
            .map(|o| o.delivered)
    }

    /// Drops what no rule needs at `now`: deliveries older than the cap's
    /// 5 days and the recipients of answers already given.
    /// Returns whether anything was dropped.
    pub fn prune(&mut self, now: i64) -> bool {
        let before = (
            self.recent.values().map(Vec::len).sum::<usize>(),
            self.to.len(),
        );
        self.recent.retain(|_, t| {
            t.retain(|&t| t > now - DECLINE_END);
            !t.is_empty()
        });
        self.to.retain(|k, _| self.open.contains_key(k));
        before != (self.recent.values().map(Vec::len).sum(), self.to.len())
    }

    /// Whether nothing is left to keep.
    pub fn is_empty(&self) -> bool {
        self.open.is_empty() && self.recent.is_empty() && self.to.is_empty()
    }

    /// A client of `rcpt` first displays `message` at `now`. For an open
    /// mutual request inside the decision window this is the answer:
    /// signed `displayed`, to be sent to `answer_to`. Otherwise `None`.
    pub fn display(
        &mut self,
        message: &str,
        rcpt: &str,
        now: i64,
        key: &KeyPair,
    ) -> Result<Option<Receipt>> {
        let auto = self
            .open
            .get(&(message.to_string(), rcpt.to_string()))
            .is_some_and(|o| o.auto);
        if !auto || !self.can_agree(message, rcpt, now) {
            return Ok(None);
        }
        self.agree(message, rcpt, now, key).map(Some)
    }

    /// The round ended (01 §4.6.2): its open mutual requests can no longer
    /// get `displayed` and end in `declined` at their drawn time, to the
    /// whole audience; one that also carried `readReceipt` stays open for the
    /// author alone, and the other members get no answer for it. Requests of
    /// other rounds of the thread stay as they are.
    pub fn end_round(&mut self, round: &str) {
        for (k, o) in &mut self.open {
            let Some((r, author)) = &o.round else {
                continue;
            };
            if r != round {
                continue;
            }
            o.auto = false;
            if o.requested {
                let answer = Answer {
                    to: vec![author.clone()],
                    round: None,
                };
                self.to.insert(k.clone(), answer);
            } else {
                o.agreeable = false;
                if let Some(a) = self.to.get_mut(k) {
                    a.round = None;
                }
            }
        }
    }

    /// Whether `author` has fewer than `MAX_OPEN` counted requests to `rcpt`
    /// in the 5 days before `delivered`.
    fn under_cap(&mut self, rcpt: &str, author: &str, delivered: i64) -> bool {
        let times = self.recent.entry((rcpt.into(), author.into())).or_default();
        // Counts deliveries, not open requests: an agreement must not free a slot.
        times.retain(|&t| t > delivered - DECLINE_END);
        times.len() < MAX_OPEN
    }

    #[allow(clippy::too_many_arguments)]
    fn open_request(
        &mut self,
        message: &str,
        rcpt: &str,
        author: &str,
        delivered: i64,
        random: u64,
        round: Option<(String, String)>,
        requested: bool,
    ) -> bool {
        let agreeable = self.under_cap(rcpt, author, delivered);
        if agreeable {
            self.recent
                .entry((rcpt.into(), author.into()))
                .or_default()
                .push(delivered);
        }
        // Modulo bias over 172 801 values is below 2^-46.
        let span = (DECLINE_END - DECISION_WINDOW + 1) as u64;
        let decline_at = delivered + DECISION_WINDOW + (random % span) as i64;
        self.open.insert(
            (message.into(), rcpt.into()),
            Open {
                delivered,
                decline_at,
                agreeable,
                auto: round.is_some(),
                round,
                requested,
            },
        );
        agreeable
    }

    /// Whether the recipient can still agree at `now` (the client's button).
    pub fn can_agree(&self, message: &str, rcpt: &str, now: i64) -> bool {
        self.open
            .get(&(message.to_string(), rcpt.to_string()))
            .is_some_and(|o| {
                o.agreeable && (o.delivered..o.delivered + DECISION_WINDOW).contains(&now)
            })
    }

    /// The recipient agrees: signed `displayed` dated `now`, to be sent at
    /// once. Closes the request, so no `declined` follows.
    pub fn agree(&mut self, message: &str, rcpt: &str, now: i64, key: &KeyPair) -> Result<Receipt> {
        if !self.can_agree(message, rcpt, now) {
            return Err(Error::new(Code::NotFound, "no open read-receipt request"));
        }
        self.open.remove(&(message.to_string(), rcpt.to_string()));
        sign_receipt(
            message,
            rcpt,
            ReceiptStatus::Displayed,
            None,
            None,
            now,
            key,
        )
    }

    /// Every `declined` due at `now`, dated at its drawn time, oldest first.
    /// "No", no reaction, settings and silent blocks all end here.
    pub fn due(&mut self, now: i64, key: &KeyPair) -> Result<Vec<Receipt>> {
        let mut due: Vec<(i64, Key)> = self
            .open
            .iter()
            .filter(|(_, o)| o.decline_at <= now)
            .map(|(k, o)| (o.decline_at, k.clone()))
            .collect();
        due.sort();
        due.into_iter()
            .map(|(at, k)| {
                self.open.remove(&k);
                sign_receipt(&k.0, &k.1, ReceiptStatus::Declined, None, None, at, key)
            })
            .collect()
    }
}

/// What the author knows about one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadState {
    Requested,
    /// Agreed at this time.
    Displayed(i64),
    /// `declined`, or no valid answer within `AUTHOR_WAIT`. Shown neutrally.
    Declined,
}

/// Author side: requests by (message, recipient) with `D` and the answer,
/// and recipients a bridge operator `relayed` to (01 §4.6).
#[derive(Default, Serialize, Deserialize)]
pub struct Outbox {
    #[serde(with = "pairs")]
    asked: HashMap<Key, (i64, Option<ReadState>)>,
    /// Bridge domain, time of `relayed` and the later SMTP outcome.
    #[serde(with = "pairs")]
    relayed: HashMap<Key, (String, i64, Option<ReceiptStatus>)>,
}

impl Outbox {
    /// Opens a request from the commit receipt of a message that carried
    /// `readReceipt`. Only `delivered` without `duplicateOf` opens one.
    pub fn on_delivered(&mut self, r: &Receipt) -> Result<()> {
        if r.status == ReceiptStatus::Delivered && r.duplicate_of.is_none() {
            let d = parse_time(&r.at)?;
            self.asked
                .entry((r.message.clone(), r.rcpt.clone()))
                .or_insert((d, None));
        }
        Ok(())
    }

    /// Takes a verified `displayed`/`declined` update. `Err` names why it is
    /// ignored: `not-requested`, `answered`, `outside-window`, `not-an-answer`.
    pub fn on_update(&mut self, r: &Receipt) -> std::result::Result<(), &'static str> {
        let Some((d, answer)) = self.asked.get_mut(&(r.message.clone(), r.rcpt.clone())) else {
            return Err("not-requested");
        };
        if answer.is_some() {
            return Err("answered");
        }
        let at = parse_time(&r.at).map_err(|_| "outside-window")?;
        let state = match r.status {
            ReceiptStatus::Displayed if (*d..*d + DECISION_WINDOW).contains(&at) => {
                ReadState::Displayed(at)
            }
            ReceiptStatus::Declined if (*d + DECISION_WINDOW..=*d + DECLINE_END).contains(&at) => {
                ReadState::Declined
            }
            ReceiptStatus::Displayed | ReceiptStatus::Declined => return Err("outside-window"),
            _ => return Err("not-an-answer"),
        };
        *answer = Some(state);
        Ok(())
    }

    /// Records a verified `relayed` commit receipt: only that bridge may
    /// send the later `delivered` or `rejected`.
    pub fn on_relayed(&mut self, r: &Receipt) -> Result<()> {
        if r.status == ReceiptStatus::Relayed {
            let bridge = r.by.split('#').next().unwrap_or_default().to_string();
            self.relayed
                .entry((r.message.clone(), r.rcpt.clone()))
                .or_insert((bridge, parse_time(&r.at)?, None));
        }
        Ok(())
    }

    /// Takes a verified `delivered`/`rejected` update after `relayed`. `Err`
    /// names why it is ignored: `not-relayed`, `other-bridge`, `answered`,
    /// `not-an-update`.
    pub fn on_bridge_update(&mut self, r: &Receipt) -> std::result::Result<(), &'static str> {
        let Some((bridge, _, outcome)) = self.relayed.get_mut(&(r.message.clone(), r.rcpt.clone()))
        else {
            return Err("not-relayed");
        };
        if r.by.split('#').next() != Some(bridge.as_str()) {
            return Err("other-bridge");
        }
        if !matches!(r.status, ReceiptStatus::Delivered | ReceiptStatus::Rejected) {
            return Err("not-an-update");
        }
        if outcome.is_some() {
            return Err("answered");
        }
        *outcome = Some(r.status);
        Ok(())
    }

    /// SMTP outcome after `relayed`: `Some(Relayed)` while pending.
    pub fn bridge_status(&self, message: &str, rcpt: &str) -> Option<ReceiptStatus> {
        self.relayed
            .get(&(message.to_string(), rcpt.to_string()))
            .map(|(_, _, s)| s.unwrap_or(ReceiptStatus::Relayed))
    }

    /// Whether the message asked `rcpt` for a read receipt.
    pub fn asked(&self, message: &str, rcpt: &str) -> bool {
        self.asked
            .contains_key(&(message.to_string(), rcpt.to_string()))
    }

    /// Accepted `displayed` answers for `message`, sorted.
    pub fn read_by(&self, message: &str) -> Vec<(String, i64)> {
        let mut v: Vec<_> = self
            .asked
            .iter()
            .filter_map(|((m, r), (_, s))| match s {
                Some(ReadState::Displayed(at)) if m == message => Some((r.clone(), *at)),
                _ => None,
            })
            .collect();
        v.sort();
        v
    }

    /// Drops requests after `AUTHOR_WAIT` (their outcome is final; a mail
    /// store keeps it, 05 §2.2) and relayed deliveries after the 5-day retry
    /// window following the bridge's 5-day SMTP retries.
    /// Returns whether anything was dropped.
    pub fn prune(&mut self, now: i64) -> bool {
        let before = self.asked.len() + self.relayed.len();
        self.asked.retain(|_, (d, _)| now < *d + AUTHOR_WAIT);
        self.relayed.retain(|_, (_, t, _)| now < *t + AUTHOR_WAIT);
        before != self.asked.len() + self.relayed.len()
    }

    pub fn is_empty(&self) -> bool {
        self.asked.is_empty() && self.relayed.is_empty()
    }

    /// State of a request at `now`, `None` without one.
    pub fn state(&self, message: &str, rcpt: &str, now: i64) -> Option<ReadState> {
        let (d, answer) = self.asked.get(&(message.to_string(), rcpt.to_string()))?;
        Some(match answer {
            Some(s) => *s,
            None if now >= d + AUTHOR_WAIT => ReadState::Declined,
            None => ReadState::Requested,
        })
    }
}

/// Signs a read-consent statement (01 §4.6.2) with a `receipt` key of the
/// participant's domain. `round` is the ID of the request that started the
/// round, so the statement never counts in another round.
pub fn sign_consent(
    thread: &str,
    round: &str,
    participant: &str,
    state: ConsentState,
    key: &KeyPair,
) -> Result<Value> {
    let mut v = json!({
        "thread": thread, "round": round, "participant": participant, "state": state,
    });
    sign_object(&mut v, Context::ReadConsent, key)?;
    Ok(v)
}

/// Verifies a statement against the policy of the participant's domain.
pub fn verify_consent(v: &Value, policy: &Policy) -> Result<ReadConsent> {
    let c: ReadConsent = typed(v.clone())?;
    check_address(&c.participant)?;
    check_thread(&c.thread)?;
    check_hash(&c.round)?;
    if domain_of(&c.participant) != policy.domain {
        return Err(Error::new(
            Code::Unauthorized,
            "statement not by the participant's domain",
        ));
    }
    verify_object(
        v,
        Context::ReadConsent,
        policy,
        KeyUse::Receipt,
        Purpose::Current,
    )?;
    Ok(c)
}

/// A message of the thread, as one user's server got it.
#[derive(Serialize, Deserialize)]
struct Entry {
    id: String,
    /// The message's `date`, for `prune`.
    date: i64,
    from: String,
    named: Vec<String>,
    requested: bool,
    /// Rounds of the author's own `on` statements in `readConsents`, not yet
    /// verified: they count only once `on_consent` took them.
    claims: BTreeSet<String>,
}

/// One user's view of one thread for mutual read receipts (01 §4.6.2).
/// Mutual read receipts run in rounds: a request without its author's `on`
/// starts one, named by its message ID. The user takes part in one round at
/// a time, from the request they agreed to by hand or their own request
/// (the seed). Statements name their round, so an old `on` never counts and
/// an old `off` never ends a later round.
/// `server` stores one per user and thread; `prune` drops messages before
/// the seed once nobody can agree to or answer them.
#[derive(Serialize, Deserialize)]
pub struct Mutual {
    thread: String,
    me: String,
    log: Vec<Entry>,
    /// Statements taken, as (round, participant); they count lazily, once
    /// the participant is one in the user's round.
    on: HashSet<Key>,
    off: HashSet<Key>,
    /// The user's round and the log index of its seed.
    current: Option<(String, usize)>,
    /// Rounds the user left: never joined again.
    closed: HashSet<String>,
    /// (round, participant) whose `on` came from the participant's own
    /// domain in a receipts body (`on_body_consent`).
    direct: HashSet<Key>,
    /// Accepted answers by (message, rcpt): status and `at`.
    #[serde(with = "pairs")]
    answered: HashMap<Key, (ReceiptStatus, i64)>,
    /// Participants whose `on` for the user's ended round came in the
    /// current receipts body: they count for a `declined` in that body only
    /// (01 §4.6.2 Distribution), never for the consent set. `end_body`
    /// clears them.
    #[serde(skip)]
    late: HashSet<String>,
}

impl Mutual {
    pub fn new(thread: &str, me: &str) -> Mutual {
        Mutual {
            thread: thread.into(),
            me: me.into(),
            log: Vec::new(),
            on: HashSet::new(),
            off: HashSet::new(),
            current: None,
            closed: HashSet::new(),
            direct: HashSet::new(),
            late: HashSet::new(),
            answered: HashMap::new(),
        }
    }

    pub fn thread(&self) -> &str {
        &self.thread
    }

    /// Whether message `id` is in the user's view of the thread.
    pub fn has(&self, id: &str) -> bool {
        self.log.iter().any(|e| e.id == id)
    }

    /// Accepted `displayed` answers for message `id` ("read by"), sorted.
    pub fn read_by(&self, id: &str) -> Vec<(String, i64)> {
        let mut v: Vec<_> = self
            .answered
            .iter()
            .filter(|((m, _), (s, _))| m == id && *s == ReceiptStatus::Displayed)
            .map(|((_, r), (_, at))| (r.clone(), *at))
            .collect();
        v.sort();
        v
    }

    /// Participants of the user's round, sorted: where the user's `off`
    /// goes when leaving it.
    pub fn participant_list(&self) -> Vec<String> {
        let Some((_, seed)) = &self.current else {
            return vec![];
        };
        let mut v: Vec<String> = self
            .participants(*seed)
            .into_iter()
            .map(String::from)
            .collect();
        v.sort();
        v
    }

    /// Drops what can no longer be agreed to (delivered at most 7 days after
    /// `date`, plus the decision window) nor answered: messages dated more
    /// than `ANSWER_AFTER_DATE` before `now`, except the seed and those that
    /// add participants to the user's round; their accepted answers; an
    /// ended round once all its messages are that old; statements, closed
    /// rounds and `direct` entries of rounds the view no longer knows.
    /// Returns whether anything was dropped.
    pub fn prune(&mut self, now: i64) -> bool {
        let old = |e: &Entry| e.date.saturating_add(ANSWER_AFTER_DATE) < now;
        let size = |m: &Mutual| {
            let n = m.on.len() + m.off.len() + m.direct.len() + m.closed.len();
            (m.log.len(), n + m.answered.len(), m.current.is_some())
        };
        let before = size(self);
        if self.ended()
            && self
                .current
                .as_ref()
                .is_some_and(|c| self.log[c.1..].iter().all(old))
        {
            let (r, _) = self.current.take().expect("ended round");
            self.closed.insert(r);
        }
        let seed = self.current.as_ref().map_or(self.log.len(), |c| c.1);
        let mut keep: Vec<bool> = self.log.iter().map(|e| !old(e)).collect();
        // Same walk as `participants`: an entry that adds no one can go.
        let mut p: HashSet<&str> = HashSet::new();
        for (i, e) in self.log.iter().enumerate().skip(seed) {
            let counts = i == seed || p.contains(e.from.as_str());
            keep[i] |= i == seed || (counts && e.named.iter().any(|n| !p.contains(n.as_str())));
            if counts {
                p.extend(e.named.iter().map(String::as_str));
            }
        }
        for (e, _) in self.log.iter().zip(&keep).filter(|(_, k)| !**k) {
            // Their claims still show the author's own `on` (`direct_on`).
            for r in &e.claims {
                self.direct.insert((r.clone(), e.from.clone()));
            }
        }
        let gone_before_seed = keep[..seed].iter().filter(|k| !**k).count();
        let mut k = keep.iter();
        self.log.retain(|_| *k.next().expect("one per entry"));
        if let Some(c) = &mut self.current {
            c.1 -= gone_before_seed;
        }
        let ids: HashSet<&str> = self.log.iter().map(|e| e.id.as_str()).collect();
        self.answered.retain(|(m, _), _| ids.contains(m.as_str()));
        let known = self.known_rounds();
        self.on.retain(|(r, _)| known.contains(r));
        self.off.retain(|(r, _)| known.contains(r));
        self.direct.retain(|(r, _)| known.contains(r));
        self.closed.retain(|r| known.contains(r));
        before != size(self)
    }

    /// Rounds the view can still count statements for: the user's round,
    /// requests in the log and rounds their messages claim.
    fn known_rounds(&self) -> HashSet<String> {
        let mut k: HashSet<String> = self.round().map(String::from).into_iter().collect();
        for e in &self.log {
            if e.requested {
                k.insert(e.id.clone());
            }
            k.extend(e.claims.iter().cloned());
        }
        k
    }

    /// Whether a statement for `round` can matter to this view.
    pub fn knows_round(&self, round: &str) -> bool {
        self.round() == Some(round)
            || self
                .log
                .iter()
                .any(|e| (e.requested && e.id == round) || e.claims.contains(round))
    }

    /// Nothing left: no messages and no round.
    pub fn is_empty(&self) -> bool {
        self.log.is_empty() && self.current.is_none()
    }

    /// A message with ID `id` and this thread ID that the user holds or sent,
    /// in the order the server got them, before its statements go to
    /// `on_consent`. The user's own request joins the round it carries the
    /// user's `on` for, or starts a new one; it never replaces a round that
    /// has not ended.
    pub fn on_message(&mut self, id: &str, m: &Message) {
        if m.thread != self.thread {
            return;
        }
        let from = m.from.address.clone();
        let claims: BTreeSet<String> = m
            .read_consents
            .iter()
            .flatten()
            .filter_map(|v| typed::<ReadConsent>(v.clone()).ok())
            .filter(|c| c.participant == from && c.state == ConsentState::On)
            .map(|c| c.round)
            .collect();
        let requested = m.read_receipt.is_some();
        // Once the user has a round, a message from outside it that asks
        // nothing never adds anyone (`participants`): not logged.
        if let Some((_, seed)) = &self.current
            && !requested
            && from != self.me
            && !self.participants(*seed).contains(from.as_str())
        {
            return;
        }
        if requested && claims.is_empty() {
            // Asking is the author's consent for the round it starts.
            self.on.insert((id.into(), from.clone()));
        }
        self.log.push(Entry {
            id: id.into(),
            date: parse_time(&m.date).unwrap_or(i64::MAX),
            named: m.named().into_iter().map(String::from).collect(),
            from,
            requested,
            claims: claims.clone(),
        });
        if m.from.address == self.me && requested && self.asking().is_none() {
            let round = claims.into_iter().next().unwrap_or_else(|| id.into());
            self.join(round, self.log.len() - 1);
        }
    }

    /// The round the user's next request joins, so its `readConsents` carry
    /// the user's `on` for it; `None`: the request starts a new round and
    /// carries no `on` of the user.
    pub fn asking(&self) -> Option<&str> {
        self.round().filter(|_| !self.ended())
    }

    /// The user agrees by hand (01 §4.6.1 rule 5) to the request `id`.
    /// Returns the round to sign the user's `on` for, or `None` if the
    /// agreement is one-way only: the request belongs to another round than
    /// the user's running one with other members, or to an ended one.
    /// A running round in which the user is the only member never blocks:
    /// the user leaves it for the request's round, and the caller signs the
    /// user's `off` for the left round (`round()` before this call) and sends
    /// it to the domains of that round's participants. Automatic agreement
    /// never calls this: it answers the one request and starts nothing.
    pub fn agree(&mut self, id: &str) -> Option<String> {
        let i = self.log.iter().position(|e| e.id == id)?;
        let e = &self.log[i];
        let round = self.round_at(i).filter(|_| e.requested)?;
        let mut leave = None;
        if let Some((r, seed)) = &self.current {
            if *r == round {
                let joins = !self.ended() && self.participants(*seed).contains(e.from.as_str());
                return joins.then_some(round);
            }
            if !self.ended() {
                if self.members().iter().any(|p| *p != self.me) {
                    return None;
                }
                leave = Some(r.clone());
            }
        }
        if self.closed.contains(&round) || self.ended_at(&round, i) {
            return None;
        }
        if let Some(old) = leave {
            self.off.insert((old, self.me.clone()));
        }
        self.join(round.clone(), i);
        Some(round)
    }

    fn join(&mut self, round: String, seed: usize) {
        if let Some((old, _)) = self.current.take() {
            self.closed.insert(old);
        }
        self.on.insert((round.clone(), self.me.clone()));
        self.current = Some((round, seed));
    }

    /// The round of log entry `i`: its own ID for a request without its
    /// author's `on`, otherwise the one round its author's verified `on`
    /// names.
    fn round_at(&self, i: usize) -> Option<String> {
        let e = &self.log[i];
        if e.claims.is_empty() {
            return e.requested.then(|| e.id.clone());
        }
        let mut c = e.claims.iter();
        match (c.next(), c.next()) {
            (Some(r), None) if self.on.contains(&(r.clone(), e.from.clone())) => Some(r.clone()),
            _ => None,
        }
    }

    /// Participants from the seed on: the seed's author and the addresses it
    /// names, then those named by messages whose author already is one.
    fn participants(&self, seed: usize) -> HashSet<&str> {
        let mut p = HashSet::new();
        for (i, e) in self.log.iter().enumerate().skip(seed) {
            if i == seed || p.contains(e.from.as_str()) {
                p.extend(e.named.iter().map(String::as_str));
            }
        }
        p
    }

    /// With a seed that joins the round instead of starting it, the seed's
    /// author alone cannot vouch for third parties: their `on` counts only
    /// once it came from their own domain (own message or receipts body).
    fn members_at(&self, round: &str, seed: usize) -> BTreeSet<&str> {
        let s = &self.log[seed];
        self.participants(seed)
            .into_iter()
            .filter(|p| self.on.contains(&(round.to_string(), p.to_string())))
            .filter(|p| s.id == round || *p == s.from || *p == self.me || self.direct_on(round, p))
            .collect()
    }

    fn direct_on(&self, round: &str, p: &str) -> bool {
        self.direct.contains(&(round.to_string(), p.to_string()))
            || self
                .log
                .iter()
                .any(|e| e.from == p && e.claims.contains(round))
    }

    fn ended_at(&self, round: &str, seed: usize) -> bool {
        self.members_at(round, seed)
            .iter()
            .any(|p| self.off.contains(&(round.to_string(), p.to_string())))
    }

    /// The user's round, ended or not.
    pub fn round(&self) -> Option<&str> {
        self.current.as_ref().map(|(r, _)| r.as_str())
    }

    /// Takes a verified statement. `Err` names why it does not count (yet):
    /// `other-thread`, `other-round` (not the user's round),
    /// `not-participant`, or `ended-round` for an `on` in the user's round
    /// after it ended, which is dropped (01 §4.6.2 Distribution). Others
    /// are kept and count once a participant invites their participant into
    /// the user's round.
    pub fn on_consent(&mut self, c: &ReadConsent) -> std::result::Result<(), &'static str> {
        if c.thread != self.thread {
            return Err("other-thread");
        }
        if c.state == ConsentState::On && self.ended() && self.round() == Some(c.round.as_str()) {
            return Err("ended-round");
        }
        let k = (c.round.clone(), c.participant.clone());
        match c.state {
            ConsentState::On => self.on.insert(k),
            ConsentState::Off => self.off.insert(k),
        };
        let Some((r, seed)) = &self.current else {
            return Err("other-round");
        };
        if *r != c.round {
            return Err("other-round");
        }
        if !self.participants(*seed).contains(c.participant.as_str()) {
            return Err("not-participant");
        }
        Ok(())
    }

    /// Takes a verified statement from the body of `POST .../receipts`, sent
    /// by the participant's own domain: as `on_consent`, and it counts even
    /// when the seed only joined the round. An `on` for the ended round
    /// (`ended-round`) only lets a `declined` of the same body through
    /// (`on_answer`) until `end_body`.
    pub fn on_body_consent(&mut self, c: &ReadConsent) -> std::result::Result<(), &'static str> {
        let r = self.on_consent(c);
        if r == Err("ended-round") {
            self.late.insert(c.participant.clone());
        } else if c.thread == self.thread && c.state == ConsentState::On {
            self.direct.insert((c.round.clone(), c.participant.clone()));
        }
        r
    }

    /// The receipts body is done: its late `on` statements no longer count.
    pub fn end_body(&mut self) {
        self.late.clear();
    }

    /// The consent set of the user's round, sorted.
    pub fn members(&self) -> BTreeSet<&str> {
        self.current
            .as_ref()
            .map(|(r, seed)| self.members_at(r, *seed))
            .unwrap_or_default()
    }

    /// An `off` of a member ends the round for everyone, for good.
    pub fn ended(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|(r, seed)| self.ended_at(r, *seed))
    }

    /// Whether the user and at least one other participant agreed in the
    /// user's round, and it has not ended.
    pub fn active(&self) -> bool {
        let m = self.members();
        !self.ended() && m.contains(self.me.as_str()) && m.len() > 1
    }

    /// Whether message `id` belongs to the user's round: got at or after the
    /// seed, from a participant.
    fn belongs(&self, id: &str, m: &Message) -> bool {
        let Some((_, seed)) = &self.current else {
            return false;
        };
        self.log.iter().skip(*seed).any(|e| e.id == id)
            && self.participants(*seed).contains(m.from.address.as_str())
    }

    /// Who gets the user's answer to `m` with ID `id`, sorted: the other
    /// members that `m` names. Empty when no mutual request opens, also when
    /// `m` does not belong to the user's round, and for a request of another
    /// round or from an author outside the consent set: that one is one-way
    /// only (01 §4.6.1). Call at delivery, after
    /// `on_message(id, m)` and the statements in `m.readConsents`.
    pub fn audience(&self, id: &str, m: &Message) -> Vec<String> {
        let named = m.named();
        if !self.active()
            || !self.belongs(id, m)
            || m.class != Class::Personal
            || named.len() > MAX_NAMED
            || !m.visible_recipients().any(|a| a == self.me)
        {
            return vec![];
        }
        let members = self.members();
        if m.read_receipt.is_some() {
            let i = self.log.iter().rposition(|e| e.id == id);
            if i.and_then(|i| self.round_at(i)).as_deref() != self.round()
                || !members.contains(m.from.address.as_str())
            {
                return vec![];
            }
        }
        named
            .into_iter()
            .filter(|a| *a != self.me && members.contains(a))
            .map(String::from)
            .collect()
    }

    /// Checks a verified mutual answer `r` for message `m` with ID `id`.
    /// `Err` names why it is ignored: `other-message`, `not-participant`
    /// (`m` does not belong to the user's round), `not-an-answer`,
    /// `not-named`, `not-a-member`, `ended`, `outside-window`, `answered`.
    pub fn on_answer(
        &mut self,
        id: &str,
        m: &Message,
        r: &Receipt,
    ) -> std::result::Result<(), &'static str> {
        if r.message != id || m.thread != self.thread {
            return Err("other-message");
        }
        if self.current.is_none() {
            return Err("not-a-member");
        }
        if !self.belongs(id, m) {
            return Err("not-participant");
        }
        if !matches!(r.status, ReceiptStatus::Displayed | ReceiptStatus::Declined) {
            return Err("not-an-answer");
        }
        if r.rcpt == self.me
            || !m.visible_recipients().any(|a| a == r.rcpt)
            || !m.named().contains(self.me.as_str())
        {
            return Err("not-named");
        }
        let members = self.members();
        // A rule-3 `declined` after the end may bring its `on` in the body.
        let late = r.status == ReceiptStatus::Declined
            && self.ended()
            && self.late.contains(&r.rcpt)
            && self
                .current
                .as_ref()
                .is_some_and(|(_, seed)| self.participants(*seed).contains(r.rcpt.as_str()));
        if !members.contains(self.me.as_str()) || !(late || members.contains(r.rcpt.as_str())) {
            return Err("not-a-member");
        }
        if self.ended() && r.status == ReceiptStatus::Displayed {
            return Err("ended");
        }
        let (at, date) = (
            parse_time(&r.at).map_err(|_| "outside-window")?,
            parse_time(&m.date).map_err(|_| "outside-window")?,
        );
        if !(date - ANSWER_BEFORE_DATE..=date + ANSWER_AFTER_DATE).contains(&at) {
            return Err("outside-window");
        }
        let k = (r.message.clone(), r.rcpt.clone());
        if self.answered.contains_key(&k) {
            return Err("answered");
        }
        self.answered.insert(k, (r.status, at));
        Ok(())
    }
}
