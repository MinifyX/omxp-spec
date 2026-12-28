//! Wire models of schemas/*.json with the checks of 01 §5.1, §5.2, §5.6, §5.7
//! and §5.8 that a JSON schema cannot express (NFC, actor chain, cid:).
//!
//! Parsing is strict: every object denies unknown fields except extension
//! members `<ext>:<name>`, which are accepted in every object and ignored
//! (01 §5.1). They are stripped before the typed parse; signatures are always
//! verified over the bytes or the JSON value as received.

use crate::{Code, Error, Result, ijson, parse_time};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use unicode_normalization::is_nfc;

macro_rules! wire_enum {
    ($name:ident { $($v:ident => $s:literal),* $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum $name { $(#[serde(rename = $s)] $v),* }
        impl $name {
            pub fn as_str(self) -> &'static str { match self { $($name::$v => $s),* } }
        }
    };
}

wire_enum!(Class { Personal => "personal", Transactional => "transactional", Notification => "notification",
    Bulk => "bulk", AutoReply => "auto-reply", Verification => "verification" });
wire_enum!(Auto { Generated => "generated", Replied => "replied" });
wire_enum!(Disposition { Attachment => "attachment", Inline => "inline" });
wire_enum!(ActorType { Human => "human", Agent => "agent", Service => "service" });
wire_enum!(ActorRole { Sent => "sent", Drafted => "drafted" });
wire_enum!(ListKind { Marketing => "marketing", Newsletter => "newsletter", ProductUpdate => "product-update",
    Discussion => "discussion", Mandatory => "mandatory" });
wire_enum!(ForwardKind { Omxp => "omxp", Smtp => "smtp" });
wire_enum!(Sensitivity { Public => "public", Internal => "internal", Confidential => "confidential", Restricted => "restricted" });
wire_enum!(Retention { Invoice => "invoice", CommercialLetter => "commercial-letter", Contract => "contract", Other => "other" });
// Declaration order is the stage order of 01 §2.2, so `>=` means "stage ≥ X".
wire_enum!(Stage { None => "none", Testing => "testing", Coexist => "coexist", Prefer => "prefer",
    Enforce => "enforce", SmtpOff => "smtp-off" });
wire_enum!(KeyUse { Message => "message", Hop => "hop", Receipt => "receipt", Vrf => "vrf" });
wire_enum!(Alg { Ed25519 => "Ed25519", MlDsa65 => "ML-DSA-65" });
wire_enum!(Direction { In => "in", Out => "out" });
wire_enum!(ReceiptStatus { Delivered => "delivered", Rejected => "rejected", Relayed => "relayed", Displayed => "displayed",
    Declined => "declined" });
wire_enum!(ReadReceipt { Requested => "requested" });
wire_enum!(ConsentState { On => "on", Off => "off" });
wire_enum!(Reason { UnknownRecipient => "unknown-recipient", Size => "size", Policy => "policy", Blocked => "blocked",
    Unsubscribed => "unsubscribed", Unauthorized => "unauthorized", Loop => "loop", E2ee => "e2ee" });
wire_enum!(Evidence { Consignment => "consignment", RelayRejection => "relay-rejection",
    RelayToNonErds => "relay-to-non-erds", RelayToNonErdsFailure => "relay-to-non-erds-failure",
    Handover => "handover" });
wire_enum!(Ial { Low => "low", Substantial => "substantial", High => "high" });
wire_enum!(Provenance { Omxp => "omxp", OmxpTunnelled => "omxp-tunnelled",
    SmtpAuthenticated => "smtp-authenticated", SmtpUnauthenticated => "smtp-unauthenticated" });

// ---------------------------------------------------------------- message

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mailbox {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Org {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Author {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Address epoch (01 §5.6.1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<Org>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodyPart {
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    /// Key of the encrypted blob in a sealed message (13 §5.4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    pub blob: String,
    pub size: u64,
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disposition: Option<Disposition>,
    /// Key of the encrypted blob in a sealed message (13 §5.4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Actor {
    #[serde(rename = "type")]
    pub type_: ActorType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub on_behalf_of: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<ActorRole>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct List {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<ListKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsubscribe: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SmtpAuth {
    pub method: String,
    pub result: String,
    pub domain: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Forwarded {
    pub kind: ForwardKind,
    pub original: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smtp_auth: Option<SmtpAuth>,
    pub chain: Vec<String>,
    /// Blob ID of an evidence bundle for `original` (09 §11).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// An OMXP message (01 §5.2). `verification` and `content` stay untyped JSON:
/// their schemas (03, 08) are not modelled by this reference.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Message {
    pub omxp: u8,
    pub class: Class,
    pub from: Author,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Vec<Mailbox>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cc: Option<Vec<Mailbox>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<Vec<Mailbox>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tz_offset: Option<String>,
    pub nonce: String,
    pub thread: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<Vec<String>>,
    pub body: Vec<BodyPart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<Attachment>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto: Option<Auto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<Vec<Actor>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<List>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub critical: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarded: Option<Forwarded>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<Sensitivity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention: Option<Retention>,
    /// Read receipt request (01 §4.6.1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_receipt: Option<ReadReceipt>,
    /// Read-consent statements for `thread` (01 §4.6.2), checked by
    /// `read_receipt::verify_consent`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_consents: Option<Vec<Value>>,
}

impl Message {
    /// `from`, `to` and `cc` addresses, without duplicates.
    pub fn named(&self) -> BTreeSet<&str> {
        let mut s: BTreeSet<&str> = self.visible_recipients().collect();
        s.insert(&self.from.address);
        s
    }

    /// Addresses in `to` and `cc`.
    pub fn visible_recipients(&self) -> impl Iterator<Item = &str> {
        self.to
            .iter()
            .chain(self.cc.iter())
            .flatten()
            .map(|m| m.address.as_str())
    }

    /// Parses and validates message bytes (01 §5.1: 1 MiB, I-JSON profile).
    pub fn parse(bytes: &[u8]) -> Result<Message> {
        let v = parse_value(bytes, crate::MAX_MESSAGE_SIZE)?;
        // `list` and `verification` must be absent, never null (01 §5.2).
        if v.get("list").is_some_and(Value::is_null)
            || v.get("verification").is_some_and(Value::is_null)
        {
            return Err(Error::new(
                Code::Schema,
                "list/verification must be absent, not null",
            ));
        }
        let m: Message = typed(v)?;
        m.validate()?;
        Ok(m)
    }

    /// Serializes compactly, as senders SHOULD (01 §5.1).
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }

    pub fn author_domain(&self) -> &str {
        domain_of(&self.from.address)
    }

    /// Every blob the message references directly (attachments, body blobs,
    /// wrapped original). Blobs of a wrapped original are declared by the
    /// sender but not derivable here without the original's bytes.
    pub fn referenced_blobs(&self) -> BTreeSet<String> {
        let mut s: BTreeSet<String> = self.body.iter().filter_map(|b| b.blob.clone()).collect();
        s.extend(self.attachments.iter().flatten().map(|a| a.blob.clone()));
        for f in self.forwarded.iter() {
            s.insert(f.original.clone());
            s.extend(f.evidence.clone());
        }
        s
    }

    pub fn validate(&self) -> Result<()> {
        let schema = |msg: &str| Err(Error::new(Code::Schema, msg.to_string()));
        if self.omxp != 1 {
            return schema("omxp must be 1");
        }
        check_critical(self.critical.as_deref())?;
        check_address(&self.from.address)?;
        check_display(self.from.name.as_deref(), 256)?;
        if let Some(org) = &self.from.org {
            check_display(Some(&org.name), 256)?;
            check_display(org.unit.as_deref(), 256)?;
            check_display(org.role.as_deref(), 256)?;
        }
        for mb in [&self.to, &self.cc, &self.reply_to]
            .into_iter()
            .flatten()
            .flatten()
        {
            check_address(&mb.address)?;
            check_display(mb.name.as_deref(), 256)?;
        }
        check_display(self.subject.as_deref(), 998)?;
        parse_time(&self.date)?;
        if let Some(tz) = &self.tz_offset {
            let b = tz.as_bytes();
            let ok = b.len() == 6
                && (b[0] == b'+' || b[0] == b'-')
                && b[3] == b':'
                && [1, 2, 4, 5].iter().all(|&i| b[i].is_ascii_digit());
            if !ok {
                return schema("invalid tzOffset");
            }
        }
        if self.nonce.chars().count() < 11 {
            return schema("nonce shorter than 11 characters (64 bits)");
        }
        check_thread(&self.thread)?;
        for id in self
            .in_reply_to
            .iter()
            .flatten()
            .chain(self.supersedes.iter())
        {
            check_hash(id)?;
        }
        if self.body.is_empty() || !self.body.iter().any(|b| b.type_ == "text/plain") {
            return schema("body needs a text/plain alternative");
        }
        for b in &self.body {
            if b.content.is_some() == b.blob.is_some() {
                return schema("body part needs exactly one of content and blob");
            }
            if let Some(h) = &b.blob {
                check_hash(h)?;
            }
            if let Some(l) = &b.lang {
                let mut parts = l.split('-');
                let first_ok = parts.next().is_some_and(|p| {
                    (2..=8).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_alphabetic())
                });
                if !first_ok
                    || !parts.all(|p| {
                        (1..=8).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_alphanumeric())
                    })
                {
                    return schema("invalid lang");
                }
            }
        }
        for a in self.attachments.iter().flatten() {
            check_hash(&a.blob)?;
            if let Some(n) = &a.name {
                check_file_name(n)?;
            }
        }
        self.check_cid()?;
        self.check_class()?;
        if let Some(actors) = &self.actor {
            self.check_actors(actors)?;
            // Only the owner asks or consents (01 §4.6.1).
            if self.read_receipt.is_some() || self.read_consents.is_some() {
                return schema("actor with readReceipt/readConsents");
            }
        }
        if let Some(c) = &self.read_consents
            && (c.is_empty() || c.len() > 40)
        {
            return schema("readConsents: 1 to 40 entries");
        }
        if let Some(l) = &self.list {
            if l.id.chars().count() > 255 {
                return schema("list.id too long");
            }
            check_display(l.name.as_deref(), 256)?;
            check_display(l.subject_prefix.as_deref(), 64)?;
            if let Some(p) = &l.post {
                check_address(p)?;
            }
            if l.archive
                .as_ref()
                .is_some_and(|a| !a.starts_with("https://"))
            {
                return schema("list.archive must be https");
            }
        }
        if self.content.as_ref().is_some_and(|c| c.len() > 64) {
            return schema("more than 64 content objects");
        }
        if let Some(f) = &self.forwarded {
            check_hash(&f.original)?;
            if let Some(e) = &f.evidence {
                if f.kind != ForwardKind::Omxp {
                    return schema("forwarded.evidence only with kind omxp");
                }
                check_hash(e)?;
            }
            match f.kind {
                ForwardKind::Omxp if f.signature.is_none() => {
                    return schema("forwarded omxp needs signature");
                }
                ForwardKind::Smtp if f.smtp_auth.is_none() => {
                    return schema("forwarded smtp needs smtpAuth");
                }
                _ => {}
            }
            if f.chain.is_empty() {
                return schema("forwarded.chain is empty");
            }
            if f.chain.len() > 8 {
                return Err(Error::new(Code::Loop, "forwarded.chain longer than 8"));
            }
            for h in &f.chain {
                check_hash(h)?;
            }
            if f.chain.last() != Some(&f.original) {
                return schema("forwarded.chain must end with original");
            }
        }
        Ok(())
    }

    /// Class rules of 01 §5.7 (and the schema's allOf).
    fn check_class(&self) -> Result<()> {
        let bad = |m: &str| {
            Err(Error::new(
                Code::Schema,
                format!("class {}: {m}", self.class.as_str()),
            ))
        };
        match self.class {
            Class::Personal if self.auto.is_some() => return bad("auto must be absent"),
            Class::Personal | Class::AutoReply | Class::Verification if self.list.is_some() => {
                return bad("list not allowed");
            }
            Class::Bulk if self.list.as_ref().is_none_or(|l| l.kind.is_none()) => {
                return bad("list with kind required");
            }
            Class::Bulk if self.auto == Some(Auto::Replied) => {
                return bad("auto must be generated or absent");
            }
            Class::AutoReply if self.auto != Some(Auto::Replied) => {
                return bad("auto must be replied");
            }
            Class::Transactional | Class::Notification | Class::Verification
                if self.auto != Some(Auto::Generated) =>
            {
                return bad("auto must be generated");
            }
            _ => {}
        }
        if (self.class == Class::Verification) != self.verification.is_some() {
            return bad(
                "verification payload is required for, and only allowed in, class verification",
            );
        }
        Ok(())
    }

    /// Actor chain of 01 §5.8.
    fn check_actors(&self, actors: &[Actor]) -> Result<()> {
        if actors.is_empty() || actors.len() > 4 {
            return Err(Error::new(
                Code::Schema,
                "actor chain must have 1 to 4 entries",
            ));
        }
        let mut earlier: Vec<&str> = Vec::new();
        for (i, a) in actors.iter().enumerate() {
            if a.address.is_none() && a.id.is_none() {
                return Err(Error::new(Code::Schema, "actor needs address or id"));
            }
            if let Some(ad) = &a.address {
                check_address(ad)?;
            }
            check_display(a.name.as_deref(), 256)?;
            let ok = if i == 0 {
                a.on_behalf_of == self.from.address
            } else {
                earlier.contains(&a.on_behalf_of.as_str())
            };
            if !ok {
                return Err(Error::new(
                    Code::Schema,
                    "actor onBehalfOf must name from (first) or an earlier actor",
                ));
            }
            earlier.extend(a.address.as_deref());
            earlier.extend(a.id.as_deref());
        }
        Ok(())
    }

    /// Every `cid:sha256:` in an HTML body must be an inline attachment (01 §5.2).
    fn check_cid(&self) -> Result<()> {
        let inline: BTreeSet<&str> = self
            .attachments
            .iter()
            .flatten()
            .filter(|a| a.disposition == Some(Disposition::Inline))
            .map(|a| a.blob.as_str())
            .collect();
        for b in self.body.iter().filter(|b| b.type_ == "text/html") {
            let html = b.content.as_deref().unwrap_or("");
            for (i, _) in html.match_indices("cid:") {
                let target: String = html[i + 4..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == ':')
                    .collect();
                if !inline.contains(target.as_str()) {
                    return Err(Error::new(
                        Code::DanglingCid,
                        format!("cid:{target} is not an inline attachment"),
                    ));
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- envelope

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobRef {
    pub id: String,
    pub size: u64,
}

/// Body of `POST /deliveries` (01 §4.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Envelope {
    /// Message ID of the message that will be uploaded (01 §4.2).
    pub message: String,
    pub from: String,
    pub rcpt: Vec<String>,
    /// Absent exactly when `sealed` is present (13 §5.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<Class>,
    pub message_size: u64,
    pub blobs: Vec<BlobRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnels: Option<Vec<Tunnel>>,
    /// Sealed message: kind and wraps (13 §5.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed: Option<SealedEnvelope>,
}

/// The `sealed` member of an envelope (13 §5.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SealedEnvelope {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wraps: Option<std::collections::BTreeMap<String, Vec<crate::e2ee::Wrap>>>,
}

impl Envelope {
    pub fn parse(bytes: &[u8]) -> Result<Envelope> {
        let e: Envelope = typed(parse_value(bytes, crate::MAX_MESSAGE_SIZE)?)?;
        check_hash(&e.message)?;
        check_address(&e.from)?;
        if e.rcpt.is_empty() {
            return Err(Error::new(Code::Schema, "rcpt is empty"));
        }
        let mut seen = BTreeSet::new();
        for r in &e.rcpt {
            check_address(r)?;
            if !seen.insert(r) {
                return Err(Error::new(Code::Schema, "duplicate rcpt"));
            }
        }
        if e.class.is_some() == e.sealed.is_some() {
            return Err(Error::new(
                Code::Schema,
                "an envelope has either class or sealed",
            ));
        }
        if let Some(s) = &e.sealed {
            let bad = |m: &str| Err(Error::new(Code::SealedInvalid, m.to_string()));
            match (s.kind.as_str(), &s.wraps) {
                ("hpke", Some(w)) => {
                    if w.keys().collect::<BTreeSet<_>>() != e.rcpt.iter().collect() {
                        return bad("wraps must cover exactly rcpt");
                    }
                    if w.values().any(|v| v.is_empty() || v.len() > 4) {
                        return bad("1 to 4 wraps per recipient");
                    }
                }
                ("mls" | "mls-welcome", None) => {}
                _ => return bad("sealed kind and wraps do not fit"),
            }
        }
        if e.message_size == 0 || e.message_size > crate::MAX_MESSAGE_SIZE as u64 {
            return Err(Error::new(Code::Size, "messageSize out of range"));
        }
        let mut ids = BTreeSet::new();
        for b in &e.blobs {
            check_hash(&b.id)?;
            if !ids.insert(&b.id) {
                return Err(Error::new(Code::Schema, "duplicate blob"));
            }
        }
        Ok(e)
    }

    /// `messageSize` plus all blob sizes (01 §4.2).
    pub fn total_size(&self) -> u64 {
        self.blobs
            .iter()
            .fold(self.message_size, |a, b| a.saturating_add(b.size))
    }
}

// ---------------------------------------------------------------- policy

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Endorsement {
    pub kid: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Key {
    pub kid: String,
    pub alg: Alg,
    #[serde(rename = "pub")]
    pub pub_: String,
    #[serde(rename = "use")]
    pub use_: Vec<KeyUse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endorsement: Option<Endorsement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compromised_since: Option<String>,
}

/// One policy self-signature (01 §3.4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicySig {
    pub kid: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Delegate {
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_parts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classes: Option<Vec<Class>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Bridge {
    pub domain: String,
    pub directions: Vec<Direction>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnknownSenderLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_message_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_blob_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_blobs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_messages_per_day: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Limits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_message_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_blob_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_blobs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_recipients: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_sender: Option<UnknownSenderLimits>,
}

/// Policy document (01 §2.2). Organisation fields (08, 09) stay untyped.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Policy {
    pub omxp: u8,
    pub domain: String,
    pub endpoint: String,
    pub stage: Stage,
    pub max_age: u64,
    /// When the domain signed this version (01 §3.4 continuity rule 3).
    pub issued: String,
    pub keys: Vec<Key>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired: Vec<Key>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked: Vec<Key>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub senders: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegates: Vec<Delegate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bridge: Option<Bridge>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<Limits>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invoice: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processors: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privacy: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub critical: Option<Vec<String>>,
    /// 11 §1: optional extra endpoints; this reference always uses `endpoint`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_keys: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rendezvous: Option<Value>,
    /// Log proofs for the key set (12 §4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transparency: Vec<crate::transparency::LogProof>,
    /// Overrides of planted pins (12 §5.1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin_overrides: Option<Vec<crate::transparency::PinOverride>>,
    pub signatures: Vec<PolicySig>,
    /// The document as received (with extension members), for signature checks.
    #[serde(skip)]
    pub raw: Value,
}

impl Policy {
    /// An unsigned policy with only the required members, issued `now`.
    pub fn new(domain: &str, endpoint: &str, stage: Stage, keys: Vec<Key>) -> Policy {
        Policy {
            omxp: 1,
            domain: domain.into(),
            endpoint: endpoint.into(),
            stage,
            max_age: 86400,
            issued: crate::format_time(crate::now()),
            keys,
            retired: vec![],
            revoked: vec![],
            senders: None,
            delegates: vec![],
            operator: None,
            bridge: None,
            limits: None,
            invoice: None,
            labels: None,
            processors: None,
            privacy: None,
            report_to: None,
            extensions: None,
            critical: None,
            endpoints: None,
            tls_keys: None,
            rendezvous: None,
            transparency: vec![],
            pin_overrides: None,
            signatures: vec![],
            raw: Value::Null,
        }
    }

    /// Parses a policy fetched for `domain` (01 §2.2) and checks its own
    /// signatures (01 §3.4). Continuity against a cached copy is separate.
    pub fn parse(bytes: &[u8], domain: &str) -> Result<Policy> {
        let invalid = |e: Error| Error::new(Code::PolicyInvalid, e.to_string());
        let raw = parse_value(bytes, crate::MAX_POLICY_SIZE).map_err(invalid)?;
        let mut p: Policy = typed(raw.clone()).map_err(invalid)?;
        p.raw = raw;
        p.validate(domain).map_err(invalid)?;
        crate::keys::verify_policy_signatures(&p, &p).map_err(invalid)?;
        Ok(p)
    }

    pub fn validate(&self, domain: &str) -> Result<()> {
        let bad = |m: String| Err(Error::new(Code::PolicyInvalid, m));
        if self.omxp != 1 {
            return bad("omxp must be 1".into());
        }
        check_domain(&self.domain)?;
        if self.domain != domain {
            return bad(format!("policy domain {} != {domain}", self.domain));
        }
        if url_host(&self.endpoint).is_none() {
            return bad(format!("endpoint {} is not an https URL", self.endpoint));
        }
        if let Some(r) = &self.report_to {
            let base = format!("{}/", self.endpoint.trim_end_matches('/'));
            if !r.starts_with(&base) && url_host(r) != Some(&format!("omxp.{domain}")) {
                return bad("reportTo is neither under endpoint nor on omxp.<domain>".into());
            }
        }
        if self.max_age > 31_557_600 || (self.stage >= Stage::Coexist && self.max_age < 86_400) {
            return bad("maxAge out of range for stage".into());
        }
        parse_time(&self.issued)?;
        if self.keys.is_empty() || self.signatures.is_empty() {
            return bad("keys and signatures are required".into());
        }
        let mut kids = BTreeSet::new();
        for (list, name) in [
            (&self.keys, "keys"),
            (&self.retired, "retired"),
            (&self.revoked, "revoked"),
        ] {
            for k in list {
                check_kid(&k.kid)?;
                if !kids.insert(&k.kid) {
                    return bad(format!("kid {} is not unique", k.kid));
                }
                if k.use_.is_empty() || k.use_.iter().collect::<BTreeSet<_>>().len() != k.use_.len()
                {
                    return bad(format!("key {}: invalid use", k.kid));
                }
                // 13 §4.1: a `vrf` key has no other use.
                if k.use_.contains(&KeyUse::Vrf) && k.use_.len() > 1 {
                    return bad(format!("key {}: vrf with another use", k.kid));
                }
                crate::keys::decode_key(k)?;
                if let Some(e) = &k.endorsement {
                    check_kid(&e.kid)?;
                }
                if (name == "revoked") != k.compromised_since.is_some() {
                    return bad(format!(
                        "key {}: compromisedSince only and always in revoked",
                        k.kid
                    ));
                }
                for t in [&k.valid_from, &k.valid_until, &k.compromised_since]
                    .into_iter()
                    .flatten()
                {
                    parse_time(t)?;
                }
                if name == "retired" && (k.valid_from.is_none() || k.valid_until.is_none()) {
                    return bad(format!(
                        "retired key {} without validFrom/validUntil",
                        k.kid
                    ));
                }
            }
        }
        for s in &self.signatures {
            check_kid(&s.kid)?;
        }
        if self.transparency.len() > crate::transparency::MAX_PROOFS {
            return bad("more than 8 transparency proofs".into());
        }
        if let Some(o) = &self.pin_overrides
            && (!(1..=4).contains(&o.len())
                || o.iter().any(|v| {
                    let n = |l: usize| (2..=crate::transparency::MAX_PROOFS).contains(&l);
                    !n(v.proofs.len()) || !(v.signer_proofs.is_empty() || n(v.signer_proofs.len()))
                }))
        {
            return bad("pinOverrides: 1 to 4, each with 2 to 8 proofs".into());
        }
        for d in &self.delegates {
            check_domain(&d.domain)?;
            if let Some(e) = &d.expires {
                parse_time(e)?;
            }
        }
        for d in self
            .operator
            .iter()
            .chain(self.bridge.as_ref().map(|b| &b.domain))
        {
            check_domain(d)?;
        }
        Ok(())
    }

    /// Stage ≥ `coexist`: senders pin and never fall back to SMTP (01 §2.3).
    pub fn pins(&self) -> bool {
        self.stage >= Stage::Coexist
    }

    /// The document as JSON: as received, or serialised if built locally.
    pub fn value(&self) -> Value {
        if self.raw.is_null() {
            serde_json::to_value(self).expect("serializable")
        } else {
            self.raw.clone()
        }
    }
}

/// Host of an `https://` URL, without port. `None` for anything else.
pub fn url_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    Some(authority.rsplit_once(':').map_or(authority, |(h, _)| h))
}

// ---------------------------------------------------------------- receipt, tunnel

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AltSig {
    pub by: String,
    pub sig: String,
}

/// Signed per-recipient result (01 §4.6).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Receipt {
    pub message: String,
    pub rcpt: String,
    pub status: ReceiptStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<String>,
    pub at: String,
    pub by: String,
    pub sig: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt_sigs: Option<Vec<AltSig>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tst: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ial: Option<Ial>,
    /// The recipient address's epoch (01 §5.6.1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
}

/// Read-consent statement (01 §4.6.2): no time, the set is all that counts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReadConsent {
    pub thread: String,
    /// ID of the request that started the round (01 §4.6.2).
    pub round: String,
    pub participant: String,
    pub state: ConsentState,
    pub by: String,
    pub sig: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt_sigs: Option<Vec<AltSig>>,
}

/// Tunnel binding (06 §5.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Tunnel {
    pub omxp_tunnel: u8,
    pub message: String,
    pub signature: String,
    pub from: String,
    pub rcpt: Vec<String>,
    pub class: Class,
    pub created: String,
    pub by: String,
    pub sig: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt_sigs: Option<Vec<AltSig>>,
}

// ---------------------------------------------------------------- string rules (01 §5.6)

pub fn domain_of(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, d)| d)
}

pub fn local_of(address: &str) -> &str {
    address.rsplit_once('@').map_or(address, |(l, _)| l)
}

/// Lowercase A-label domain without trailing dot, at least two labels.
/// shortcut: `xn--` labels are not checked for IDNA2008 validity; add the
/// `idna` crate when a receiver needs that.
pub fn check_domain(d: &str) -> Result<()> {
    let ok = d.len() <= 253
        && d.split('.').count() >= 2
        && d.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        });
    if ok {
        Ok(())
    } else {
        Err(Error::new(
            Code::InvalidAddress,
            format!("invalid domain {d:?}"),
        ))
    }
}

/// Local-part rules of 01 §5.6: dot-atom, ASCII `atext`, NFC, 1–64 octets.
/// shortcut: for non-ASCII the PRECIS IdentifierClass is approximated like
/// the schema pattern (no Unicode property tables, so unassigned and
/// compatibility code points pass); add a PRECIS crate for production.
pub fn check_address(a: &str) -> Result<()> {
    let bad = || {
        Err(Error::new(
            Code::InvalidAddress,
            format!("invalid address {a:?}"),
        ))
    };
    let Some((local, domain)) = a.rsplit_once('@') else {
        return bad();
    };
    let atext = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+/=?^_`{|}~-".contains(c);
    if a.len() > 254
        || local.is_empty()
        || local.len() > 64
        || !is_nfc(local)
        || local.split('.').any(str::is_empty)
        || local.chars().any(|c| {
            c != '.'
                && if c.is_ascii() {
                    !atext(c)
                } else {
                    forbidden_identifier(c)
                }
        })
    {
        return bad();
    }
    check_domain(domain).or_else(|_| bad())
}

/// Non-ASCII code points the schema's local-part pattern excludes, plus tag
/// characters and noncharacters.
fn forbidden_identifier(c: char) -> bool {
    let u = c as u32;
    u <= 0xA0
        || matches!(
            u,
            0xAD | 0x34F
                | 0x61C
                | 0x115F
                | 0x1160
                | 0x1680
                | 0x17B4
                | 0x17B5
                | 0x3000
                | 0x3164
                | 0xFEFF
                | 0xFFA0
        )
        || (0x180B..=0x180F).contains(&u)
        || (0x2000..=0x200F).contains(&u)
        || (0x2028..=0x202F).contains(&u)
        || (0x205F..=0x206F).contains(&u)
        || (0xE000..=0xF8FF).contains(&u)
        || (0xFE00..=0xFE0F).contains(&u)
        || (0xFFF0..=0xFFFF).contains(&u)
        || (0xE0000..=0xE0FFF).contains(&u)
        || (0xF0000..).contains(&u)
        || c.is_whitespace()
}

fn forbidden_display(c: char) -> bool {
    // C0, DEL, C1 (the schema also excludes DEL), U+200B, U+2028–U+202E,
    // U+2060–U+2064, U+2066–U+2069, U+FEFF, tag characters (01 §5.6).
    let u = c as u32;
    u < 0x20
        || (0x7F..=0x9F).contains(&u)
        || u == 0x200B
        || (0x2028..=0x202E).contains(&u)
        || (0x2060..=0x2064).contains(&u)
        || (0x2066..=0x2069).contains(&u)
        || u == 0xFEFF
        || (0xE0000..=0xE007F).contains(&u)
}

/// Display string rules; `max` is in characters as in the schema's maxLength.
pub fn check_display(s: Option<&str>, max: usize) -> Result<()> {
    let Some(s) = s else { return Ok(()) };
    if s.chars().count() > max || !is_nfc(s) || s.chars().any(forbidden_display) {
        return Err(Error::new(
            Code::InvalidDisplayString,
            format!("invalid display string {s:?}"),
        ));
    }
    Ok(())
}

pub fn check_file_name(s: &str) -> Result<()> {
    let bad = s.is_empty()
        || s.chars().count() > 255
        || s.starts_with('.')
        || !is_nfc(s)
        || s.chars().any(|c| {
            forbidden_display(c) || matches!(c, '\u{200E}' | '\u{200F}' | '\u{061C}' | '/' | '\\')
        });
    if bad {
        Err(Error::new(
            Code::InvalidFileName,
            format!("invalid file name {s:?}"),
        ))
    } else {
        Ok(())
    }
}

/// A thread ID: `^t_[A-Za-z0-9-]{20,64}$`.
pub fn check_thread(thread: &str) -> Result<()> {
    let t = thread.strip_prefix("t_").unwrap_or("");
    if !(20..=64).contains(&t.len()) || !t.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
        return Err(Error::new(Code::Schema, "invalid thread"));
    }
    Ok(())
}

pub fn check_hash(h: &str) -> Result<()> {
    let ok = h.strip_prefix("sha256:").is_some_and(|x| {
        x.len() == 64
            && x.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    });
    if ok {
        Ok(())
    } else {
        Err(Error::new(Code::Schema, format!("invalid hash {h:?}")))
    }
}

pub fn check_kid(k: &str) -> Result<()> {
    let ok = (1..=64).contains(&k.len())
        && k.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
    if ok {
        Ok(())
    } else {
        Err(Error::new(Code::Schema, format!("invalid kid {k:?}")))
    }
}

/// Splits `<domain>#<kid>` (01 §3.1).
pub fn split_key_id(id: &str) -> Result<(&str, &str)> {
    let (d, k) = id
        .split_once('#')
        .ok_or_else(|| Error::new(Code::Schema, format!("invalid key id {id:?}")))?;
    check_domain(d).map_err(|_| Error::new(Code::Schema, format!("invalid key id {id:?}")))?;
    check_kid(k)?;
    Ok((d, k))
}

fn is_ext_key(k: &str) -> bool {
    k.split_once(':').is_some_and(|(a, b)| {
        !a.is_empty()
            && !b.is_empty()
            && a.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            && b.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}

/// Removes extension members from every object (01 §5.1: unknown extension
/// fields MUST be ignored).
/// Extension IDs this implementation understands (01 §8.1); any other
/// `critical` ID is refused.
pub const SUPPORTED_EXTENSIONS: &[&str] = &[crate::keys::PQ_SIG, crate::transparency::LOG_GOSSIP];

/// 01 §8.1: every `critical` ID must be implemented, else the document is refused.
pub fn check_critical(ids: Option<&[String]>) -> Result<()> {
    for id in ids.unwrap_or_default() {
        if !SUPPORTED_EXTENSIONS.contains(&id.as_str()) {
            return Err(Error::new(
                Code::UnsupportedExtension,
                format!("critical extension {id} not implemented"),
            ));
        }
    }
    Ok(())
}

pub fn strip_ext(v: &mut Value) {
    match v {
        Value::Object(m) => {
            m.retain(|k, _| !is_ext_key(k));
            m.values_mut().for_each(strip_ext);
        }
        Value::Array(a) => a.iter_mut().for_each(strip_ext),
        _ => {}
    }
}

/// I-JSON check and parse to a JSON value.
pub fn parse_value(bytes: &[u8], limit: usize) -> Result<Value> {
    ijson::check(bytes, limit)?;
    serde_json::from_slice(bytes).map_err(|e| Error::new(Code::InvalidJson, e.to_string()))
}

/// Typed, strict parse of a value (extension members ignored).
pub fn typed<T: serde::de::DeserializeOwned>(mut v: Value) -> Result<T> {
    strip_ext(&mut v);
    serde_json::from_value(v).map_err(|e| Error::new(Code::Schema, e.to_string()))
}
